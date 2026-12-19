import SwiftUI
import UniformTypeIdentifiers
import KeyletKit

/// Picks the editor for what the request makes or edits: a login, a secure note, a card, an identity or an SSH key.
public struct ItemEditorRouter: View {
    let model: AppModel
    let request: EditorRequest
    let onDone: () -> Void

    public init(model: AppModel, request: EditorRequest, onDone: @escaping () -> Void) {
        self.model = model
        self.request = request
        self.onDone = onDone
    }

    /// The kind being made or edited.
    static func kind(of request: EditorRequest, in model: AppModel) -> ItemKind {
        if let kind = request.newItemKind { return kind }
        if case .edit(let id) = request, let item = (model.items + model.trashedItems).first(where: { $0.id == id }) { return item.kind }
        return .login
    }

    /// "New secure note", "Edit card", …
    public static func title(for request: EditorRequest, in model: AppModel) -> String {
        let name = kind(of: request, in: model).singular
        let lower = name.hasPrefix("SSH") ? name : name.lowercased()
        return request.newItemKind != nil ? "New \(lower)" : "Edit \(lower)"
    }

    private var editingID: String? { if case .edit(let id) = request { id } else { nil } }

    public var body: some View {
        switch Self.kind(of: request, in: model) {
        case .login: ItemEditorView(model: model, request: request, onDone: onDone)
        case .note: NoteEditorView(model: model, editingID: editingID, onDone: onDone)
        case .card: CardEditorView(model: model, editingID: editingID, onDone: onDone)
        case .identity: IdentityEditorView(model: model, editingID: editingID, onDone: onDone)
        case .sshKey:
            if let editingID { SshKeyEditView(model: model, editingID: editingID, onDone: onDone) }
            else { SshKeyCreateView(model: model, onDone: onDone) }
        }
    }
}

// MARK: - Secure note

struct NoteEditorView: View {
    let model: AppModel
    let editingID: String?
    let onDone: () -> Void
    @State private var draft = NoteDraft()
    @State private var loaded = false
    @State private var saving = false
    @State private var error: String?
    @FocusState private var focus: Field?
    private enum Field { case title, body }

    var body: some View {
        EditorScaffold(
            canSave: loaded && draft.canSave, saving: saving, error: error, onCancel: onDone, onSave: save
        ) {
            EditorFormField(title: "Title", focused: focus == .title) {
                TextField("e.g. Wi-Fi at home", text: $draft.title).focused($focus, equals: .title)
            }
            EditorNotesField(
                title: "Note", text: $draft.body, footer: draft.bodyProblem, footerTone: .error,
                minHeight: 160, maxHeight: 260)
            Toggle("Favourite", isOn: $draft.favorite).keyletType(KeyletTokens.Typography.body)
            if let editingID { EditorTrashButton(model: model, id: editingID, kind: .note, onDone: onDone) }
        }
        .defaultFocus($focus, .title)
        .task { await load() }
    }

    private func load() async {
        guard !loaded else { return }
        if let id = editingID {
            guard let r = await model.note(id: id) else { error = "That note couldn't be opened."; return }
            draft = NoteDraft(r)
        }
        loaded = true
    }

    private func save() {
        saving = true
        Task {
            let id = await model.save(draft.input, id: editingID)
            saving = false
            if id != nil { onDone() } else { error = model.errorMessage }
        }
    }
}

// MARK: - Card

struct CardEditorView: View {
    let model: AppModel
    let editingID: String?
    let onDone: () -> Void
    @State private var draft = CardDraft()
    @State private var loaded = false
    @State private var saving = false
    @State private var error: String?
    @FocusState private var focus: Field?
    private enum Field { case title, holder, number, code, notes }

    private var years: [Int] { CardDraft.yearChoices(including: draft.expiryYear) }
    private var brands: [String] {
        CardDraft.brands + (draft.brand.isEmpty || CardDraft.brands.contains(draft.brand) ? [] : [draft.brand])
    }

    var body: some View {
        EditorScaffold(canSave: loaded && draft.canSave, saving: saving, error: error, onCancel: onDone, onSave: save) {
            EditorFormField(title: "Title", focused: focus == .title) {
                TextField("e.g. Personal Visa", text: $draft.title).focused($focus, equals: .title)
            }
            EditorFormField(title: "Cardholder", focused: focus == .holder) {
                TextField("Name on the card", text: $draft.holder).focused($focus, equals: .holder)
                    .autocorrectionDisabled()
            }
            EditorSecretField(
                title: "Number", prompt: "Card number", text: $draft.number,
                footer: draft.numberProblem ?? draft.numberWarning,
                footerTone: draft.numberProblem != nil ? .error : .warn)
            expiryAndBrand
            EditorSecretField(title: "Security code", prompt: "CVV or CVC", text: $draft.code)
            EditorNotesField(title: "Notes", text: $draft.notes)
            Toggle("Favourite", isOn: $draft.favorite).keyletType(KeyletTokens.Typography.body)
            if let editingID { EditorTrashButton(model: model, id: editingID, kind: .card, onDone: onDone) }
        }
        .defaultFocus($focus, .title)
        .task { await load() }
    }

    private var expiryAndBrand: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Expiry").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            HStack(spacing: KeyletTokens.Spacing.sm) {
                Picker("Month", selection: $draft.expiryMonth) {
                    Text("Month").tag(Int?.none)
                    ForEach(1...12, id: \.self) { Text(String(format: "%02d", $0)).tag(Int?.some($0)) }
                }
                .labelsHidden()
                .accessibilityLabel("Expiry month")
                Picker("Year", selection: $draft.expiryYear) {
                    Text("Year").tag(Int?.none)
                    ForEach(years, id: \.self) { Text(String($0)).tag(Int?.some($0)) }
                }
                .labelsHidden()
                .accessibilityLabel("Expiry year")
                Spacer(minLength: 0)
            }
            Text("Brand").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
                .padding(.top, KeyletTokens.Spacing.xs)
            Picker("Brand", selection: $draft.brand) {
                Text("Work it out from the number").tag("")
                ForEach(brands, id: \.self) { Text($0).tag($0) }
            }
            .labelsHidden()
            .accessibilityLabel("Brand")
            .fixedSize()
        }
    }

    private func load() async {
        guard !loaded else { return }
        if let id = editingID {
            guard let r = await model.card(id: id) else { error = "That card couldn't be opened."; return }
            draft = CardDraft(r)
        }
        loaded = true
    }

    private func save() {
        saving = true
        Task {
            let id = await model.save(draft.input, id: editingID)
            saving = false
            if id != nil { onDone() } else { error = model.errorMessage }
        }
    }
}

// MARK: - Identity

struct IdentityEditorView: View {
    let model: AppModel
    let editingID: String?
    let onDone: () -> Void
    @State private var draft = IdentityDraft()
    @State private var loaded = false
    @State private var saving = false
    @State private var error: String?
    @FocusState private var focus: Field?
    private enum Field: Hashable { case title, first, middle, last, email, phone, username, company, a1, a2, a3, city, region, postal, country, notes }

    var body: some View {
        EditorScaffold(canSave: loaded && draft.canSave, saving: saving, error: error, onCancel: onDone, onSave: save) {
            EditorFormField(title: "Title", focused: focus == .title) {
                TextField(draft.suggestedTitle.isEmpty ? "e.g. Personal" : draft.suggestedTitle, text: $draft.title)
                    .focused($focus, equals: .title)
            }
            section("Name") {
                honorific
                text("First name", $draft.firstName, .first)
                text("Middle name", $draft.middleName, .middle)
                text("Last name", $draft.lastName, .last)
            }
            section("Contact") {
                text("Email", $draft.email, .email, noCaps: true)
                text("Phone", $draft.phone, .phone, noCaps: true)
                text("Username", $draft.username, .username, noCaps: true)
                text("Company", $draft.company, .company)
            }
            section("Address") {
                text("Address line 1", $draft.address1, .a1)
                text("Address line 2", $draft.address2, .a2)
                text("Address line 3", $draft.address3, .a3)
                text("City", $draft.city, .city)
                text("State or region", $draft.region, .region)
                text("Postal code", $draft.postalCode, .postal)
                text("Country", $draft.country, .country)
            }
            section("Numbers") {
                EditorSecretField(title: "National ID", prompt: "Social security or national ID number", text: $draft.nationalID)
                EditorSecretField(title: "Passport", prompt: "Passport number", text: $draft.passport)
                EditorSecretField(title: "Licence", prompt: "Driving licence number", text: $draft.license)
            }
            EditorNotesField(title: "Notes", text: $draft.notes)
            Toggle("Favourite", isOn: $draft.favorite).keyletType(KeyletTokens.Typography.body)
            if let editingID { EditorTrashButton(model: model, id: editingID, kind: .identity, onDone: onDone) }
        }
        .defaultFocus($focus, .title)
        .task { await load() }
    }

    private var honorific: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Honorific").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Picker("Honorific", selection: $draft.nameTitle) {
                Text("None").tag("")
                ForEach(IdentityDraft.honorifics + (draft.nameTitle.isEmpty || IdentityDraft.honorifics.contains(draft.nameTitle) ? [] : [draft.nameTitle]), id: \.self) {
                    Text($0).tag($0)
                }
            }
            .labelsHidden()
            .accessibilityLabel("Honorific")
            .fixedSize()
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(title).keyletType(KeyletTokens.Typography.headline)
                .padding(.top, KeyletTokens.Spacing.sm)
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }

    private func text(_ title: String, _ binding: Binding<String>, _ field: Field, noCaps: Bool = false) -> some View {
        EditorFormField(title: title, focused: focus == field) {
            TextField(title, text: binding).focused($focus, equals: field)
                .autocorrectionDisabled()
                .modifier(OptionalNoCaps(on: noCaps))
        }
    }

    private func load() async {
        guard !loaded else { return }
        if let id = editingID {
            guard let r = await model.identity(id: id) else { error = "That identity couldn't be opened."; return }
            draft = IdentityDraft(r)
        }
        loaded = true
    }

    private func save() {
        saving = true
        Task {
            let id = await model.save(draft.input, id: editingID)
            saving = false
            if id != nil { onDone() } else { error = model.errorMessage }
        }
    }
}

private struct OptionalNoCaps: ViewModifier {
    let on: Bool
    func body(content: Content) -> some View {
        if on { content.keyletNoAutocapitalization() } else { content }
    }
}

// MARK: - SSH key

/// New SSH key: generate an ed25519 key, or import an OpenSSH private key (pasted or opened from a file).
struct SshKeyCreateView: View {
    let model: AppModel
    let onDone: () -> Void
    @State private var draft = SshKeyDraft()
    @State private var saving = false
    @State private var error: String?
    /// The key is protected: the passphrase field is shown (and asked for again when it was wrong).
    @State private var needsPassphrase = false
    @State private var picking = false
    @FocusState private var focus: Field?
    private enum Field { case title, comment, key, passphrase }

    var body: some View {
        EditorScaffold(
            canSave: draft.canSave && (!needsPassphrase || !draft.passphrase.isEmpty), saving: saving, error: error,
            saveTitle: draft.source == .generate ? "Generate" : "Import", onCancel: onDone, onSave: save
        ) {
            Picker("Source", selection: $draft.source) {
                Text("Generate").tag(SshKeyDraft.Source.generate)
                Text("Import").tag(SshKeyDraft.Source.import)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .accessibilityLabel("Source")
            .accessibilityIdentifier("ssh.source")
            EditorFormField(title: "Title", focused: focus == .title) {
                TextField("e.g. GitHub deploy key", text: $draft.title).focused($focus, equals: .title)
            }
            EditorFormField(
                title: "Comment", focused: focus == .comment,
                footer: "Shown after the public key, wherever you paste it (GitHub, authorized_keys).") {
                TextField(draft.effectiveComment.isEmpty ? "Defaults to the title" : draft.effectiveComment, text: commentBinding)
                    .focused($focus, equals: .comment)
                    .autocorrectionDisabled().keyletNoAutocapitalization()
            }
            if draft.source == .generate {
                Text("Keylet makes an ed25519 key on this Mac. The private key stays in your vault; you can copy it later with Touch ID.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                importFields
            }
        }
        .defaultFocus($focus, .title)
        .onChange(of: draft.source) { error = nil; needsPassphrase = false }
        .onChange(of: draft.privateKey) { needsPassphrase = false; draft.passphrase = "" }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data, .plainText, .text]) { picked in
            if case .success(let url) = picked { open(url) }
        }
    }

    private var commentBinding: Binding<String> {
        Binding(get: { draft.commentEdited ? draft.comment : "" }, set: { draft.comment = $0; draft.commentEdited = !$0.isEmpty })
    }

    @ViewBuilder private var importFields: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Private key").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                    .accessibilityHidden(true)
                Spacer()
                Button("Open File…") { picking = true }
                    .buttonStyle(.plain)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.liningInk)
                    .accessibilityIdentifier("ssh.openFile")
            }
            TextEditor(text: $draft.privateKey)
                .keyletType(KeyletTokens.Typography.input)
                .monospaced()
                .scrollContentBackground(.hidden)
                .frame(minHeight: 120, maxHeight: 200)
                .padding(6)
                .keyletField(focused: focus == .key, minHeight: 0)
                .focused($focus, equals: .key)
                .autocorrectionDisabled()
                .accessibilityLabel("Private key")
            EditorFooterLine(text: draft.privateKeyProblem, tone: .error)
        }
        if needsPassphrase {
            EditorSecretField(
                title: "Passphrase", prompt: "The key's passphrase", text: $draft.passphrase,
                monospaced: false,
                footer: "This key is protected. Keylet uses the passphrase once to open it and doesn't keep it.")
        }
        Text("Keylet reads ed25519, ECDSA and RSA keys in the OpenSSH format. For another format, convert it first with ssh-keygen.")
            .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            .fixedSize(horizontal: false, vertical: true)
    }

    private func open(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: SshKeyDraft.maxFileBytes + 1) ?? Data()
            guard data.count <= SshKeyDraft.maxFileBytes, let text = String(data: data, encoding: .utf8) else {
                error = "That file isn't an SSH private key."
                return
            }
            error = nil
            draft.privateKey = text
            if draft.title.isEmpty { draft.title = url.deletingPathExtension().lastPathComponent }
        } catch {
            self.error = "That file couldn't be opened."
        }
    }

    private func save() {
        saving = true
        error = nil
        Task {
            let made = await model.create(draft)
            saving = false
            if made.id != nil { draft.privateKey = ""; draft.passphrase = ""; onDone(); return }
            switch made.error {
            case .sshPassphraseRequired?:
                needsPassphrase = true
                focus = .passphrase
            case .sshWrongPassphrase?:
                needsPassphrase = true
                error = VaultError.sshWrongPassphrase.errorDescription
                focus = .passphrase
            default:
                error = model.errorMessage ?? made.error?.errorDescription
            }
        }
    }
}

/// Edit an SSH key's title, comment, notes and star. The key itself can't change; import a new one instead.
struct SshKeyEditView: View {
    let model: AppModel
    let editingID: String
    let onDone: () -> Void
    @State private var edit = SshKeyEdit()
    @State private var original: SshKeyEdit?
    @State private var loaded = false
    @State private var saving = false
    @State private var error: String?
    @FocusState private var focus: Field?
    private enum Field { case title, comment, notes }

    var body: some View {
        EditorScaffold(canSave: loaded && edit.canSave, saving: saving, error: error, onCancel: onDone, onSave: save) {
            EditorFormField(title: "Title", focused: focus == .title) {
                TextField("Title", text: $edit.title).focused($focus, equals: .title)
            }
            EditorFormField(
                title: "Comment", focused: focus == .comment,
                footer: "Changing the comment changes the public key line (not the key). Update it wherever you pasted it.") {
                TextField("Comment", text: $edit.comment).focused($focus, equals: .comment)
                    .autocorrectionDisabled().keyletNoAutocapitalization()
            }
            EditorNotesField(title: "Notes", text: $edit.notes)
            Toggle("Favourite", isOn: $edit.favorite).keyletType(KeyletTokens.Typography.body)
            EditorTrashButton(model: model, id: editingID, kind: .sshKey, onDone: onDone)
        }
        .defaultFocus($focus, .title)
        .task { await load() }
    }

    private func load() async {
        guard !loaded else { return }
        guard let r = await model.sshKey(id: editingID) else { error = "That key couldn't be opened."; return }
        edit = SshKeyEdit(r)
        original = edit
        loaded = true
    }

    private func save() {
        saving = true
        Task {
            let ok = await model.save(edit, id: editingID, commentChanged: edit.comment != original?.comment)
            saving = false
            if ok { onDone() } else { error = model.errorMessage }
        }
    }
}
