import SwiftUI
import TuckKit

/// Add or edit a login. Used inside the Pocket panel and as a sheet in the vault window.
public struct ItemEditorView: View {
    let model: AppModel
    let request: EditorRequest
    let onDone: () -> Void

    @State private var title = ""
    @State private var username = ""
    @State private var password = ""
    @State private var urls: [String] = [""]
    @State private var otp = ""
    @State private var notes = ""
    @State private var favorite = false
    @State private var revealed = false
    @State private var loaded = false
    @State private var saving = false
    @State private var confirmTrash = false
    @State private var loadError: String?
    @FocusState private var focus: Field?

    private enum Field: Hashable { case title, username, password, url(Int), otp, notes }

    public init(model: AppModel, request: EditorRequest, onDone: @escaping () -> Void) {
        self.model = model
        self.request = request
        self.onDone = onDone
    }

    private var editingID: String? {
        if case .edit(let id) = request { id } else { nil }
    }

    private var otpProblem: String? {
        let trimmed = otp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        do { _ = try Generator.otpInfo(for: trimmed); return nil } catch {
            return "That doesn't look like a one-time code secret or otpauth link."
        }
    }

    private var otpSummary: String? {
        let trimmed = otp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let info = try? Generator.otpInfo(for: trimmed) else { return nil }
        let who = [info.issuer, info.account].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        return "\(who.isEmpty ? "Valid" : who) — \(info.digits) digits, every \(info.period) s"
    }

    private var canSave: Bool {
        loaded && !title.trimmingCharacters(in: .whitespaces).isEmpty && otpProblem == nil && !saving
    }

    private var strength: Strength? { password.isEmpty ? nil : Generator.strength(of: password) }

    public var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                    field("Title", focus: .title) { TextField("e.g. GitHub", text: $title).focused($focus, equals: .title) }
                    field("Username", focus: .username) {
                        TextField("Email or username", text: $username)
                            .focused($focus, equals: .username)
                            .autocorrectionDisabled().tuckNoAutocapitalization()
                    }
                    passwordField
                    urlsSection
                    field("One-time code", focus: .otp, footer: otpProblem ?? otpSummary, footerIsError: otpProblem != nil) {
                        TextField("otpauth:// link or secret key", text: $otp)
                            .focused($focus, equals: .otp)
                            .monospaced()
                            .autocorrectionDisabled().tuckNoAutocapitalization()
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        label("Notes").accessibilityHidden(true)
                        TextEditor(text: $notes)
                            .tuckType(TuckTokens.Typography.body)
                            .scrollContentBackground(.hidden)
                            .frame(minHeight: 64, maxHeight: 120)
                            .focused($focus, equals: .notes)
                            .padding(6)
                            .tuckField(focused: focus == .notes, minHeight: 0)
                            .accessibilityLabel("Notes")
                    }
                    Toggle("Favourite", isOn: $favorite)
                        .tuckType(TuckTokens.Typography.body)
                    if let loadError {
                        Text(loadError).foregroundStyle(TuckTokens.Colors.danger).tuckType(TuckTokens.Typography.body)
                    }
                    if editingID != nil {
                        Button("Move to Trash", systemImage: "trash", role: .destructive) { confirmTrash = true }
                            .buttonStyle(TuckButtonStyle())
                            .foregroundStyle(TuckTokens.Colors.danger)
                    }
                }
                .padding(.horizontal, TuckTokens.Spacing.lg)
                .padding(.bottom, TuckTokens.Spacing.md)
            }
            HStack {
                Button("Cancel", action: onDone)
                    .buttonStyle(TuckButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Spacer()
                Button(saving ? "Saving…" : "Save", action: save)
                    .tuckPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding(TuckTokens.Spacing.lg)
        }
        .defaultFocus($focus, .title)
        .task { await load() }
        .confirmationDialog("Move this login to the Trash?", isPresented: $confirmTrash) {
            Button("Move to Trash", role: .destructive) {
                if let id = editingID { Task { await model.trash(id: id); onDone() } }
            }
        } message: {
            Text("You can restore it from the Trash later.")
        }
    }

    // MARK: Fields

    private func label(_ text: String) -> some View {
        Text(text).tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
    }

    private func field<Content: View>(
        _ title: String, focus field: Field, footer: String? = nil, footerIsError: Bool = false,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            label(title).accessibilityHidden(true)
            content()
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
                .tuckField(focused: focus == field, minHeight: TuckMetrics.fieldShort)
                .accessibilityLabel(title)
            if let footer {
                Text(footer)
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(footerIsError ? AnyShapeStyle(TuckTokens.Colors.danger) : AnyShapeStyle(TuckInk2()))
            }
        }
    }

    private var passwordField: some View {
        VStack(alignment: .leading, spacing: 4) {
            label("Password").accessibilityHidden(true)
            HStack(spacing: 2) {
                Group {
                    if revealed { TextField("Password", text: $password) } else { SecureField("Password", text: $password) }
                }
                .textFieldStyle(.plain)
                .monospaced()
                .focused($focus, equals: .password)
                .autocorrectionDisabled().tuckNoAutocapitalization()
                .accessibilityLabel("Password")
                Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(TuckIconButtonStyle())
                    .accessibilityLabel(revealed ? "Hide password" : "Show password")
                    .help(revealed ? "Hide password" : "Show password")
                Button(action: generate) { Image(systemName: "dice") }
                    .buttonStyle(TuckIconButtonStyle())
                    .accessibilityLabel("Generate a password")
                    .help("Generate a password")
            }
            .tuckType(TuckTokens.Typography.input)
            .padding(.trailing, -8)
            .tuckField(focused: focus == .password)
            if revealed, !password.isEmpty {
                // The field can't style characters, so the revealed secret is also shown with its classes marked.
                Text(secretAttributed(password))
                    .tuckType(TuckTokens.Typography.secret)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityHidden(true)
            }
            if let strength {
                StrengthMeter(level: Int(strength.score), label: ["Weak", "Weak", "Fair", "Good", "Excellent"][min(Int(strength.score), 4)])
            }
        }
    }

    private var urlsSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            label("Websites")
            ForEach(urls.indices, id: \.self) { i in
                HStack {
                    TextField("example.com", text: $urls[i])
                        .textFieldStyle(.plain)
                        .tuckType(TuckTokens.Typography.input)
                        .focused($focus, equals: .url(i))
                        .autocorrectionDisabled().tuckNoAutocapitalization()
                        .accessibilityLabel("Website \(i + 1)")
                    if urls.count > 1 {
                        Button { urls.remove(at: i) } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.plain)
                            .foregroundStyle(TuckInk2())
                            .accessibilityLabel("Remove website \(i + 1)")
                            .help("Remove website")
                    }
                }
                .tuckField(focused: focus == .url(i), minHeight: TuckMetrics.fieldShort)
            }
            Button("Add another website", systemImage: "plus") { urls.append("") }
                .buttonStyle(.plain)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
        }
    }

    // MARK: Actions

    private func generate() {
        if let generated = try? Generator.password() {
            password = generated.text
            revealed = true
        }
    }

    private func load() async {
        guard !loaded else { return }
        if let id = editingID {
            guard let record = await model.login(id: id) else {
                loadError = "That login couldn't be opened."
                return
            }
            title = record.title
            username = record.username
            password = record.password
            urls = record.urls.isEmpty ? [""] : record.urls
            otp = record.totp ?? ""
            notes = record.notes
            favorite = record.favorite
        }
        loaded = true
        await Task.yield()
        focus = .title
    }

    private func save() {
        saving = true
        let trimmedOtp = otp.trimmingCharacters(in: .whitespacesAndNewlines)
        let input = LoginInput(
            title: title.trimmingCharacters(in: .whitespaces),
            username: username,
            password: password,
            urls: urls.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
            notes: notes,
            totp: trimmedOtp.isEmpty ? nil : trimmedOtp,
            favorite: favorite)
        Task {
            let saved = await model.save(input, id: editingID)
            saving = false
            if saved != nil { onDone() } else { loadError = model.errorMessage }
        }
    }
}
