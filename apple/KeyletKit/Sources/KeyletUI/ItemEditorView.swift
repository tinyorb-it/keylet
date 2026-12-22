import SwiftUI
import KeyletKit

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
    /// The password the Generate button last made; if the login is saved with exactly it, it counts as used (#26).
    @State private var generatedPassword: String?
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
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                    field("Title", focus: .title) { TextField("e.g. GitHub", text: $title).focused($focus, equals: .title) }
                    field("Username", focus: .username) {
                        TextField("Email or username", text: $username)
                            .focused($focus, equals: .username)
                            .autocorrectionDisabled().keyletNoAutocapitalization()
                    }
                    passwordField
                    urlsSection
                    field("One-time code", focus: .otp, footer: otpProblem ?? otpSummary, footerIsError: otpProblem != nil) {
                        TextField("otpauth:// link or secret key", text: $otp)
                            .focused($focus, equals: .otp)
                            .monospaced()
                            .autocorrectionDisabled().keyletNoAutocapitalization()
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        label("Notes").accessibilityHidden(true)
                        TextEditor(text: $notes)
                            .keyletType(KeyletTokens.Typography.body)
                            .scrollContentBackground(.hidden)
                            .frame(minHeight: 64, maxHeight: 120)
                            .focused($focus, equals: .notes)
                            .padding(6)
                            .keyletField(focused: focus == .notes, minHeight: 0)
                            .accessibilityLabel("Notes")
                    }
                    Toggle("Favourite", isOn: $favorite)
                        .keyletType(KeyletTokens.Typography.body)
                    if let loadError {
                        Text(loadError).foregroundStyle(KeyletTokens.Colors.danger).keyletType(KeyletTokens.Typography.body)
                    }
                    if editingID != nil {
                        Button("Move to Trash", systemImage: "trash", role: .destructive) { confirmTrash = true }
                            .buttonStyle(KeyletButtonStyle())
                            .foregroundStyle(KeyletTokens.Colors.danger)
                    }
                }
                .padding(.horizontal, KeyletTokens.Spacing.lg)
                .padding(.bottom, KeyletTokens.Spacing.md)
            }
            HStack {
                Button("Cancel", action: onDone)
                    .buttonStyle(KeyletButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Spacer()
                Button(saving ? "Saving…" : "Save", action: save)
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
            }
            .padding(KeyletTokens.Spacing.lg)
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
        Text(text).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
    }

    private func field<Content: View>(
        _ title: String, focus field: Field, footer: String? = nil, footerIsError: Bool = false,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            label(title).accessibilityHidden(true)
            content()
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .keyletField(focused: focus == field, minHeight: KeyletMetrics.fieldShort)
                .accessibilityLabel(title)
            if let footer {
                Text(footer)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(footerIsError ? AnyShapeStyle(KeyletTokens.Colors.danger) : AnyShapeStyle(KeyletInk2()))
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
                .autocorrectionDisabled().keyletNoAutocapitalization()
                .accessibilityLabel("Password")
                Button { revealed.toggle() } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel(revealed ? "Hide password" : "Show password")
                    .help(revealed ? "Hide password" : "Show password")
                Button(action: generate) { Image(systemName: "dice") }
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel("Generate a password")
                    .help("Generate a password")
            }
            .keyletType(KeyletTokens.Typography.input)
            .padding(.trailing, -8)
            .keyletField(focused: focus == .password)
            if revealed, !password.isEmpty {
                // The field can't style characters, so the revealed secret is also shown with its classes marked.
                Text(secretAttributed(password))
                    .keyletType(KeyletTokens.Typography.secret)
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
                        .keyletType(KeyletTokens.Typography.input)
                        .focused($focus, equals: .url(i))
                        .autocorrectionDisabled().keyletNoAutocapitalization()
                        .accessibilityLabel("Website \(i + 1)")
                    if urls.count > 1 {
                        Button { urls.remove(at: i) } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.plain)
                            .foregroundStyle(KeyletInk2())
                            .accessibilityLabel("Remove website \(i + 1)")
                            .help("Remove website")
                    }
                }
                .keyletField(focused: focus == .url(i), minHeight: KeyletMetrics.fieldShort)
            }
            Button("Add another website", systemImage: "plus") { urls.append("") }
                .buttonStyle(.plain)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
        }
    }

    // MARK: Actions

    private func generate() {
        if let generated = try? Generator.password() {
            password = generated.text
            generatedPassword = generated.text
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
            let saved = await model.save(input, id: editingID, generated: generatedPassword)
            saving = false
            if saved != nil { onDone() } else { loadError = model.errorMessage }
        }
    }
}
