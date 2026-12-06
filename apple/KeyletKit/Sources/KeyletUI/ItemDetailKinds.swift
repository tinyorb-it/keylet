import SwiftUI
import KeyletKit

/// The detail pane for any item: picks the view for its kind.
struct ItemDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void

    var body: some View {
        switch item.kind {
        case .login: LoginDetailView(model: model, item: item, onGone: onGone)
        case .note: NoteDetailView(model: model, item: item, onGone: onGone)
        case .card: CardDetailView(model: model, item: item, onGone: onGone)
        case .identity: IdentityDetailView(model: model, item: item, onGone: onGone)
        case .sshKey: SshKeyDetailView(model: model, item: item, onGone: onGone)
        }
    }
}

/// The scrolling column every non-login detail sits in: header, the kind's rows, the collection chips.
private struct DetailScaffold<Rows: View>: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    var secondary: String?
    @ViewBuilder let rows: Rows

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.lg) {
                DetailHeader(item: item, secondary: secondary ?? item.kind.singular)
                rows
                CollectionChips(model: model, item: item)
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: 520, alignment: .leading)
        }
        .modifier(ItemDetailActions(model: model, item: item, onGone: onGone))
    }
}

private func present(_ s: String) -> String? { s.isEmpty ? nil : s }

// MARK: - Secure note

struct NoteDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    @State private var record: NoteRecord?

    var body: some View {
        DetailScaffold(model: model, item: item, onGone: onGone) {
            if let record {
                DetailCard {
                    DetailRowView(title: "Note", spoken: Text(verbatim: record.body)) {
                        Text(record.body.isEmpty ? "This note is empty." : record.body)
                            .keyletType(KeyletTokens.Typography.body)
                            .foregroundStyle(record.body.isEmpty ? AnyShapeStyle(KeyletInk2()) : AnyShapeStyle(KeyletTokens.Colors.ink))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    } trailing: {
                        if !record.body.isEmpty { DetailCopyButton(model: model, label: "Note", text: record.body) }
                    }
                    .accessibilityIdentifier(ItemDetailIDs.selectableRow)
                }
            }
        }
        .task(id: "\(item.id)-\(item.modifiedMs)") { record = await model.note(id: item.id) }
    }
}

// MARK: - Card

struct CardDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    @State private var record: CardRecord?

    var body: some View {
        DetailScaffold(model: model, item: item, onGone: onGone, secondary: secondary) {
            if let r = record {
                DetailCard {
                    if let holder = present(r.holder) { DetailFieldRow(model: model, title: "Cardholder", value: holder) }
                    if let number = present(r.number) {
                        DetailSecretRow(
                            model: model, title: "Number", secret: number, display: CardNumber.grouped(number),
                            mask: "•••• •••• •••• " + r.lastFour)
                    }
                    if r.expiryMonth != nil || r.expiryYear != nil { expiryRow(r) }
                    if let code = present(r.code) { DetailSecretRow(model: model, title: "Security code", secret: code) }
                    if let brand = present(r.brandShown) { DetailFieldRow(model: model, title: "Brand", value: brand) }
                    if let notes = present(r.notes) { DetailFieldRow(model: model, title: "Notes", value: notes) }
                }
            }
        }
        .task(id: "\(item.id)-\(item.modifiedMs)") { record = await model.card(id: item.id) }
    }

    private var secondary: String { item.rowSubtitle.isEmpty ? "Card" : item.rowSubtitle }

    private func expiryRow(_ r: CardRecord) -> some View {
        let text = Self.expiryText(month: r.expiryMonth, year: r.expiryYear)
        let expired = CardDraft.isExpired(month: r.expiryMonth.map(Int.init), year: r.expiryYear.map(Int.init))
        return DetailRowView(title: "Expiry", spoken: Text(verbatim: expired ? "\(text), expired" : text)) {
            VStack(alignment: .leading, spacing: 2) {
                Text(text).keyletType(KeyletTokens.Typography.body).monospacedDigit().textSelection(.enabled)
                if expired {
                    Text("Expired").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                }
            }
        } trailing: {
            DetailCopyButton(model: model, label: "Expiry", text: text)
        }
        .accessibilityIdentifier(ItemDetailIDs.selectableRow)
    }

    /// "04 / 2029"; a missing half shows as a dash.
    static func expiryText(month: UInt8?, year: UInt16?) -> String {
        let m = month.map { String(format: "%02d", Int($0)) } ?? "––"
        let y = year.map { String($0) } ?? "––––"
        return "\(m) / \(y)"
    }
}

// MARK: - Identity

struct IdentityDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    @State private var record: IdentityRecord?

    var body: some View {
        DetailScaffold(model: model, item: item, onGone: onGone, secondary: item.rowSubtitle.isEmpty ? "Identity" : item.rowSubtitle) {
            if let r = record {
                DetailCard {
                    if let name = present(Self.fullName(r)) { DetailFieldRow(model: model, title: "Name", value: name) }
                    if let v = present(r.email) { DetailFieldRow(model: model, title: "Email", value: v) }
                    if let v = present(r.phone) { DetailFieldRow(model: model, title: "Phone", value: v) }
                    if let v = present(r.username) { DetailFieldRow(model: model, title: "Username", value: v) }
                    if let v = present(r.company) { DetailFieldRow(model: model, title: "Company", value: v) }
                    if let v = present(Self.address(r)) { DetailFieldRow(model: model, title: "Address", value: v) }
                    if let v = present(r.nationalId) { DetailSecretRow(model: model, title: "National ID", secret: v) }
                    if let v = present(r.passport) { DetailSecretRow(model: model, title: "Passport", secret: v) }
                    if let v = present(r.license) { DetailSecretRow(model: model, title: "Licence", secret: v) }
                    if let v = present(r.notes) { DetailFieldRow(model: model, title: "Notes", value: v) }
                }
            }
        }
        .task(id: "\(item.id)-\(item.modifiedMs)") { record = await model.identity(id: item.id) }
    }

    static func fullName(_ r: IdentityRecord) -> String {
        [r.nameTitle, r.firstName, r.middleName, r.lastName].filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// Street lines, then "postal city", region, country, one per line.
    static func address(_ r: IdentityRecord) -> String {
        let cityLine = [r.postalCode, r.city].filter { !$0.isEmpty }.joined(separator: " ")
        return [r.address1, r.address2, r.address3, cityLine, r.region, r.country].filter { !$0.isEmpty }.joined(separator: "\n")
    }
}

// MARK: - SSH key

struct SshKeyDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void
    @State private var record: SshKeyRecord?
    @State private var askingPassword = false
    @State private var working = false

    var body: some View {
        DetailScaffold(model: model, item: item, onGone: onGone, secondary: record.map { $0.keyType.isEmpty ? "SSH key" : "SSH key · \($0.keyType)" }) {
            if let r = record {
                DetailCard {
                    if !r.keyType.isEmpty { DetailFieldRow(model: model, title: "Type", value: r.keyType) }
                    if !r.publicKey.isEmpty {
                        DetailFieldRow(model: model, title: "Public key", value: r.publicKey, monospaced: true, lineLimit: 4)
                    }
                    if !r.fingerprint.isEmpty {
                        DetailFieldRow(model: model, title: "Fingerprint", value: r.fingerprint, monospaced: true)
                    }
                    privateKeyRow
                    if !r.notes.isEmpty { DetailFieldRow(model: model, title: "Notes", value: r.notes) }
                }
            }
        }
        .task(id: "\(item.id)-\(item.modifiedMs)") { record = await model.sshKey(id: item.id) }
        .sheet(isPresented: $askingPassword) {
            PrivateKeyPasswordSheet(model: model, itemID: item.id) { askingPassword = false }
        }
    }

    /// The private key never shows on screen: only a copy, and only after Touch ID or the master password.
    private var privateKeyRow: some View {
        let copied = model.isCopied(.privateKey, itemID: item.id)
        return DetailRowView(title: "Private key", spoken: Text(copied ? "Protected, copied" : "Protected")) {
            Text(copied ? "Copied" : "Protected. Copying asks for Touch ID.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(copied ? AnyShapeStyle(KeyletTokens.Colors.ok) : AnyShapeStyle(KeyletInk2()))
        } trailing: {
            Button { copyPrivateKey() } label: {
                CopyIcon(copied: copied, animated: model.lastCopy?.animated ?? true)
            }
            .buttonStyle(KeyletIconButtonStyle())
            .disabled(working)
            .accessibilityLabel("Copy private key")
            .accessibilityValue(copied ? "Copied" : "")
            .help("Copy private key (asks for Touch ID)")
            .accessibilityIdentifier("ssh.copyPrivate")
        }
    }

    private func copyPrivateKey() {
        working = true
        Task {
            let result = await model.copySshPrivateKey(id: item.id)
            working = false
            if result == .needsPassword { askingPassword = true }
        }
    }
}

/// Where Touch ID can't be used: the master password, checked in the core, then the key is copied.
struct PrivateKeyPasswordSheet: View {
    let model: AppModel
    let itemID: String
    let close: () -> Void
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Copy private key").keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
            Text("Touch ID isn't available, so Keylet needs your master password before it copies this key.")
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused)
                .keyletField(focused: focused)
                .disabled(model.isWorking)
                .accessibilityLabel("Master password")
                .onSubmit(submit)
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }
            AdaptiveButtonRow {
                Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                    .keyboardShortcut(.cancelAction)
            } trailing: {
                Button("Copy", action: submit)
                    .keyletPrimaryButton()
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty || model.isWorking)
            }
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(width: 420)
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); focused = true }
        .onChange(of: model.sessionID) { password = ""; close() }
        .onDisappear { password = "" }
    }

    private func submit() {
        guard !password.isEmpty, model.remainingLockout() == 0 else { return }
        let typed = password
        Task {
            let result = await model.copySshPrivateKey(id: itemID, masterPassword: typed)
            password = ""
            if result == .copied { close() } else { focused = true }
        }
    }
}
