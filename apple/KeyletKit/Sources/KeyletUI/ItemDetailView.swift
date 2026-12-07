import SwiftUI
import KeyletKit

/// Everything about one login: fields with copy buttons, reveal, live code, edit and trash.
/// Shared by the macOS detail pane and the iOS detail screen (`ItemDetailView` picks the view for the kind).
struct LoginDetailView: View {
    let model: AppModel
    let item: ItemSummary
    let onGone: () -> Void

    @State private var record: LoginRecord?
    @State private var history: [HistorySection] = []
    @State private var revealed = false
    @State private var ticker = CodeTicker()
    @State private var flash = CopyFlash()
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.lg) {
                HStack(spacing: KeyletTokens.Spacing.lg) {
                    ItemIcon(item: item, size: 56)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.title).keyletType(KeyletTokens.Typography.display)
                        if let host = item.primaryHost {
                            Text(host).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        }
                    }
                    Spacer()
                }

                if let record {
                    VStack(spacing: 1) {
                        if !record.username.isEmpty { fieldRow("Username", record.username) }
                        if !(record.password.isEmpty && record.passkey != nil) { secretRow(record.password) }
                        if item.hasTotp { codeRow }
                        if let pk = record.passkey { passkeyRow(pk) }
                        ForEach(record.urls, id: \.self) { fieldRow("Website", $0) }
                        if !record.notes.isEmpty { fieldRow("Notes", record.notes) }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))

                    if !history.isEmpty {
                        AccountHistoryCard(model: model, itemID: item.id, sections: history,
                                           canRestore: model.canEdit && !item.trashed)
                    } else if !model.accountHistoryOn {
                        AccountHistoryOffNote()
                    }
                }

                #if os(iOS)
                actions
                #endif
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: 520, alignment: .leading)
        }
        .task(id: "\(item.id)-\(item.modifiedMs)-\(model.historyRevision)") {
            revealed = false
            record = await model.login(id: item.id)
            history = await model.itemHistory(id: item.id)
        }
        .liveCodes(ticker, ids: item.hasTotp && !item.trashed ? [item.id] : [], model: model)
        .onChange(of: scenePhase) { if scenePhase != .active { revealed = false } }
        .modifier(ItemDetailActions(model: model, item: item, onGone: onGone))
    }

    #if os(iOS)
    @ViewBuilder private var actions: some View {
        if item.trashed {
            ActionStack {
                Button("Restore", systemImage: "arrow.uturn.backward") {
                    Task { await model.restore(id: item.id); onGone() }
                }
                .keyletPrimaryButton()
                .disabled(!model.canEdit)
                Button("Delete Forever", systemImage: "trash", role: .destructive) { model.deleteForeverRequest = .init(id: item.id) }
                    .disabled(!model.canEdit)
                    .buttonStyle(KeyletButtonStyle())
                    .foregroundStyle(KeyletTokens.Colors.danger)
                    .fixedSize()
            }
        } else {
            ActionStack {
                Button("Edit", systemImage: "pencil") { model.editorRequest = .edit(item.id) }
                    .keyletPrimaryButton()
                    .disabled(!model.canEdit)
                Button("Move to Trash", systemImage: "trash") {
                    Task { await model.trash(id: item.id); onGone() }
                }
                .disabled(!model.canEdit)
                .buttonStyle(KeyletButtonStyle())
                .fixedSize()
            }
        }
    }

    #endif

    /// With `spoken`, caption and value read as one element ("Username", value); without it the value keeps its own element.
    private func rowChrome<V: View>(_ title: String, spoken: Text? = nil, @ViewBuilder _ value: () -> V, trailing: () -> some View) -> some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                    .accessibilityHidden(true)
                value()
            }
            .modifier(SpokenField(title: title, value: spoken))
            Spacer(minLength: 0)
            trailing()
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill())
        .accessibilityElement(children: .contain)
    }

    private func copyButton(_ label: String, _ text: String) -> some View {
        Button { model.copyText(text); flash.fire(label) } label: {
            CopyIcon(copied: flash.isActive(label), animated: flash.animated)
        }
            .buttonStyle(KeyletIconButtonStyle())
            .accessibilityLabel("Copy \(label.lowercased())")
            .accessibilityValue(flash.isActive(label) ? "Copied" : "")
            .help("Copy \(label.lowercased())")
    }

    private func fieldRow(_ title: String, _ value: String) -> some View {
        rowChrome(title, spoken: Text(verbatim: value)) {
            Text(value).keyletType(KeyletTokens.Typography.body).textSelection(.enabled)
        } trailing: {
            copyButton(title, value)
        }
        .accessibilityIdentifier(ItemDetailIDs.selectableRow)
    }

    /// Always the same length, so the mask never reveals how long the password is.
    private static let mask = String(repeating: "•", count: 12)

    private func secretRow(_ password: String) -> some View {
        rowChrome("Password", spoken: revealed ? Text(verbatim: password).speechSpellsOutCharacters() : Text("Hidden")) {
            Text(revealed ? secretAttributed(password) : AttributedString(Self.mask))
                .keyletType(KeyletTokens.Typography.secret)
                .textSelection(.enabled)
        } trailing: {
            HStack(spacing: 2) {
                Button { revealed.toggle(); Haptics.play(.toggle) } label: { Image(systemName: revealed ? "eye.slash" : "eye") }
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel(revealed ? "Hide password" : "Show password")
                    .help(revealed ? "Hide password" : "Show password")
                copyButton("Password", password)
            }
        }
        .accessibilityIdentifier(ItemDetailIDs.selectableRow)
    }

    /// Read-only: names the site and account, never the key.
    private func passkeyRow(_ pk: PasskeyInfo) -> some View {
        let account = !pk.userName.isEmpty ? pk.userName : pk.userDisplayName
        let value = account.isEmpty ? pk.rpId : "\(pk.rpId) · \(account)"
        let spoken = account.isEmpty ? "for \(pk.rpId)" : "for \(pk.rpId), account \(account)"
        return rowChrome("Passkey", spoken: Text(verbatim: spoken)) {
            Text(value).keyletType(KeyletTokens.Typography.body)
        } trailing: {
            Image(systemName: "person.badge.key").foregroundStyle(KeyletInk2()).accessibilityHidden(true)
        }
        .accessibilityIdentifier("detail.passkey")
    }

    private var codeRow: some View {
        let copied = model.isCopied(.code, itemID: item.id)
        return rowChrome("One-time code") {
            // The code is the control: click it and it reads "Copied" for 1.5 s (no copy icon, #22).
            Button { Task { await model.copy(.code, itemID: item.id) } } label: {
                LiveCodeLabel(code: ticker.codes[item.id], style: KeyletTokens.Typography.headline,
                              copied: copied, animated: model.lastCopy?.animated ?? true)
            }
            .buttonStyle(CodeCopyStyle())
            .padding(.leading, -KeyletTokens.Spacing.sm)
            .disabled(ticker.codes[item.id] == nil)
            .accessibilityLabel("Copy code")
            .accessibilityValue(copied ? "Copied" : ticker.codes[item.id].map(spokenCode) ?? "Loading")
            .help("Copy code")
        } trailing: {
            EmptyView()
        }
    }
}

private struct SpokenField: ViewModifier {
    let title: String
    let value: Text?
    func body(content: Content) -> some View {
        if let value {
            let spoken = content.accessibilityElement(children: .ignore).accessibilityLabel(title).accessibilityValue(value)
            #if os(macOS)
            // Without a trait the Mac exposes this element with no role, which the accessibility audit rejects.
            spoken.accessibilityAddTraits(.isStaticText)
            #else
            spoken
            #endif
        } else {
            content
        }
    }
}

/// Buttons in a row, primary first; stacked when they don't fit side by side (large text sizes, narrow phones).
private struct ActionStack<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack { content; Spacer() }
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) { content }
        }
    }
}
