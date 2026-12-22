import Foundation
import KeyletKit
import SwiftUI

/// The words for going back to a vault this device used before (ADR 0014).
public enum RestoreVaultCopy {
    public static let entry = "Restore a previous vault"
    public static let title = "Restore a previous vault"
    public static let explanation = "Open a vault this device used before. The vault you're using now is kept in its place."
    public static let choose = "Which vault"
    public static let password = "That vault's master password"
    public static let warning = "If another device removed this one from that vault, restoring it can permanently erase both vaults from this device, including anything not synced to another device."
    public static let proceed = "Restore vault"
    public static let working = "Restoring the vault…"
    public static let doneTitle = "Previous vault restored"

    /// A kept vault in the list and in messages: date and time.
    public static func label(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .shortened)
    }

    public static func doneMessage(_ date: Date?) -> String {
        let which = date.map { "the vault from \(label($0))" } ?? "your previous vault"
        return "You're now using \(which). The vault you were using is kept, and you can switch back to it the same way."
    }
}

#if os(iOS)
/// Pick a kept vault and type its master password.
struct RestoreVaultSheet: View {
    let model: AppModel
    let close: () -> Void

    @State private var selection: UUID?
    @State private var password = ""
    @FocusState private var focused: Bool

    /// The picked vault, or the newest one.
    private var selected: UUID? {
        model.previousVaults.first { $0.id == selection }?.id ?? model.previousVaults.first?.id
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(RestoreVaultCopy.title)
                    .keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("restoreVault.title")
                text(RestoreVaultCopy.explanation)
                list
                SecureField(RestoreVaultCopy.password, text: $password)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($focused)
                    .keyletField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel(RestoreVaultCopy.password)
                    .accessibilityIdentifier("restoreVault.password")
                    .onSubmit(proceed)
                text(RestoreVaultCopy.warning)
                    .foregroundStyle(KeyletInk2())
                    .accessibilityIdentifier("restoreVault.warning")
                if model.isWorking {
                    ProgressView(RestoreVaultCopy.working)
                        .keyletType(KeyletTokens.Typography.body)
                }
                LockoutAware(until: { selected.flatMap { model.lockedOutUntil(forPrevious: $0) } }) { state in
                    VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                        LockoutNotice(state: state, error: model.errorMessage)
                        AdaptiveButtonRow {
                            Button("Cancel", action: close)
                                .buttonStyle(KeyletButtonStyle())
                                .fixedSize()
                                .disabled(model.isWorking)
                        } trailing: {
                            Button(RestoreVaultCopy.proceed, action: proceed)
                                .keyletPrimaryButton()
                                .disabled(!canContinue || isWaiting(state))
                                .accessibilityIdentifier("restoreVault.continue")
                        }
                    }
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .interactiveDismissDisabled(model.isWorking)
        .onAppear { model.clearError() }
        .onDisappear { password = "" }
    }

    @ViewBuilder private var list: some View {
        text(RestoreVaultCopy.choose)
            .accessibilityAddTraits(.isHeader)
        ForEach(Array(model.previousVaults.enumerated()), id: \.element.id) { index, vault in
            Button {
                selection = vault.id
                model.clearError()
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: KeyletTokens.Spacing.md) {
                    Image(systemName: vault.id == selected ? "checkmark.circle.fill" : "circle")
                        .accessibilityHidden(true)
                    text(RestoreVaultCopy.label(vault.date))
                }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(model.isWorking)
            .accessibilityAddTraits(vault.id == selected ? .isSelected : [])
            .accessibilityIdentifier("restoreVault.vault.\(index)")
        }
    }

    private func text(_ string: String) -> some View {
        Text(string)
            .keyletType(KeyletTokens.Typography.body)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func isWaiting(_ state: LockoutState) -> Bool {
        if case .waiting = state { return true }
        return false
    }

    private var canContinue: Bool { !password.isEmpty && selected != nil && !model.isWorking }

    private func proceed() {
        guard canContinue, let id = selected else { return }
        let typed = password
        password = ""
        Task {
            if await model.restorePrevious(id, password: typed) { close() }
        }
    }
}
#endif
