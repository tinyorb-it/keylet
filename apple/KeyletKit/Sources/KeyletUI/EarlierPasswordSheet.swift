import SwiftUI
import KeyletKit

/// ADR 0013 3g (O1): an upgrade invite sealed under the master password this device used before. Asks once for
/// that password (and the current one, which keeps the upgrade's keys). Neither is kept after the call.
struct EarlierPasswordSheet: View {
    let model: AppModel
    let close: () -> Void

    @State private var current = ""
    @State private var earlier = ""
    @State private var done = false
    @FocusState private var focus: Field?

    private enum Field { case current, earlier }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(VaultProtectionText.earlierTitle).keyletType(KeyletTokens.Typography.headline)
                if done {
                    Label(VaultProtectionText.earlierDone, systemImage: "checkmark.shield")
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletTokens.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Done", action: close).keyletPrimaryButton()
                        .accessibilityIdentifier("earlierPassword.done")
                } else {
                    form
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); focus = .current }
        .onChange(of: model.sessionID) { close() }
        .onDisappear { current = ""; earlier = "" }
        .accessibilityIdentifier("earlierPassword.sheet")
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(VaultProtectionText.earlierDetail)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            field(VaultProtectionText.earlierCurrentField, text: $current, field: .current, id: "earlierPassword.current")
            field(VaultProtectionText.earlierPreviousField, text: $earlier, field: .earlier, id: "earlierPassword.previous")
            LockoutAware(model: model) { state in
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                    LockoutNotice(state: state, error: model.errorMessage)
                    AdaptiveButtonRow {
                        Button(VaultProtectionText.notNow) {
                            model.dismissEarlierPassword()
                            close()
                        }
                        .buttonStyle(KeyletButtonStyle()).fixedSize()
                        .accessibilityIdentifier("earlierPassword.notNow")
                    } trailing: {
                        Button(action: submit) {
                            if case .waiting(let seconds) = state { Text("Try again in \(seconds) s") } else {
                                Text(VaultProtectionText.earlierSubmit)
                            }
                        }
                        .keyletPrimaryButton()
                        .disabled(current.isEmpty || earlier.isEmpty || model.isWorking || state.isWaiting)
                        .accessibilityIdentifier("earlierPassword.submit")
                    }
                }
            }
        }
    }

    private func field(_ label: String, text: Binding<String>, field: Field, id: String) -> some View {
        SecureField(label, text: text)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .focused($focus, equals: field)
            .keyletField(focused: focus == field)
            .disabled(model.isWorking)
            .accessibilityLabel(label)
            .accessibilityIdentifier(id)
            .onSubmit { if field == .current { focus = .earlier } else { submit() } }
    }

    private func submit() {
        guard !current.isEmpty, !earlier.isEmpty, !model.isWorking, model.remainingLockout() == 0 else { return }
        let (c, e) = (current, earlier)
        Task {
            if await model.openInviteWithEarlierPassword(password: c, earlierPassword: e) {
                current = ""
                earlier = ""
                done = true
            } else {
                focus = .earlier
            }
        }
    }
}
