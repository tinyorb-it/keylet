import SwiftUI
import KeyletKit

/// The words around changing the master password, kept pure so they can be tested.
/// Other devices switch at their next unlock (ADR 0003 section 13), and the copy says so.
nonisolated enum PasswordChangeCopy {
    static let beforeNote = "Your other devices switch to the new password after their next unlock. Unlock them once more with your current password."
    static let readOnlyNote = "This device can't send changes, so only its own password changes. Your other devices keep the current one."

    static func summary(_ r: PasswordChangeReport) -> String {
        guard r.sent else {
            return "Password changed on this device only. Your other devices keep the old password. Your Recovery Kit still works."
        }
        var text: String
        switch r.delivered {
        case 0: text = "Password changed."
        case 1: text = "Password changed. Your other device switches to it after its next unlock, which still uses the old password."
        default: text = "Password changed. Your \(r.delivered) other devices switch to it after their next unlock, which still uses the old password."
        }
        switch r.skipped {
        case 0: break
        case 1: text += " One device couldn't get the new password and keeps the old one. Change the password on it too."
        default: text += " \(r.skipped) devices couldn't get the new password and keep the old one. Change the password on each of them too."
        }
        return text + " Your Recovery Kit still works."
    }
}

/// Settings > Password > Change Password. Asks for the current password, then a new one chosen under
/// the onboarding policy, and reports honestly what happens on other devices.
struct ChangePasswordView: View {
    let model: AppModel
    let close: () -> Void

    @State private var old = ""
    @State private var new = ""
    @State private var confirmation = ""
    @State private var report: PasswordChangeReport?
    @FocusState private var focused: Field?
    private enum Field { case old, new, confirm }

    private var check: MasterPasswordCheck { MasterPasswordCheck(password: new, confirmation: confirmation) }
    private var sameAsOld: Bool { !new.isEmpty && new == old }
    private var canSubmit: Bool {
        !old.isEmpty && check.isAcceptable && !sameAsOld && !model.isWorking
    }

    private var strengthLabel: String {
        switch check.score {
        case 0, 1: "Weak"
        case 2: "Fair"
        case 3: "Good"
        default: "Excellent"
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                if let report {
                    done(report)
                } else {
                    form
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError(); focused = .old }
        .adminSheet(model)
        .onChange(of: model.sessionID) { clear(); close() }
        .onDisappear { clear() }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Change Password").keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)

            field("Current password", text: $old, field: .old, id: "changePassword.old")
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }

            field("New password", text: $new, field: .new, id: "changePassword.new")
            if !new.isEmpty {
                StrengthMeter(level: Int(check.score), label: strengthLabel)
                if let message = check.blockingMessage(confirming: false) {
                    warn(message)
                }
            }

            field("Confirm new password", text: $confirmation, field: .confirm, id: "changePassword.confirm")
            if check.showsMismatch { warn("The two passwords don't match.") }
            if sameAsOld { warn("Choose a different password from the current one.") }

            Text(model.canEdit ? PasswordChangeCopy.beforeNote : PasswordChangeCopy.readOnlyNote)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)

            LockoutAware(model: model) { state in
                AdaptiveButtonRow {
                    Button("Cancel", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
                } trailing: {
                    Button(action: submit) {
                        if model.isWorking {
                            HStack(spacing: KeyletTokens.Spacing.sm) {
                                ProgressView().controlSize(.small)
                                Text("Changing…")
                            }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text("Change Password")
                        }
                    }
                    .keyletPrimaryButton()
                    .disabled(!canSubmit || state.isWaiting)
                    .accessibilityIdentifier("changePassword.submit")
                }
            }
        }
    }

    private func done(_ report: PasswordChangeReport) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Label("Password changed", systemImage: "checkmark.circle")
                .keyletType(KeyletTokens.Typography.headline)
                .foregroundStyle(KeyletTokens.Colors.ok)
            Text(PasswordChangeCopy.summary(report))
                .keyletType(KeyletTokens.Typography.body)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("changePassword.summary")
            Button("Done", action: close).keyletPrimaryButton()
        }
    }

    private func warn(_ text: String) -> some View {
        Text(text)
            .keyletType(KeyletTokens.Typography.body)
            .foregroundStyle(KeyletTokens.Colors.warn)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func field(_ title: String, text: Binding<String>, field: Field, id: String) -> some View {
        SecureField(title, text: text)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .focused($focused, equals: field)
            .keyletField(focused: focused == field)
            .disabled(model.isWorking)
            .accessibilityLabel(title)
            .accessibilityIdentifier(id)
            .onSubmit {
                switch field {
                case .old: focused = .new
                case .new: focused = .confirm
                case .confirm: if canSubmit { submit() }
                }
            }
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (o, n) = (old, new)
        Task {
            if let result = await model.changePassword(old: o, new: n) {
                clear()
                report = result
            } else {
                focused = .old
            }
        }
    }

    private func clear() {
        old = ""
        new = ""
        confirmation = ""
    }
}
