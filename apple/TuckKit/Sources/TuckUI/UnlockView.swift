import SwiftUI
import TuckKit
#if os(macOS)
import LocalAuthentication
#endif

/// Master-password prompt with progress and exponential back-off after repeated failures.
public struct UnlockView: View {
    let model: AppModel
    var compact = false

    @State private var password = ""
    @State private var recovering = false
    @State private var showNoKitNote = false
    @FocusState private var focused: Bool
    #if os(macOS)
    @State private var pin = ""
    /// nil follows the default (PIN field when PIN is on and Touch ID isn't); set once the user toggles.
    @State private var pinChoice: Bool?
    @State private var autoTriggered = false
    #endif

    public init(model: AppModel, compact: Bool = false) {
        self.model = model
        self.compact = compact
    }

    public var body: some View {
        if recovering {
            RecoveryView(model: model) { recovering = false; focused = true }
        } else {
            unlock
        }
    }

    private var unlock: some View {
        VStack(spacing: TuckTokens.Spacing.md) {
            Image(systemName: "lock.fill")
                .font(.system(size: compact ? 28 : 36))
                .foregroundStyle(TuckInk2())
                .accessibilityHidden(true)
            Text("Keylet is locked")
                .tuckType(TuckTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)

            #if os(macOS)
            if showsPINField {
                SecureField("PIN", text: $pin)
                    .textFieldStyle(.plain)
                    .tuckType(TuckTokens.Typography.input)
                    .focused($focused)
                    .tuckField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("PIN")
                    .accessibilityIdentifier("unlock.pin")
                    .onSubmit(submitPIN)
            } else {
                passwordField
            }
            if model.quickUnlockLapsed {
                Text("Enter your master password. Keylet asks for it every 14 days.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            #else
            passwordField
            #endif

            LockoutAware(model: model) { state in
                VStack(spacing: TuckTokens.Spacing.md) {
                    LockoutNotice(state: state, error: model.errorMessage)
                        .multilineTextAlignment(.center)
                    #if os(macOS)
                    if showsPINField { pinButton(state) } else { unlockButton(state) }
                    quickButtons(state)
                    #else
                    unlockButton(state)
                    #endif
                }
            }

            Button("Forgot your password?") { forgot() }
                .buttonStyle(.plain)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .frame(minHeight: TuckMetrics.control)
                .disabled(model.isWorking)
            if showNoKitNote {
                Text("This vault doesn't have a Recovery Kit, so a forgotten master password can't be recovered. Keylet can't reset it for you.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: 320)
        .padding(TuckTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .tuckScrollableCentered()
        .background(compact ? Color.clear : TuckTokens.Colors.paper)
        .onAppear { focused = true }
        .task { await model.refreshRecovery() }
        #if os(macOS)
        .task {
            await model.refreshQuickUnlock()
            guard !autoTriggered, offersTouchID, !recovering else { return }
            autoTriggered = true
            await model.quickUnlock(.touchID)
        }
        .onChange(of: model.sessionID) { autoTriggered = false; pin = ""; pinChoice = nil }
        #endif
    }

    private var passwordField: some View {
        SecureField("Master password", text: $password)
            .textFieldStyle(.plain)
            .tuckType(TuckTokens.Typography.input)
            .focused($focused)
            .tuckField(focused: focused)
            .disabled(model.isWorking)
            .accessibilityLabel("Master password")
            .onSubmit(submit)
    }

    #if os(macOS)
    private var offersTouchID: Bool {
        model.quickUnlockAllowed && model.quickUnlock.contains(.touchID) && QuickUnlockStore.isTouchIDAvailable
    }
    private var offersPIN: Bool { model.quickUnlockAllowed && model.quickUnlock.contains(.pin) }
    private var showsPINField: Bool {
        guard offersPIN else { return false }
        return pinChoice ?? !offersTouchID
    }

    private func pinButton(_ state: LockoutState) -> some View {
        Button(action: submitPIN) {
            Group {
                if model.isWorking {
                    HStack(spacing: TuckTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    }
                } else {
                    Text("Unlock")
                }
            }
            .frame(maxWidth: .infinity, minHeight: TuckTokens.Layout.buttonXlHeight - 16)
        }
        .tuckPrimaryButton()
        .disabled(!QuickUnlockPIN.isValid(pin) || model.isWorking || state.isWaiting)
        .accessibilityIdentifier("unlock.pin.submit")
    }

    @ViewBuilder
    private func quickButtons(_ state: LockoutState) -> some View {
        if offersTouchID {
            Button {
                Task { await model.quickUnlock(.touchID) }
            } label: {
                Label("Unlock with Touch ID", systemImage: "touchid")
                    .frame(maxWidth: .infinity, minHeight: TuckMetrics.control)
            }
            .buttonStyle(TuckButtonStyle())
            .disabled(model.isWorking || state.isWaiting)
            .accessibilityLabel("Unlock with Touch ID")
            .accessibilityIdentifier("unlock.touchID")
        }
        if offersPIN {
            Button(showsPINField ? "Use master password" : "Use PIN") {
                pinChoice = !showsPINField
                focused = true
            }
            .buttonStyle(.plain)
            .tuckType(TuckTokens.Typography.body)
            .foregroundStyle(TuckInk2())
            .frame(minHeight: TuckMetrics.control)
            .disabled(model.isWorking)
            .accessibilityIdentifier("unlock.togglePIN")
        }
    }

    private func submitPIN() {
        guard QuickUnlockPIN.isValid(pin), !model.isWorking else { return }
        let value = pin
        Task {
            await model.quickUnlock(.pin, pin: value)
            pin = ""
            if model.phase != .unlocked { focused = true }
        }
    }
    #endif

    private func forgot() {
        if model.hasRecovery {
            model.clearError()
            password = ""
            recovering = true
        } else {
            showNoKitNote.toggle()
        }
    }

    /// Refused (disabled, with the countdown on it) while the back-off runs.
    private func unlockButton(_ state: LockoutState) -> some View {
        // TODO(Face ID): offer biometric unlock here (needs the keychain-wrapped key, a team and entitlements).
        Button(action: submit) {
            Group {
                if case .waiting(let seconds) = state {
                    Text("Try again in \(seconds) s")
                } else if model.isWorking {
                    HStack(spacing: TuckTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    }
                } else {
                    Text("Unlock")
                }
            }
            .frame(maxWidth: .infinity, minHeight: TuckTokens.Layout.buttonXlHeight - 16)
        }
        .tuckPrimaryButton()
        .disabled(password.isEmpty || model.isWorking || state.isWaiting)
    }

    private func submit() {
        guard !password.isEmpty, !model.isWorking, model.remainingLockout() == 0 else { return }
        let pw = password
        Task {
            await model.unlock(password: pw)
            if model.phase == .unlocked { password = "" } else { focused = true }
        }
    }
}
