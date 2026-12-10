import SwiftUI
import KeyletKit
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
    @Environment(\.pocketPresentation) private var presentation
    @State private var pin = ""
    /// nil follows the default (PIN field when PIN is on and Touch ID isn't); set once the user toggles.
    @State private var pinChoice: Bool?
    @State private var autoTriggered = false
    #endif

    public init(model: AppModel, compact: Bool = false) {
        self.model = model
        self.compact = compact
    }

    /// "Locked from Office Mac at 14:02." (ADR 0008 §2).
    static func remoteLockText(_ notice: RemoteLock) -> String {
        let who = notice.deviceName.map { "Locked from \($0)" } ?? "Locked from another device"
        return who + " at " + notice.at.formatted(date: .omitted, time: .shortened) + "."
    }

    public var body: some View {
        if recovering {
            RecoveryView(model: model) { recovering = false; focused = true }
        } else {
            unlock
        }
    }

    private var unlock: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Image(systemName: "lock.fill")
                .font(.system(size: compact ? 28 : 36))
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Text("Keylet is locked")
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
            if let notice = model.remoteLockNotice {
                Text(Self.remoteLockText(notice))
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("unlock.lockedFrom")
            }

            #if os(macOS)
            if showsPINField {
                SecureField("PIN", text: $pin)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($focused)
                    .keyletField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("PIN")
                    .accessibilityIdentifier("unlock.pin")
                    .onSubmit(submitPIN)
            } else {
                passwordField
            }
            if model.quickUnlockLapsed {
                Text(model.needsPasswordAfterRestart
                     ? "Enter your master password. Your Mac restarted, and you asked Keylet to check once after that."
                     : "Enter your master password. Keylet asks for it every 14 days.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            #else
            passwordField
            #endif

            LockoutAware(model: model) { state in
                VStack(spacing: KeyletTokens.Spacing.md) {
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
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .frame(minHeight: KeyletMetrics.control)
                .disabled(model.isWorking)
            if showNoKitNote {
                Text("This vault doesn't have a Recovery Kit, so a forgotten master password can't be recovered. Keylet can't reset it for you.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: 320)
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .keyletScrollableCentered()
        .background(compact ? Color.clear : KeyletTokens.Colors.paper)
        .onAppear { focused = true }
        .task { await model.refreshRecovery() }
        #if os(macOS)
        // The Pocket's view lives on while its panel is hidden, so it must not raise a Touch ID prompt nobody asked
        // for (every lock used to). It asks once per lock, when the panel is actually shown.
        .task(id: askingAllowed) {
            await model.refreshQuickUnlock()
            guard askingAllowed, !autoTriggered, offersTouchID, !recovering else { return }
            autoTriggered = true
            await model.quickUnlock(.touchID)
        }
        .onChange(of: model.sessionID) { autoTriggered = false; pin = ""; pinChoice = nil }
        #endif
    }

    private var passwordField: some View {
        SecureField("Master password", text: $password)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .focused($focused)
            .keyletField(focused: focused)
            .disabled(model.isWorking)
            .accessibilityLabel("Master password")
            .onSubmit(submit)
    }

    #if os(macOS)
    /// The vault window asks as soon as it shows; the Pocket only while its panel is visible.
    private var askingAllowed: Bool { !compact || presentation.isVisible }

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
                    HStack(spacing: KeyletTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    }
                } else {
                    Text("Unlock")
                }
            }
            .frame(maxWidth: .infinity, minHeight: KeyletTokens.Layout.buttonXlHeight - 16)
        }
        .keyletPrimaryButton()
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
                    .frame(maxWidth: .infinity, minHeight: KeyletMetrics.control)
            }
            .buttonStyle(KeyletButtonStyle())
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
            .keyletType(KeyletTokens.Typography.body)
            .foregroundStyle(KeyletInk2())
            .frame(minHeight: KeyletMetrics.control)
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
                    HStack(spacing: KeyletTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    }
                } else {
                    Text("Unlock")
                }
            }
            .frame(maxWidth: .infinity, minHeight: KeyletTokens.Layout.buttonXlHeight - 16)
        }
        .keyletPrimaryButton()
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
