import SwiftUI
import TuckKit

/// Master-password prompt with progress and exponential back-off after repeated failures.
public struct UnlockView: View {
    let model: AppModel
    var compact = false

    @State private var password = ""
    @State private var recovering = false
    @State private var showNoKitNote = false
    @FocusState private var focused: Bool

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
            Text("Tuck is locked")
                .tuckType(TuckTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)

            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
                .focused($focused)
                .tuckField(focused: focused)
                .disabled(model.isWorking)
                .accessibilityLabel("Master password")
                .onSubmit(submit)

            LockoutAware(model: model) { state in
                VStack(spacing: TuckTokens.Spacing.md) {
                    LockoutNotice(state: state, error: model.errorMessage)
                        .multilineTextAlignment(.center)
                    unlockButton(state)
                }
            }

            Button("Forgot your password?") { forgot() }
                .buttonStyle(.plain)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .frame(minHeight: TuckMetrics.control)
                .disabled(model.isWorking)
            if showNoKitNote {
                Text("This vault doesn't have a Recovery Kit, so a forgotten master password can't be recovered. Tuck can't reset it for you.")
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
    }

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
