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

            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
                .focused($focused)
                .padding(.horizontal, TuckTokens.Spacing.md)
                .frame(minHeight: TuckMetrics.field)
                .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.button))
                .disabled(model.isWorking)
                .accessibilityLabel("Master password")
                .onSubmit(submit)

            status

            // TODO(Face ID): offer biometric unlock here (needs the keychain-wrapped key, a team and entitlements).
            Button(action: submit) {
                if model.isWorking {
                    HStack(spacing: TuckTokens.Spacing.sm) {
                        ProgressView().controlSize(.small)
                        Text("Unlocking…")
                    }
                } else {
                    Text("Unlock")
                }
            }
            .tuckPrimaryButton()
            .disabled(password.isEmpty || model.isWorking)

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

    @ViewBuilder private var status: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let wait = Int(model.remainingLockout().rounded(.up))
            if wait > 0 {
                Text("Too many tries. You can try again in \(wait) second\(wait == 1 ? "" : "s").")
                    .foregroundStyle(TuckTokens.Colors.warn)
            } else if let error = model.errorMessage {
                Text(error).foregroundStyle(TuckTokens.Colors.danger)
            } else {
                Text(" ").accessibilityHidden(true)
            }
        }
        .tuckType(TuckTokens.Typography.body)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minHeight: 18)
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
