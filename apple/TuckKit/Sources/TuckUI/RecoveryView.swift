import SwiftUI
import TuckKit

/// "Forgot your password?": type the Recovery Kit, choose a new master password, then offer a fresh kit.
/// Everything typed lives in this view's state and is cleared when it goes away or the vault locks.
struct RecoveryView: View {
    let model: AppModel
    let close: () -> Void

    private enum Step { case kit, password, done, newKit(String) }

    @State private var step = Step.kit
    @State private var kitText = ""
    @State private var password = ""
    @State private var confirmation = ""
    @State private var revealed = false
    @State private var makingKit = false
    @State private var rotation: RecoveryKitRotation?
    @State private var kitError: String?
    @FocusState private var focused: Field?
    private enum Field { case kit, password, confirm }

    private var check: MasterPasswordCheck {
        MasterPasswordCheck(password: password, confirmation: confirmation)
    }
    private var feedback: RecoveryKit.Feedback {
        RecoveryKit.feedback(for: VaultService.checkKit(kitText))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            switch step {
            case .kit: kitStep
            case .password: passwordStep
            case .done: doneStep
            case .newKit(let kit):
                if let kitError {
                    Text(kitError).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.danger)
                }
                KitFlowView(kit: kit, replacing: true, onSkip: { skipNewKit() }) { storeNewKit() }
            }
        }
        .frame(maxWidth: 400)
        .padding(TuckMetrics.pageMargin)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .tuckScrollableCentered()
        .background(TuckTokens.Colors.paper)
        .onChange(of: model.sessionID) { reset() }
        .onDisappear { clear() }
    }

    // MARK: Steps

    private var kitStep: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Use your Recovery Kit").tuckType(TuckTokens.Typography.headline)
            Text("Type the code from your Recovery Kit. Capitals and dashes don't matter, and you can paste it.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)

            TextField("Recovery Kit", text: $kitText)
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced, weight: .medium))
                .tuckNoAutocapitalization()
                .autocorrectionDisabled()
                .focused($focused, equals: .kit)
                .tuckField(focused: focused == .kit)
                .accessibilityLabel("Recovery Kit")
                .onChange(of: kitText) {
                    let formatted = RecoveryKit.formatted(kitText)
                    if formatted != kitText { kitText = formatted }
                    model.clearError()
                }
                .onSubmit { if feedback == .valid { step = .password } }

            kitFeedback

            AdaptiveButtonRow {
                Button("Back", action: close).buttonStyle(TuckButtonStyle()).fixedSize()
            } trailing: {
                Button("Continue") { step = .password }
                    .tuckPrimaryButton()
                    .disabled(feedback != .valid)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.top, TuckTokens.Spacing.sm)
        }
        .onAppear { focused = .kit }
    }

    @ViewBuilder private var kitFeedback: some View {
        if let error = model.errorMessage {
            Text(error).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.danger)
        } else {
            switch feedback {
            case .hint(let text):
                Text(text).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
            case .problem(let text):
                Text(text).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.warn)
            case .valid:
                Label("That looks right.", systemImage: "checkmark.circle")
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.ok)
            }
        }
    }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Choose a new master password").tuckType(TuckTokens.Typography.headline)
            Text("It replaces your old one on this device. Make it long: a few unrelated words works well.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)

            passwordField("New master password", text: $password, field: .password)
            if !password.isEmpty {
                StrengthMeter(level: Int(check.score), label: strengthLabel)
            }
            if !password.isEmpty, let message = check.blockingMessage(confirming: false) {
                Text(message).tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            passwordField("Confirm new master password", text: $confirmation, field: .confirm)
            if !confirmation.isEmpty, !check.matchesConfirmation {
                Text("The two passwords don't match.").tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
            }
            Toggle("Show", isOn: $revealed)
                #if os(macOS)
                .toggleStyle(.checkbox)
                #endif
                .tuckType(TuckTokens.Typography.body)
                .fixedSize()
            if let error = model.errorMessage {
                Text(error).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.danger)
            }

            AdaptiveButtonRow {
                Button("Back") { step = .kit }
                    .buttonStyle(TuckButtonStyle()).fixedSize()
                    .disabled(model.isWorking)
            } trailing: {
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text("Unlocking…").tuckType(TuckTokens.Typography.body)
                }
                Button("Set password and unlock") { recover() }
                    .tuckPrimaryButton()
                    .disabled(!check.isAcceptable || model.isWorking)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.top, TuckTokens.Spacing.sm)
        }
        .onAppear { focused = .password }
    }

    private var doneStep: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Image(systemName: "checkmark.circle")
                .font(.system(size: 36))
                .foregroundStyle(TuckTokens.Colors.ok)
                .accessibilityHidden(true)
            Text("You're back in").tuckType(TuckTokens.Typography.headline)
            Text("Your old master password no longer works on this device. Use the new one from now on.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            Text("You just used your Recovery Kit, so it's a good moment to make a fresh one. The old kit will stop working.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            if let error = model.errorMessage {
                Text(error).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.danger)
            }
            AdaptiveButtonRow {
                Button("Not now") { finish() }
                    .buttonStyle(TuckButtonStyle()).fixedSize()
                    .disabled(makingKit)
            } trailing: {
                if makingKit { ProgressView().controlSize(.small) }
                Button("Make a new Recovery Kit") { makeKit() }
                    .tuckPrimaryButton()
                    .disabled(makingKit)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    // MARK: Parts

    private func passwordField(_ title: String, text: Binding<String>, field: Field) -> some View {
        Group {
            if revealed {
                TextField(title, text: text).monospaced()
            } else {
                SecureField(title, text: text)
            }
        }
        .textFieldStyle(.plain)
        .tuckType(TuckTokens.Typography.input)
        .focused($focused, equals: field)
        .tuckField(focused: focused == field)
        .accessibilityLabel(title)
    }

    private var strengthLabel: String {
        switch check.score {
        case 0, 1: "Weak"
        case 2: "Fair"
        case 3: "Good"
        default: "Excellent"
        }
    }

    // MARK: Actions

    private func recover() {
        let kit = kitText
        let pw = password
        Task {
            switch await model.recover(kit: kit, newPassword: pw) {
            case nil:
                clear()
                step = .done
            case .wrongRecoveryKey?, .invalidRecoveryKey?, .noRecovery?:
                password = ""
                confirmation = ""
                step = .kit
            default:
                break
            }
        }
    }

    /// The new kit is made but not stored; the kit just used keeps working until the person confirms the new one.
    private func makeKit() {
        makingKit = true
        kitError = nil
        let flow = RecoveryKitRotation(model: model, replacing: true, requirePassword: false, warn: false)
        rotation = flow
        Task {
            defer { makingKit = false }
            await flow.start()
            if case .kit(let kit) = flow.stage { step = .newKit(kit) }
        }
    }

    private func storeNewKit() {
        guard let flow = rotation else { return }
        Task {
            await flow.confirmSaved()
            if flow.stage == .done { finish() } else { kitError = flow.commitError }
        }
    }

    private func skipNewKit() {
        Task {
            await rotation?.cancel()
            finish()
        }
    }

    private func finish() {
        Task {
            await model.completeRecovery()
            clear()
        }
    }

    private func clear() {
        rotation?.cancelInBackground()
        kitText = ""
        password = ""
        confirmation = ""
    }

    /// The vault locked while this screen was up: drop everything and go back to the unlock screen.
    private func reset() {
        clear()
        step = .kit
        close()
    }
}
