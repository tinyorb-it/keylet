import SwiftUI
import TuckKit

/// First run: welcome, choose a master password, confirm, create.
public struct OnboardingView: View {
    let model: AppModel

    private enum Step { case welcome, choose, confirm, kit }

    @State private var step = Step.welcome
    @State private var password = ""
    @State private var confirmation = ""
    @State private var revealed = false
    /// The Recovery Kit, held in view state only, from creation until this step is done.
    @State private var kit: String?
    @FocusState private var focused: Field?
    private enum Field { case password, confirm }

    public init(model: AppModel) { self.model = model }

    private var check: MasterPasswordCheck {
        MasterPasswordCheck(password: password, confirmation: confirmation)
    }

    public var body: some View {
        VStack(spacing: TuckTokens.Spacing.lg) {
            switch step {
            case .welcome: welcome
            case .choose: choose
            case .confirm: confirm
            case .kit:
                if let kit { KitFlowView(kit: kit, onFinish: finish) }
            }
        }
        .frame(maxWidth: 400)
        .padding(TuckMetrics.pageMargin)
        #if os(macOS)
        // Welcome is centred; the form steps hang from a fixed top inset so their content never shifts as
        // messages and the strength meter appear.
        .padding(.top, step == .welcome ? 0 : TuckTokens.Spacing.xl * 2)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: step == .welcome ? .center : .top)
        #else
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        #endif
        .tuckScrollableCentered()
        .background(TuckTokens.Colors.paper.ignoresSafeArea())
        .onDisappear { kit = nil }
        #if DEBUG
        .task(id: model.debugOnboardingKit) {
            if let debugKit = model.debugOnboardingKit {
                kit = debugKit
                step = .kit
                model.debugOnboardingKit = nil
            }
        }
        #endif
    }

    // MARK: Steps

    private var welcome: some View {
        VStack(spacing: TuckTokens.Spacing.lg) {
            Image(systemName: "lock.rectangle.stack")
                .font(.system(size: 44, weight: .regular))
                .foregroundStyle(TuckTokens.Colors.liningInk)
                .accessibilityHidden(true)
            Text("Welcome to Keylet")
                .tuckType(TuckTokens.Typography.display)
                .accessibilityAddTraits(.isHeader)
            Text("Your passwords and codes, kept safe on this \(DeviceInfo.kind.replacingOccurrences(of: "This ", with: "")). Nothing is sent anywhere, and nobody else can read them.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .multilineTextAlignment(.center)
            Button("Get started") { step = .choose }
                .tuckPrimaryButton()
                .keyboardShortcut(.defaultAction)
        }
    }

    private var choose: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Choose a master password")
                .tuckType(TuckTokens.Typography.headline)
            Text("It's the one password you'll need to remember. Make it long: a few unrelated words works well. Keylet can't reset it for you.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)

            passwordField("Master password", text: $password, field: .password)

            if !password.isEmpty {
                StrengthMeter(level: Int(check.score), label: strengthLabel)
            }
            if !password.isEmpty, let message = check.blockingMessage(confirming: false) {
                Text(message)
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }

            AdaptiveButtonRow {
                Button("Suggest a passphrase", systemImage: "wand.and.stars", action: suggest)
                    .buttonStyle(TuckButtonStyle())
                    .help("Fill in a strong, easy-to-type passphrase")
                    .fixedSize()
            } trailing: {
                Toggle("Show", isOn: $revealed)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
                    .tuckType(TuckTokens.Typography.body)
                    .fixedSize()
            }

            AdaptiveButtonRow {
                Button("Back") { step = .welcome }.buttonStyle(TuckButtonStyle()).fixedSize()
            } trailing: {
                Button("Continue") { step = .confirm }
                    .tuckPrimaryButton()
                    .disabled(!(check.isLongEnough && check.isStrongEnough))
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.top, TuckTokens.Spacing.sm)
        }
        .task { await Task.yield(); focused = .password }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
            Text("Type it once more")
                .tuckType(TuckTokens.Typography.headline)
            Text("So we know you got it right. Write it down somewhere safe if you need to.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
            passwordField("Confirm master password", text: $confirmation, field: .confirm)
            if check.showsMismatch {
                Text("The two passwords don't match.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
            }
            if let error = model.errorMessage {
                Text(error).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.danger)
            }
            AdaptiveButtonRow {
                Button("Back") { step = .choose; confirmation = "" }
                    .buttonStyle(TuckButtonStyle()).fixedSize()
                    .disabled(model.isWorking)
            } trailing: {
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text("Setting up your vault…").tuckType(TuckTokens.Typography.body)
                }
                Button("Create vault") { create() }
                    .tuckPrimaryButton()
                    .disabled(!check.isAcceptable || model.isWorking)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.top, TuckTokens.Spacing.sm)
        }
        .task { await Task.yield(); focused = .confirm }
    }

    // MARK: Parts

    private func passwordField(_ title: String, text: Binding<String>, field: Field) -> some View {
        Group {
            if revealed && field == .password {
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
        .onSubmit {
            switch field {
            case .password: if check.isLongEnough && check.isStrongEnough { step = .confirm }
            case .confirm: if check.isAcceptable && !model.isWorking { create() }
            }
        }
    }

    private var strengthLabel: String {
        switch check.score {
        case 0, 1: "Weak"
        case 2: "Fair"
        case 3: "Good"
        default: "Excellent"
        }
    }

    private func suggest() {
        if let generated = try? Generator.passphrase(PassphraseOptions(words: 5, separator: "-", capitalize: false, includeNumber: false)) {
            password = generated.text
            revealed = true
        }
    }

    private func create() {
        let pw = password
        Task {
            guard let created = await model.beginVault(password: pw) else { return }
            password = ""
            confirmation = ""
            kit = created
            step = .kit
        }
    }

    private func finish() {
        Task {
            await model.completeOnboarding()
            kit = nil
        }
    }
}
