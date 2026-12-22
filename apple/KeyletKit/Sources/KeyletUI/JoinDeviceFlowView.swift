import SwiftUI
import KeyletKit

/// The words for joining from this device, kept pure so they can be tested.
enum JoinDeviceCopy {
    static let entry = "I already use Keylet on another device"
    static let title = "Join your vault"
    static let codeIntro = "On your other device, open Keylet, go to Devices and choose Add a device."
    static let codeHint = "Type the six words shown on your other device"
    static let codeNote = "Keep both devices on the same network."
    static let searchingTitle = "Looking for your other device…"
    static let confirmIntro = "Does your other device show the same four pictures?"
    static let confirmNote = "Only continue if they match exactly. If they don't, someone else may have your code."
    static let waitingTitle = "Waiting for your other device…"
    static let waitingNote = "Enter your master password there to send the vault."
    static let passwordIntro = "Enter the master password you use on your other device."
    static let joiningTitle = "Opening your vault…"

    /// "A macOS device" / "Your other device".
    static func peerLine(_ peer: String?) -> String {
        guard let peer, !peer.isEmpty else { return "Your other device" }
        return "Your \(peer) device"
    }
}

/// "I already use Keylet on another device": code, pictures, wait, master password. Shown in place of
/// the onboarding steps; `close` goes back to onboarding.
struct JoinDeviceFlowView: View {
    let model: AppModel
    let flow: JoinDeviceModel
    let close: () -> Void

    @State private var code = ""
    @State private var password = ""
    @FocusState private var focused: Field?
    private enum Field { case code, password }

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.title)
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("joinDevice.title")
            stepBody
        }
        .animation(.easeOut(duration: KeyletTokens.Motion.popDuration), value: flow.step)
        .onChange(of: flow.step) { _, new in
            if new == .password { password = ""; focused = .password }
            if new == .cancelled { close() }
        }
        .task { await Task.yield(); focused = .code }
        .onDisappear { password = "" }
    }

    @ViewBuilder private var stepBody: some View {
        switch flow.step {
        case .enterCode: codeStep
        case .searching:
            progress(JoinDeviceCopy.searchingTitle)
            cancelButton
        case .confirm(let sas, let peer): confirmStep(sas: sas, peer: peer)
        case .waiting:
            progress(JoinDeviceCopy.waitingTitle)
            Text(JoinDeviceCopy.waitingNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            cancelButton
        case .password, .joining: passwordStep
        case .done: progress(JoinDeviceCopy.joiningTitle)
        case .failed(let message): failedStep(message)
        case .cancelled: EmptyView()
        }
    }

    private func progress(_ title: String) -> some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            ProgressView().controlSize(.small)
            Text(title).keyletType(KeyletTokens.Typography.body)
        }
    }

    // MARK: Steps

    private var canSearch: Bool { JoinDeviceModel.normalizedCode(code) != nil }

    private var codeStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.codeIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            TextField(JoinDeviceCopy.codeHint, text: $code)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused, equals: .code)
                .keyletField(focused: focused == .code)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                #endif
                .accessibilityLabel(JoinDeviceCopy.codeHint)
                .accessibilityIdentifier("joinDevice.code")
                .onSubmit(search)
            Text(JoinDeviceCopy.codeNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("Back") { flow.cancel() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.back")
            } trailing: {
                Button("Continue", action: search)
                    .keyletPrimaryButton()
                    .disabled(!canSearch)
                    .accessibilityIdentifier("joinDevice.continue")
            }
        }
    }

    private func confirmStep(sas: [String], peer: String?) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.peerLine(peer)).keyletType(KeyletTokens.Typography.title)
            Text(JoinDeviceCopy.confirmIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: KeyletTokens.Spacing.md) {
                ForEach(Array(sas.enumerated()), id: \.offset) { _, emoji in
                    Text(emoji).font(.system(size: 40))
                }
            }
            .frame(maxWidth: .infinity)
            .padding(KeyletTokens.Spacing.lg)
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Four pictures to compare")
            .accessibilityValue(sas.joined(separator: ", "))
            .accessibilityIdentifier("joinDevice.pictures")
            Text(JoinDeviceCopy.confirmNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("They don't match") { flow.theyDontMatch() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.noMatch")
            } trailing: {
                Button("They match") { flow.theyMatch() }
                    .keyletPrimaryButton()
                    .accessibilityIdentifier("joinDevice.match")
            }
        }
    }

    private var canSubmit: Bool { !password.isEmpty && flow.step == .password }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.passwordIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused, equals: .password)
                .keyletField(focused: focused == .password)
                .disabled(flow.step == .joining)
                .accessibilityLabel("Master password")
                .accessibilityIdentifier("joinDevice.password")
                .onSubmit { if canSubmit { submitPassword() } }
            if let error = flow.passwordError {
                Text(error)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.danger)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("joinDevice.error")
            }
            AdaptiveButtonRow {
                Button("Cancel") { flow.cancel() }.buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button(action: submitPassword) {
                    if flow.step == .joining {
                        HStack(spacing: KeyletTokens.Spacing.sm) {
                            ProgressView().controlSize(.small)
                            Text(JoinDeviceCopy.joiningTitle)
                        }
                    } else {
                        Text("Join")
                    }
                }
                .keyletPrimaryButton()
                .disabled(!canSubmit)
                .accessibilityIdentifier("joinDevice.submit")
            }
        }
    }

    private func failedStep(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(message)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.danger)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("joinDevice.error")
            AdaptiveButtonRow {
                Button("Close", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Try Again") { code = ""; flow.restart(); focused = .code }
                    .keyletPrimaryButton()
                    .accessibilityIdentifier("joinDevice.retry")
            }
        }
    }

    private var cancelButton: some View {
        Button("Cancel") { flow.cancel() }
            .buttonStyle(KeyletButtonStyle()).fixedSize()
            .accessibilityIdentifier("joinDevice.cancel")
    }

    private func search() {
        guard canSearch else { return }
        let text = code
        Task { await flow.submit(code: text) }
    }

    private func submitPassword() {
        guard canSubmit else { return }
        let pw = password
        Task {
            if await flow.submit(password: pw) { password = "" } else { focused = .password }
        }
    }
}
