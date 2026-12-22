import SwiftUI
import KeyletKit

/// The words for joining from this device, kept pure so they can be tested.
enum JoinDeviceCopy {
    static let entry = "I already use Keylet on another device"
    static let title = "Join your vault"
    static let codeIntro = "On your other device, open Keylet, go to Devices and choose Add a device."
    static let scanIntro = "On your other device, open Keylet, go to Devices and choose Add a device. Then point this camera at the code."
    static let useWords = "Type Six Words Instead"
    static let useCamera = "Scan the Code"
    static let wrongQR = "That isn't a Keylet pairing code. Scan the one under Add a device on your other device."
    static let cameraDenied = "Allow the camera in Settings to scan the code, or type the six words instead."
    static let codeHint = "Type the six words shown on your other device"
    static let codeNote = "Keep both devices on the same network."
    static let searchingTitle = "Looking for your other device…"
    static let confirmIntro = "Check that your other device shows these four pictures, then enter the master password you use there."
    static let confirmNote = "If the pictures are different, someone else may have your code. Don't continue."
    static let submitTitle = "They Match, Join"
    static let waitingTitle = "Waiting for your other device…"
    static let waitingNote = "Finish there: enter your master password to send the vault."
    static let passwordIntro = "Enter the master password you use on your other device."
    static let joiningTitle = "Opening your vault…"

    /// "A macOS device" / "Your other device".
    static func peerLine(_ peer: String?) -> String {
        guard let peer, !peer.isEmpty else { return "Your other device" }
        return "Your \(peer) device"
    }
}

/// "I already use Keylet on another device": scan (or type) the code, then pictures and master password
/// on one screen. Shown in place of
/// the onboarding steps; `close` goes back to onboarding.
struct JoinDeviceFlowView: View {
    let model: AppModel
    let flow: JoinDeviceModel
    let close: () -> Void

    @State private var code = ""
    @State private var password = ""
    @FocusState private var focused: Field?
    private enum Field { case code, password }
    #if os(iOS)
    /// Scanning comes first wherever there is a camera; the words are one tap away.
    @State private var scanning = PairingCamera.exists
    #else
    private let scanning = false
    #endif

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
            switch new {
            case .confirm, .password: password = ""; focused = .password
            case .failed: password = ""
            case .cancelled: password = ""; close()
            default: break
            }
        }
        .task { await Task.yield(); if !scanning { focused = .code } }
        .onDisappear { password = "" }
    }

    @ViewBuilder private var stepBody: some View {
        switch flow.step {
        case .enterCode:
            #if os(iOS)
            if scanning { scanStep } else { codeStep }
            #else
            codeStep
            #endif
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

    #if os(iOS)
    private var scanStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.scanIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            PairingScanner { text in Task { await flow.submit(code: text) } }
            Text(JoinDeviceCopy.codeNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("Back") { flow.cancel() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.back")
            } trailing: {
                Button(JoinDeviceCopy.useWords) { scanning = false; focused = .code }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.useWords")
            }
        }
    }
    #endif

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
            #if os(iOS)
            if PairingCamera.exists {
                Button(JoinDeviceCopy.useCamera, systemImage: "qrcode.viewfinder") { focused = nil; scanning = true }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.useCamera")
            }
            #endif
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
            PairingPictures(pictures: sas)
                .accessibilityIdentifier("joinDevice.pictures")
            Text(JoinDeviceCopy.confirmNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            passwordField
            AdaptiveButtonRow {
                Button("They Don't Match") { flow.theyDontMatch() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("joinDevice.noMatch")
            } trailing: {
                Button(JoinDeviceCopy.submitTitle, action: submitPassword)
                    .keyletPrimaryButton()
                    .disabled(!canSubmit)
                    .accessibilityIdentifier("joinDevice.match")
            }
        }
    }

    private var canSubmit: Bool {
        switch flow.step {
        case .confirm, .password: !password.isEmpty
        default: false
        }
    }

    private var passwordField: some View {
        SecureField("Master password", text: $password)
            .textFieldStyle(.plain)
            .keyletType(KeyletTokens.Typography.input)
            .focused($focused, equals: .password)
            .keyletField(focused: focused == .password)
            .disabled(flow.step == .joining)
            .accessibilityLabel("Master password")
            .accessibilityIdentifier("joinDevice.password")
            .onSubmit { if canSubmit { submitPassword() } }
    }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(JoinDeviceCopy.passwordIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            passwordField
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
                Button("Try Again") { code = ""; flow.restart(); if !scanning { focused = .code } }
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
        // The model keeps it, in memory only, until the vault is here.
        let pw = password
        password = ""
        focused = nil
        Task { await flow.submit(password: pw) }
    }
}
