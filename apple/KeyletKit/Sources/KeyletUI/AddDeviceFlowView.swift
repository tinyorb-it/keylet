import SwiftUI
import KeyletKit

/// The words for adding a device, kept pure so they can be tested.
enum AddDeviceCopy {
    static let startingTitle = "Opening your network…"
    static let codeIntro = "On your new device, open Keylet, tap “I already use Keylet on another device” and scan this code."
    static let wordsIntro = "Can't scan? Type these six words there instead."
    static let codeNote = "If the new device already has a vault, open its Devices tab and tap “Use another device's vault”. Keep both devices on the same network. A code works once."
    static let confirmIntro = "Check that the new device shows these four pictures, then enter your master password to let it in."
    static let confirmNote = "If the pictures are different, someone else may have your code. Don't continue."
    static let submitTitle = "They Match, Add Device"
    static let addingTitle = "Adding…"
    static let sendingTitle = "Sending your vault…"
    static let stoppingTitle = "Stopping…"
    static let doneTitle = "Device added"
    static let doneBody = "Your passwords are on their way. It shows up in the list once it finishes syncing."

    /// "Windows PC joining" / "A new device".
    static func peerLine(_ peer: String?) -> String {
        guard let peer, !peer.isEmpty else { return "A new device wants to join" }
        return "A new \(peer) device wants to join"
    }

    /// What the button says while the device is being added; nil when nothing is running.
    static func progress(_ step: AddDeviceModel.Step) -> String? {
        switch step {
        case .adding: addingTitle
        case .sending: sendingTitle
        case .stopping: stoppingTitle
        default: nil
        }
    }

    /// The code one word per line for VoiceOver: "acid, acorn, acre".
    static func spoken(_ code: String) -> String {
        code.split(separator: " ").joined(separator: ", ")
    }
}

/// "Add a device" from this Mac: QR code, then pictures and master password on one screen, done. Replaces the list in place
/// (the Pocket is a panel that closes when a sheet takes focus, so nothing here is a sheet).
struct AddDeviceFlowView: View {
    let model: AppModel
    let flow: AddDeviceModel
    /// In the vault window's Devices page: the same readable column as the list.
    var page = false
    let close: () -> Void

    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(DeviceCopy.addDeviceTitle)
                    .keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("addDevice.title")
                stepBody
            }
            .padding(.horizontal, page ? KeyletTokens.Spacing.xl : KeyletTokens.Spacing.lg)
            .padding(.top, page ? KeyletTokens.Spacing.xl : 0)
            .padding(.bottom, KeyletTokens.Spacing.lg)
            .frame(maxWidth: page ? 520 : .infinity, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
            .animation(.easeOut(duration: KeyletTokens.Motion.popDuration), value: flow.step)
        }
        .task { await flow.start() }
        .onChange(of: flow.step) { old, new in
            // Only on arrival: after a wrong password the reason must stay.
            if case .confirm = new, case .code = old { password = ""; model.clearError(); focused = true }
            // The password is needed only while the pictures are on screen and it is being checked.
            switch new {
            case .confirm, .adding: break
            default: password = ""
            }
            if new == .cancelled { close() }
        }
        .onDisappear { password = "" }
    }

    @ViewBuilder private var stepBody: some View {
        switch flow.step {
        case .starting:
            HStack(spacing: KeyletTokens.Spacing.sm) {
                ProgressView().controlSize(.small)
                Text(AddDeviceCopy.startingTitle).keyletType(KeyletTokens.Typography.body)
            }
            cancelButton
        case .code(let words):
            codeStep(words)
        case .confirm, .adding, .sending, .stopping:
            confirmStep
        case .done:
            doneStep
        case .failed(let message):
            failedStep(message)
        case .unfinished(let message):
            unfinishedStep(message)
        case .cancelled:
            EmptyView()
        }
    }

    // MARK: Steps

    private func codeStep(_ words: String) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(AddDeviceCopy.codeIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            if let qr = flow.qr {
                PairingQRCode(text: qr)
                    .frame(maxWidth: .infinity)
                    .accessibilityIdentifier("addDevice.qr")
            }
            HStack(spacing: KeyletTokens.Spacing.sm) {
                ProgressView().controlSize(.small)
                Text("Waiting for the new device…").keyletType(KeyletTokens.Typography.body)
            }
            Text(AddDeviceCopy.wordsIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            // Three words a line: readable across a desk, and the words never split.
            let list = words.split(separator: " ").map(String.init)
            VStack(spacing: KeyletTokens.Spacing.xs) {
                ForEach(Array(stride(from: 0, to: list.count, by: 3)), id: \.self) { start in
                    HStack(spacing: KeyletTokens.Spacing.md) {
                        ForEach(list[start..<min(start + 3, list.count)], id: \.self) { word in
                            Text(word).keyletType(KeyletTokens.Typography.headline)
                                .frame(maxWidth: .infinity)
                        }
                    }
                }
            }
            .padding(KeyletTokens.Spacing.lg)
            .frame(maxWidth: .infinity)
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
            .textSelection(.disabled)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Pairing code")
            .accessibilityValue(AddDeviceCopy.spoken(words))
            .accessibilityIdentifier("addDevice.code")
            Text(AddDeviceCopy.codeNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            cancelButton
        }
    }

    private var canSubmit: Bool {
        guard case .confirm = flow.step else { return false }
        return !password.isEmpty && !model.isWorking
    }

    private var confirmStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(AddDeviceCopy.peerLine(flow.peer)).keyletType(KeyletTokens.Typography.title)
            Text(AddDeviceCopy.confirmIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            PairingPictures(pictures: flow.pictures)
                .accessibilityIdentifier("addDevice.pictures")
            Text(AddDeviceCopy.confirmNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused)
                .keyletField(focused: focused)
                .disabled(flow.isBusy)
                .accessibilityLabel("Master password")
                .accessibilityIdentifier("addDevice.password")
                .onSubmit { if canSubmit { submit() } }
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }
            LockoutAware(model: model) { state in
                AdaptiveButtonRow {
                    if flow.isBusy {
                        cancelButton.disabled(flow.step == .stopping)
                    } else {
                        Button("They Don't Match") { flow.theyDontMatch() }
                            .buttonStyle(KeyletButtonStyle()).fixedSize()
                            .accessibilityIdentifier("addDevice.noMatch")
                    }
                } trailing: {
                    Button(action: submit) {
                        if let progress = AddDeviceCopy.progress(flow.step) {
                            HStack(spacing: KeyletTokens.Spacing.sm) {
                                ProgressView().controlSize(.small)
                                Text(progress)
                            }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text(AddDeviceCopy.submitTitle)
                        }
                    }
                    .keyletPrimaryButton()
                    .disabled(!canSubmit || state.isWaiting)
                    .accessibilityIdentifier("addDevice.submit")
                }
            }
        }
    }

    private var doneStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Label(AddDeviceCopy.doneTitle, systemImage: "checkmark.circle.fill")
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletTokens.Colors.ok)
                .accessibilityIdentifier("addDevice.done.title")
            Text(AddDeviceCopy.doneBody)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            Button("Done", action: close)
                .keyletPrimaryButton()
                .accessibilityIdentifier("addDevice.done")
        }
    }

    private func failedStep(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(message)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.danger)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("addDevice.error")
            AdaptiveButtonRow {
                Button("Close", action: close).buttonStyle(KeyletButtonStyle()).fixedSize()
            } trailing: {
                Button("Try Again") { Task { await flow.restart() } }
                    .keyletPrimaryButton()
                    .accessibilityIdentifier("addDevice.retry")
            }
        }
    }

    /// The device is, or may be, in the vault. No "Try Again" here: Devices comes first.
    private func unfinishedStep(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(message)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("addDevice.unfinished")
            Button("Close", action: close)
                .keyletPrimaryButton()
                .accessibilityIdentifier("addDevice.close")
        }
    }

    private var cancelButton: some View {
        Button("Cancel") { flow.cancel() }
            .buttonStyle(KeyletButtonStyle()).fixedSize()
            .accessibilityIdentifier("addDevice.cancel")
    }

    private func submit() {
        guard canSubmit else { return }
        let pw = password
        Task {
            await flow.submit(password: pw)
            if case .confirm = flow.step { focused = true }
        }
    }
}
