import SwiftUI
import KeyletKit

/// The words for adding a device, kept pure so they can be tested.
enum AddDeviceCopy {
    static let startingTitle = "Opening your network…"
    static let codeIntro = "On the new device, open Keylet and tap “I already use Keylet on another device”, then type these six words. If it already has a vault, open its Devices tab and tap “Use another device's vault”."
    static let codeNote = "Keep both devices on the same network. The code works once and stops working in a few minutes."
    static let confirmIntro = "Does the new device show the same four pictures?"
    static let confirmNote = "Only continue if they match exactly. If they don't, someone else may have your code."
    static let passwordIntro = "Enter your master password to let this device in."
    static let sendingTitle = "Sending your vault…"
    static let doneTitle = "Device added"
    static let doneBody = "Your passwords are on their way. It shows up in the list once it finishes syncing."

    /// "Windows PC joining" / "A new device".
    static func peerLine(_ peer: String?) -> String {
        guard let peer, !peer.isEmpty else { return "A new device wants to join" }
        return "A new \(peer) device wants to join"
    }

    /// The code one word per line for VoiceOver: "acid, acorn, acre".
    static func spoken(_ code: String) -> String {
        code.split(separator: " ").joined(separator: ", ")
    }
}

/// "Add a device" from this Mac: code, pictures, master password, done. Replaces the list in place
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
        .onChange(of: flow.step) { _, new in
            if new == .password { model.clearError(); focused = true }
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
        case .confirm(let sas, let peer):
            confirmStep(sas: sas, peer: peer)
        case .password, .sending:
            passwordStep
        case .done:
            doneStep
        case .failed(let message):
            failedStep(message)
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
            HStack(spacing: KeyletTokens.Spacing.sm) {
                ProgressView().controlSize(.small)
                Text("Waiting for the new device…").keyletType(KeyletTokens.Typography.body)
            }
            Text(AddDeviceCopy.codeNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            cancelButton
        }
    }

    private func confirmStep(sas: [String], peer: String?) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(AddDeviceCopy.peerLine(peer)).keyletType(KeyletTokens.Typography.title)
            Text(AddDeviceCopy.confirmIntro)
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
            .accessibilityIdentifier("addDevice.pictures")
            Text(AddDeviceCopy.confirmNote)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveButtonRow {
                Button("They don't match") { flow.theyDontMatch() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("addDevice.noMatch")
            } trailing: {
                Button("They match") { flow.theyMatch() }
                    .keyletPrimaryButton()
                    .accessibilityIdentifier("addDevice.match")
            }
        }
    }

    private var canSubmit: Bool { !password.isEmpty && !model.isWorking && flow.step == .password }

    private var passwordStep: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(AddDeviceCopy.passwordIntro)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused)
                .keyletField(focused: focused)
                .disabled(flow.step == .sending)
                .accessibilityLabel("Master password")
                .accessibilityIdentifier("addDevice.password")
                .onSubmit { if canSubmit { submit() } }
            LockoutAware(model: model) { state in
                LockoutNotice(state: state, error: model.errorMessage)
            }
            LockoutAware(model: model) { state in
                AdaptiveButtonRow {
                    Button("Cancel") { flow.cancel() }.buttonStyle(KeyletButtonStyle()).fixedSize()
                } trailing: {
                    Button(action: submit) {
                        if flow.step == .sending {
                            HStack(spacing: KeyletTokens.Spacing.sm) {
                                ProgressView().controlSize(.small)
                                Text(AddDeviceCopy.sendingTitle)
                            }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text("Add Device")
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

    private var cancelButton: some View {
        Button("Cancel") { flow.cancel() }
            .buttonStyle(KeyletButtonStyle()).fixedSize()
            .accessibilityIdentifier("addDevice.cancel")
    }

    private func submit() {
        guard canSubmit else { return }
        let pw = password
        Task {
            if await flow.submit(password: pw) { password = "" } else { focused = true }
        }
    }
}
