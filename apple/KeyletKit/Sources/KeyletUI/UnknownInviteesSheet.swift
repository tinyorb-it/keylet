import SwiftUI
import KeyletKit

/// ADR 0013 F6: "Unknown device in this upgrade". The upgrade this device would join invites devices it doesn't
/// know; the owner continues (joins) or refuses ("Don't join", for good on this device). No password.
/// F6b: or removes one of those devices ("Remove this device", with the master password).
struct UnknownInviteesSheet: View {
    let model: AppModel
    let close: () -> Void

    private enum Outcome { case joined, refused, removed, unfinished }

    @State private var result: Outcome?
    /// F6b: the device whose removal asks for the master password.
    @State private var removing: Data?
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(VaultProtectionText.unknownTitle).keyletType(KeyletTokens.Typography.headline)
                if let result {
                    Label(message(result), systemImage: symbol(result))
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(tint(result))
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Done", action: close).keyletPrimaryButton()
                        .accessibilityIdentifier("unknownInvitees.done")
                } else if removing != nil {
                    removeForm
                } else {
                    question
                }
            }
            .padding(KeyletTokens.Spacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(KeyletTokens.Colors.paper)
        .task { model.clearError() }
        .onChange(of: model.sessionID) { close() }
        .onDisappear { password = "" }
        .accessibilityIdentifier("unknownInvitees.sheet")
    }

    private func message(_ o: Outcome) -> String {
        switch o {
        case .joined: VaultProtectionText.unknownJoined
        case .refused: VaultProtectionText.unknownRefused
        case .removed: VaultProtectionText.unknownRemoved
        case .unfinished: DeviceCopy.unfinishedRemovalBody
        }
    }

    private func symbol(_ o: Outcome) -> String {
        switch o {
        case .joined, .removed: "checkmark.shield"
        case .refused: "xmark.shield"
        case .unfinished: "exclamationmark.shield"
        }
    }

    private func tint(_ o: Outcome) -> AnyShapeStyle {
        switch o {
        case .joined, .removed: AnyShapeStyle(KeyletTokens.Colors.ok)
        case .refused: AnyShapeStyle(KeyletInk2())
        case .unfinished: AnyShapeStyle(KeyletTokens.Colors.warn)
        }
    }

    private var question: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(VaultProtectionText.unknownDetail)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            let q = model.protection?.unknownInvitees
            ForEach(q?.devices ?? [], id: \.deviceID) { d in
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
                    HStack(alignment: .firstTextBaseline, spacing: KeyletTokens.Spacing.sm) {
                        Image(systemName: "questionmark.circle").foregroundStyle(KeyletTokens.Colors.warn)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(VaultProtectionText.unknownName(d)).keyletType(KeyletTokens.Typography.title)
                            Text(VaultProtectionText.unknownAddedBy(d))
                                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        }
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("unknownInvitees.device")
                    if q?.canRemove == true {
                        Button(VaultProtectionText.unknownRemove) {
                            model.clearError()
                            password = ""
                            removing = d.deviceID
                        }
                        .buttonStyle(KeyletButtonStyle()).fixedSize()
                        .disabled(model.isWorking)
                        .accessibilityIdentifier("unknownInvitees.remove")
                    }
                }
            }
            Text(VaultProtectionText.unknownSameAnswer)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("unknownInvitees.sameAnswer")
            if let error = model.errorMessage {
                Text(error).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
            }
            AdaptiveButtonRow {
                Button(VaultProtectionText.unknownDontJoin) { answer(false) }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .disabled(model.isWorking)
                    .accessibilityIdentifier("unknownInvitees.dontJoin")
            } trailing: {
                Button(VaultProtectionText.unknownContinue) { answer(true) }
                    .keyletPrimaryButton()
                    .disabled(model.isWorking)
                    .accessibilityIdentifier("unknownInvitees.continue")
            }
        }
    }

    /// F6b: the master password for "Remove this device".
    private var removeForm: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            if let d = model.protection?.unknownInvitees?.devices.first(where: { $0.deviceID == removing }) {
                Text(VaultProtectionText.unknownName(d)).keyletType(KeyletTokens.Typography.title)
            }
            Text(VaultProtectionText.unknownRemoveDetail)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            SecureField(VaultProtectionText.unknownRemoveField, text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($passwordFocused)
                .keyletField(focused: passwordFocused)
                .disabled(model.isWorking)
                .accessibilityLabel(VaultProtectionText.unknownRemoveField)
                .accessibilityIdentifier("unknownInvitees.password")
                .onSubmit(remove)
                .task { passwordFocused = true }
            LockoutAware(model: model) { state in
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                    LockoutNotice(state: state, error: model.errorMessage)
                    AdaptiveButtonRow {
                        Button(VaultProtectionText.unknownRemoveCancel) {
                            password = ""
                            removing = nil
                            model.clearError()
                        }
                        .buttonStyle(KeyletButtonStyle()).fixedSize()
                        .accessibilityIdentifier("unknownInvitees.removeCancel")
                    } trailing: {
                        Button(action: remove) {
                            if case .waiting(let seconds) = state { Text("Try again in \(seconds) s") } else {
                                Text(VaultProtectionText.unknownRemoveSubmit)
                            }
                        }
                        .keyletPrimaryButton()
                        .disabled(password.isEmpty || model.isWorking || state.isWaiting)
                        .accessibilityIdentifier("unknownInvitees.removeSubmit")
                    }
                }
            }
        }
    }

    private func answer(_ join: Bool) {
        Task {
            if await model.answerUnknownInvitees(join: join) { result = join ? .joined : .refused }
        }
    }

    private func remove() {
        guard let id = removing, !password.isEmpty, !model.isWorking, model.remainingLockout() == 0 else { return }
        let pw = password
        Task {
            let outcome = await model.removeUnknownInvitee(deviceID: id, password: pw)
            guard outcome != .refused else { passwordFocused = true; return }
            password = ""
            removing = nil
            result = outcome == .removed ? .removed : .unfinished
        }
    }
}
