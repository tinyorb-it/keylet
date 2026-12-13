import SwiftUI
import KeyletKit

/// ADR 0013 F6: "Unknown device in this upgrade". The upgrade this device would join invites devices it doesn't
/// know; the owner continues (joins) or refuses ("Don't join", for good on this device). No password.
struct UnknownInviteesSheet: View {
    let model: AppModel
    let close: () -> Void

    @State private var result: Bool?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(VaultProtectionText.unknownTitle).keyletType(KeyletTokens.Typography.headline)
                if let joined = result {
                    Label(
                        joined ? VaultProtectionText.unknownJoined : VaultProtectionText.unknownRefused,
                        systemImage: joined ? "checkmark.shield" : "xmark.shield"
                    )
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(joined ? AnyShapeStyle(KeyletTokens.Colors.ok) : AnyShapeStyle(KeyletInk2()))
                    .fixedSize(horizontal: false, vertical: true)
                    Button("Done", action: close).keyletPrimaryButton()
                        .accessibilityIdentifier("unknownInvitees.done")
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
        .accessibilityIdentifier("unknownInvitees.sheet")
    }

    private var question: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(VaultProtectionText.unknownDetail)
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            ForEach(model.protection?.unknownInvitees?.devices ?? [], id: \.deviceID) { d in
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
            }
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

    private func answer(_ join: Bool) {
        Task {
            if await model.answerUnknownInvitees(join: join) { result = join }
        }
    }
}
