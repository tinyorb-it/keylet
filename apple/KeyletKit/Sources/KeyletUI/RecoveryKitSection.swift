import SwiftUI
import KeyletKit

/// The words for the Recovery Kit panel, kept pure so they can be tested.
enum RecoveryKitCopy {
    /// What rotating does, in one plain sentence.
    static let rotates = "Making a new Recovery Kit gives you a new set of codes, and the old kit stops working."
    /// Why there is no "show it again": the core never stores the key (CRYPTO §7.1).
    static let noCopy = "Keylet never keeps a copy of your kit, so it can't show the current one again. If you've lost it, make a new one."
    static let missing = "Without one, a forgotten master password can't be recovered."
    static let needsPassword = "Asks for your master password first."
}

/// The vault window's Recovery Kit panel (Devices page): whether there is a kit, and making a new one.
/// The flow itself (`RecoveryKitSheet`, which asks for the master password and reuses `RecoveryKitRotation`)
/// opens as the window's sheet through `model.recoveryKitRequest`.
struct RecoveryKitSection: View {
    let model: AppModel

    private var request: RecoveryKitRequest { model.hasRecovery ? .replace : .setUp }

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Recovery Kit").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityAddTraits(.isHeader)
            if model.hasRecovery {
                Text(RecoveryKitCopy.rotates)
                    .keyletType(KeyletTokens.Typography.body)
                    .fixedSize(horizontal: false, vertical: true)
                Text(RecoveryKitCopy.noCopy)
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(RecoveryKitCopy.missing)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button { model.recoveryKitRequest = request } label: {
                Label(
                    model.hasRecovery ? "Make a new Recovery Kit…" : "Set up a Recovery Kit…",
                    systemImage: model.hasRecovery ? "doc.badge.plus" : "exclamationmark.triangle")
            }
            .buttonStyle(KeyletButtonStyle())
            .disabled(!model.canEdit)
            .help(RecoveryKitCopy.needsPassword)
            .accessibilityHint(RecoveryKitCopy.needsPassword)
            .accessibilityIdentifier("recoveryKit.make")
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .accessibilityElement(children: .contain)
    }
}
