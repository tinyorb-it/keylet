import SwiftUI
import KeyletKit

/// Shown after this device erased its copy of the vault because another device removed it (ADR 0008 §3).
public struct RemovedDeviceView: View {
    let model: AppModel
    var compact = false

    public init(model: AppModel, compact: Bool = false) {
        self.model = model
        self.compact = compact
    }

    public var body: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Image(systemName: "xmark.shield")
                .font(.system(size: compact ? 28 : 36))
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Text("This device was removed from the vault")
                .keyletType(KeyletTokens.Typography.headline)
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
            Text("Another of your devices removed this one, so Keylet erased the vault, its keys and quick unlock from it. Your passwords are still on your other devices.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            Button("Set Up Keylet Again") { model.acknowledgeRemoval() }
                .buttonStyle(KeyletButtonStyle())
                .accessibilityIdentifier("removed.setUpAgain")
        }
        .frame(maxWidth: 320)
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .keyletScrollableCentered()
        .background(compact ? Color.clear : KeyletTokens.Colors.paper)
    }
}
