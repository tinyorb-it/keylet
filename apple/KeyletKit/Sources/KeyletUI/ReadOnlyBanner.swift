import SwiftUI
import KeyletKit

/// Tells the person this vault can be read and copied but not changed on this device (ADR 0003 §10).
/// Warn colour comes with an icon and words, so status never stands alone.
struct ReadOnlyBanner: View {
    static var title: String {
        #if os(macOS)
        "Read-only on this Mac"
        #else
        "Read-only on this device"
        #endif
    }

    static let message = "Its device keys are missing or don't match this vault, so changes can't be saved. You can still view and copy every item."

    var body: some View {
        HStack(alignment: .top, spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: "lock.trianglebadge.exclamationmark")
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(Self.title)
                    .keyletType(KeyletTokens.Typography.title)
                    .foregroundStyle(KeyletTokens.Colors.ink)
                Text(Self.message)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
            }
            // No `.fixedSize` here: inside the vault window's sidebar it inflated the column's minimum height
            // and pushed the whole sidebar out of view. A VStack already gives wrapped text its full height.
            .layoutPriority(1)
            Spacer(minLength: 0)
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

#if DEBUG
#Preview("Read-only banner") {
    ReadOnlyBanner()
        .padding(KeyletTokens.Spacing.md)
        .frame(width: 280)
        .background(KeyletTokens.Colors.paper)
}
#endif
