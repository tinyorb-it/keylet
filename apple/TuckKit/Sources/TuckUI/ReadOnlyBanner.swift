import SwiftUI
import TuckKit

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
        HStack(alignment: .top, spacing: TuckTokens.Spacing.sm) {
            Image(systemName: "lock.trianglebadge.exclamationmark")
                .tuckType(TuckTokens.Typography.title)
                .foregroundStyle(TuckTokens.Colors.warn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(Self.title)
                    .tuckType(TuckTokens.Typography.title)
                    .foregroundStyle(TuckTokens.Colors.ink)
                Text(Self.message)
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
            }
            // No `.fixedSize` here: inside the vault window's sidebar it inflated the column's minimum height
            // and pushed the whole sidebar out of view. A VStack already gives wrapped text its full height.
            .layoutPriority(1)
            Spacer(minLength: 0)
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.row, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

#if DEBUG
#Preview("Read-only banner") {
    ReadOnlyBanner()
        .padding(TuckTokens.Spacing.md)
        .frame(width: 280)
        .background(TuckTokens.Colors.paper)
}
#endif
