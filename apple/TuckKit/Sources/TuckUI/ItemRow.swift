import SwiftUI
import TuckKit

/// Monogram, title and account: the identity of a login, as it appears in lists.
struct ItemIdentity: View {
    let item: ItemSummary
    var monogramSize: CGFloat = TuckMetrics.rowMonogram

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            Monogram(item: item, size: monogramSize)
            VStack(alignment: .leading, spacing: 0) {
                Text(item.title).tuckType(TuckTokens.Typography.title).lineLimit(2)
                if !item.username.isEmpty {
                    Text(item.username).tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckInk2()).lineLimit(2).minimumScaleFactor(0.6)
                }
            }
        }
    }
}

/// A list row: identity plus favourite and has-code badges.
struct ItemRow: View {
    let item: ItemSummary

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            ItemIdentity(item: item)
            Spacer(minLength: 0)
            if item.favorite {
                Image(systemName: "star.fill").foregroundStyle(TuckInk2()).accessibilityLabel("Favourite")
            }
            if item.hasTotp {
                Image(systemName: "shield").foregroundStyle(TuckInk2()).accessibilityLabel("Has a code")
            }
        }
        .accessibilityElement(children: .combine)
    }
}
