import SwiftUI
import KeyletKit

/// Monogram, title and account: the identity of a login, as it appears in lists.
struct ItemIdentity: View {
    let item: ItemSummary
    var monogramSize: CGFloat = KeyletMetrics.rowMonogram

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            Monogram(item: item, size: monogramSize)
            VStack(alignment: .leading, spacing: 0) {
                Text(item.title).keyletType(KeyletTokens.Typography.title).lineLimit(2)
                if !item.username.isEmpty {
                    Text(item.username).keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2()).lineLimit(2).minimumScaleFactor(0.6)
                }
            }
        }
    }
}

/// A list row: identity plus favourite and has-code badges.
struct ItemRow: View {
    let item: ItemSummary

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            ItemIdentity(item: item)
            Spacer(minLength: 0)
            if item.favorite {
                Image(systemName: "star.fill").foregroundStyle(KeyletInk2()).accessibilityLabel("Favourite")
            }
            if item.hasTotp {
                Image(systemName: "shield").foregroundStyle(KeyletInk2()).accessibilityLabel("Has a code")
            }
        }
        .accessibilityElement(children: .combine)
    }
}
