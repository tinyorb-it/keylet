import SwiftUI
import KeyletKit

/// Monogram or site icon, title and account: the identity of a login, as it appears in lists (DESIGN.md Rows).
///
/// The icon column is a fixed square, the title is one line (truncated at the end) over the account (one line,
/// truncated in the middle so an email keeps its domain), so every row has the same height and the text starts
/// at the same x. On iOS the title may take two lines, since text there follows Dynamic Type.
struct ItemIdentity: View {
    let item: ItemSummary
    var monogramSize: CGFloat = KeyletMetrics.rowMonogram

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            Monogram(item: item, size: monogramSize)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).keyletType(KeyletTokens.Typography.title)
                    .foregroundStyle(KeyletTokens.Colors.ink)
                    .lineLimit(ItemRowLayout.titleLines)
                    .truncationMode(.tail)
                if !item.username.isEmpty {
                    Text(item.username).keyletType(KeyletTokens.Typography.body)
                        .monospacedDigit()
                        .foregroundStyle(KeyletInk2())
                        .lineLimit(ItemRowLayout.accountLines)
                        .truncationMode(.middle)
                }
            }
        }
    }
}

/// The numbers a list row is built from, so the Mac and the tests agree on them.
enum ItemRowLayout {
    #if os(macOS)
    static let titleLines = 1
    static let accountLines = 1
    /// Content height of a list row: the 28 pt icon plus 5 pt above and below. The sidebar adds its own inset.
    static let minHeight: CGFloat = KeyletMetrics.rowMonogram + 10
    #else
    static let titleLines = 2
    static let accountLines = 2
    static let minHeight: CGFloat = 0
    #endif
    /// Width of one trailing meta slot, and the gap between slots.
    static let metaSlot: CGFloat = 16
    static let metaGap: CGFloat = 4
}

/// The trailing column of a row: a favourite star, then a has-a-code shield, each in its own fixed slot so the icons
/// line up from row to row whether or not the row shows both.
struct ItemRowMeta: View {
    let favorite: Bool
    let hasCode: Bool

    var body: some View {
        HStack(spacing: ItemRowLayout.metaGap) {
            slot("star.fill", on: favorite, label: "Favourite")
            slot("shield", on: hasCode, label: "Has a code")
        }
    }

    private func slot(_ symbol: String, on: Bool, label: String) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(KeyletInk2())
            .frame(width: ItemRowLayout.metaSlot)
            .opacity(on ? 1 : 0)
            .accessibilityLabel(label)
            .accessibilityHidden(!on)
    }
}

/// A list row: identity on the left, the meta column pinned to the right edge.
struct ItemRow: View {
    let item: ItemSummary

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            ItemIdentity(item: item)
            Spacer(minLength: 0)
            ItemRowMeta(favorite: item.favorite, hasCode: item.hasTotp)
        }
        .frame(minHeight: ItemRowLayout.minHeight)
        .accessibilityElement(children: .combine)
    }
}
