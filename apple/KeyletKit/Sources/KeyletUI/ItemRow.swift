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
    #if os(macOS)
    /// Set in the Logins list: the icon is then also the row's checkbox (bulk selection, #29).
    var selection: RowSelection?
    #endif

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            icon
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).keyletType(KeyletTokens.Typography.title)
                    .foregroundStyle(KeyletTokens.Colors.ink)
                    .lineLimit(ItemRowLayout.titleLines)
                    .truncationMode(.tail)
                if !item.rowSubtitle.isEmpty {
                    Text(item.rowSubtitle).keyletType(KeyletTokens.Typography.body)
                        .monospacedDigit()
                        .foregroundStyle(KeyletInk2())
                        .lineLimit(ItemRowLayout.accountLines)
                        .truncationMode(.middle)
                }
            }
        }
    }
}

extension ItemIdentity {
    @ViewBuilder fileprivate var icon: some View {
        #if os(macOS)
        if let selection {
            SelectableMonogram(item: item, size: monogramSize, selection: selection)
        } else {
            ItemIcon(item: item, size: monogramSize)
        }
        #else
        ItemIcon(item: item, size: monogramSize)
        #endif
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
    #if os(macOS)
    var selection: RowSelection?
    #endif

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            #if os(macOS)
            ItemIdentity(item: item, selection: selection)
            #else
            ItemIdentity(item: item)
            #endif
            Spacer(minLength: 0)
            ItemRowMeta(favorite: item.favorite, hasCode: item.hasTotp)
        }
        .frame(minHeight: ItemRowLayout.minHeight)
        #if os(macOS)
        // With a checkbox in the row, the icon must stay its own accessibility element.
        .accessibilityElement(children: selection == nil ? .combine : .contain)
        #else
        .accessibilityElement(children: .combine)
        #endif
    }
}

#if os(macOS)
/// What a Logins row needs to act as a checkbox row (#29).
struct RowSelection {
    /// The list is in checkbox mode.
    let active: Bool
    let checked: Bool
    /// Called by a click on the icon; `extend` is true when Shift was held.
    let toggle: @MainActor (_ extend: Bool) -> Void
}

/// The row's icon that doubles as its checkbox: click to start or flip the selection. Hovering shows the empty
/// circle so the control can be found; in checkbox mode every row shows one. Same size as the icon, so nothing moves.
struct SelectableMonogram: View {
    let item: ItemSummary
    let size: CGFloat
    let selection: RowSelection
    @State private var hovering = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var showsBox: Bool { selection.active || hovering }

    var body: some View {
        Button {
            selection.toggle(NSEvent.modifierFlags.contains(.shift))
        } label: {
            ZStack {
                ItemIcon(item: item, size: size)
                    .opacity(showsBox ? 0 : 1)
                    .scaleEffect(showsBox && !reduceMotion ? 0.8 : 1)
                    .blur(radius: showsBox && !reduceMotion ? 2 : 0)
                box
                    .opacity(showsBox ? 1 : 0)
                    .scaleEffect(showsBox || reduceMotion ? 1 : 0.8)
                    .blur(radius: showsBox || reduceMotion ? 0 : 2)
            }
            .frame(width: size, height: size)
            .contentShape(RoundedRectangle(cornerRadius: size * KeyletTokens.Monogram.radiusRatio))
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .animation(.keylet(0.15), value: showsBox)
        .animation(.keylet(0.15), value: selection.checked)
        .accessibilityLabel(selection.checked ? "Deselect \(item.title)" : "Select \(item.title)")
        .accessibilityValue(selection.checked ? "Selected" : "Not selected")
        .help(selection.active ? "Select (Shift-click for a range)" : "Select several items")
    }

    private var box: some View {
        RoundedRectangle(cornerRadius: size * KeyletTokens.Monogram.radiusRatio, style: .continuous)
            .fill(KeyletFill(strong: !selection.checked))
            .overlay {
                if selection.checked {
                    Circle().fill(KeyletTokens.Colors.lining)
                        .frame(width: size * 0.68, height: size * 0.68)
                        .overlay {
                            Image(systemName: "checkmark")
                                .font(.system(size: size * 0.36, weight: .bold))
                                .foregroundStyle(KeyletTokens.Colors.liningOn)
                        }
                } else {
                    Circle().strokeBorder(KeyletInk2(), lineWidth: 1.5)
                        .frame(width: size * 0.64, height: size * 0.64)
                }
            }
    }
}
#endif
