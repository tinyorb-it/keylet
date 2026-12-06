import SwiftUI
import KeyletKit

/// The tile of a note, card, identity or SSH key: the kind's SF Symbol on a hue from the monogram palette, in the
/// monogram's size and radius (DESIGN.md Rows). A login keeps its site icon or letter tile.
struct KindTile: View {
    let kind: ItemKind
    var size: CGFloat = 30
    @ScaledMetric(relativeTo: .body) private var scale: CGFloat = 1

    static func hue(_ kind: ItemKind) -> Color {
        let m = KeyletTokens.Monogram.self
        return switch kind {
        case .login: m.rose
        case .note: m.amber
        case .card: m.indigo
        case .identity: m.teal
        case .sshKey: m.purple
        }
    }

    var body: some View {
        let side = size * min(scale, 1.6)
        let radius = size == KeyletTokens.Layout.monogramHero ? KeyletTokens.Radii.monogramHero : size * KeyletTokens.Monogram.radiusRatio
        RoundedRectangle(cornerRadius: radius, style: .continuous)
            .fill(Self.hue(kind))
            .frame(width: side, height: side)
            .overlay {
                Image(systemName: kind.symbolName)
                    .font(.system(size: side * 0.46, weight: .semibold))
                    .foregroundStyle(KeyletTokens.Monogram.text)
            }
            .accessibilityHidden(true)
    }
}

/// The icon of any item: a login's site icon or letter, else its kind's tile.
struct ItemIcon: View {
    let item: ItemSummary
    var size: CGFloat = 30

    var body: some View {
        if item.kind == .login { Monogram(item: item, size: size) } else { KindTile(kind: item.kind, size: size) }
    }
}

/// A collection's own colour (graphite when the key is unknown). The one place a sidebar symbol is coloured: the
/// person chose it.
enum CollectionHue {
    static func color(_ key: String) -> Color {
        let m = KeyletTokens.Monogram.self
        return switch CollectionStyle.colorKey(for: key) {
        case "red": m.rose
        case "orange": m.orange
        case "yellow": m.amber
        case "green": m.green
        case "teal": m.teal
        case "blue": m.blue
        case "indigo": m.indigo
        case "purple": m.purple
        default: KeyletTokens.Colors.ink2
        }
    }
}

/// A collection's symbol in its colour.
struct CollectionGlyph: View {
    let icon: String
    let color: String
    var size: CGFloat = 14

    var body: some View {
        Image(systemName: CollectionStyle.icon(for: icon).symbol)
            .font(.system(size: size, weight: .medium))
            .foregroundStyle(CollectionHue.color(color))
            .accessibilityHidden(true)
    }
}
