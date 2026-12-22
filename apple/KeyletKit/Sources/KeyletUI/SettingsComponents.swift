#if os(macOS)
import SwiftUI
import KeyletKit

// The pieces the Mac Settings (⌘, and the Pocket's Settings sheet) is built from: a card of rows, each row an icon
// tile (SF Symbol on a coloured rounded square, as in System Settings), a short title, an optional one-line help and
// a control at the trailing edge. Tile hues are the monogram hues (DESIGN.md), the only colour in the app besides
// the one Lining Violet action.

/// A coloured rounded square with a white SF Symbol, the size and radius of a list monogram.
struct SettingsTile: View {
    let symbol: String
    let hue: Color
    var size: CGFloat = 28

    var body: some View {
        RoundedRectangle(cornerRadius: size * KeyletTokens.Monogram.radiusRatio, style: .continuous)
            .fill(hue)
            .frame(width: size, height: size)
            .overlay {
                Image(systemName: symbol)
                    .font(.system(size: size * 0.5, weight: .medium))
                    .foregroundStyle(KeyletTokens.Monogram.text)
            }
            .accessibilityHidden(true)
    }
}

/// Hues for the tiles, by name, so a section keeps one look.
enum SettingsHue {
    static let rose = KeyletTokens.Monogram.rose
    static let orange = KeyletTokens.Monogram.orange
    static let amber = KeyletTokens.Monogram.amber
    static let green = KeyletTokens.Monogram.green
    static let teal = KeyletTokens.Monogram.teal
    static let blue = KeyletTokens.Monogram.blue
    static let indigo = KeyletTokens.Monogram.indigo
    static let purple = KeyletTokens.Monogram.purple
}

/// A titled group: a vibrant-fill card whose rows are separated by an inset hairline.
struct SettingsCard<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text(title)
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletInk2())
                .padding(.horizontal, KeyletTokens.Spacing.md)
                .accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
                Group(subviews: content) { rows in
                    ForEach(rows.indices, id: \.self) { i in
                        if i > 0 {
                            Rectangle().fill(KeyletHairline()).frame(height: 1)
                                .padding(.leading, KeyletTokens.Spacing.md * 2 + SettingsMetrics.tile)
                        }
                        rows[i]
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card, style: .continuous))
            .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card, style: .continuous))
        }
        .accessibilityElement(children: .contain)
    }
}

enum SettingsMetrics {
    static let tile: CGFloat = 28
    static let rowMinHeight: CGFloat = 48
    /// Where text starts inside a row: padding, tile, gap. Expanded content lines up with it.
    static var textInset: CGFloat { KeyletTokens.Spacing.md * 2 + tile }
}

/// One row: tile, title, optional help, trailing control. A small control (switch, button) stays at the trailing edge
/// and the help wraps beside it. A wide control (a segmented picker, a menu) drops under the text when the row is too
/// narrow for both (the Pocket is 360 wide, and Dynamic Type makes labels longer).
struct SettingsRow<Trailing: View>: View {
    let symbol: String
    let hue: Color
    let title: String
    var detail: String?
    /// Draws the help in the warning colour (a missing Recovery Kit).
    var warn = false
    var wideControl = false
    @ViewBuilder let trailing: Trailing

    var body: some View {
        Group {
            if wideControl {
                ViewThatFits(in: .horizontal) {
                    inline
                    stacked
                }
            } else {
                inline
            }
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.vertical, 10)
        .frame(minHeight: SettingsMetrics.rowMinHeight)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }

    private var inline: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            SettingsTile(symbol: symbol, hue: hue)
            text.frame(maxWidth: .infinity, alignment: .leading)
            trailing.fixedSize()
        }
    }

    private var stacked: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            HStack(spacing: KeyletTokens.Spacing.md) {
                SettingsTile(symbol: symbol, hue: hue)
                text
            }
            trailing.padding(.leading, SettingsMetrics.textInset - KeyletTokens.Spacing.md)
        }
    }

    private var text: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletTokens.Colors.ink)
                .fixedSize(horizontal: false, vertical: true)
            if let detail {
                Text(detail).keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(warn ? AnyShapeStyle(KeyletTokens.Colors.warn) : AnyShapeStyle(KeyletInk2()))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

extension SettingsRow where Trailing == EmptyView {
    init(symbol: String, hue: Color, title: String, detail: String? = nil, warn: Bool = false) {
        self.init(symbol: symbol, hue: hue, title: title, detail: detail, warn: warn, wideControl: false) { EmptyView() }
    }
}

/// A row with a switch.
struct SettingsToggleRow: View {
    let symbol: String
    let hue: Color
    let title: String
    var detail: String?
    @Binding var isOn: Bool
    var identifier: String?

    var body: some View {
        SettingsRow(symbol: symbol, hue: hue, title: title, detail: detail) {
            // An empty label, not `.labelsHidden()`: with that, AppKit calls the switch a checkbox and VoiceOver finds an
            // extra view inside it.
            Toggle("", isOn: $isOn)
                .toggleStyle(.switch)
                .accessibilityLabel(title)
                .accessibilityIdentifier(identifier ?? "")
        }
    }
}

/// Free-form content under a row, lined up with the row's text. Opens with the card's row it belongs to.
struct SettingsDrawer<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) { content }
            .padding(.leading, SettingsMetrics.textInset)
            .padding(.trailing, KeyletTokens.Spacing.md)
            .padding(.bottom, KeyletTokens.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A small text-style button for a row's trailing edge: "Open", "Manage", "Set up…".
struct SettingsActionButton: View {
    let title: String
    var identifier: String?
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .buttonStyle(KeyletButtonStyle())
            .fixedSize()
            .accessibilityIdentifier(identifier ?? "")
    }
}

/// A row that opens and closes a drawer; the chevron turns, the drawer fades in (nothing moves under Reduce Motion).
struct SettingsDisclosureRow<Trailing: View, Drawer: View>: View {
    let symbol: String
    let hue: Color
    let title: String
    var detail: String?
    @Binding var expanded: Bool
    @ViewBuilder let trailing: Trailing
    @ViewBuilder let drawer: Drawer
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 0) {
            SettingsRow(symbol: symbol, hue: hue, title: title, detail: detail) {
                HStack(spacing: KeyletTokens.Spacing.sm) {
                    trailing
                    Button {
                        withAnimation(reduceMotion ? nil : .keylet(0.18)) { expanded.toggle() }
                    } label: {
                        Image(systemName: "chevron.right")
                            .rotationEffect(.degrees(expanded ? 90 : 0))
                    }
                    .buttonStyle(KeyletIconButtonStyle(compact: true))
                    .accessibilityLabel(expanded ? "Hide \(title)" : "Show \(title)")
                    .accessibilityValue(expanded ? "Expanded" : "Collapsed")
                }
            }
            if expanded {
                SettingsDrawer { drawer }
                    .transition(.opacity)
            }
        }
    }
}

private struct OpenDevicesKey: EnvironmentKey {
    static let defaultValue: (@MainActor () -> Void)? = nil
}

extension EnvironmentValues {
    /// Opens the Devices screen from Settings. Set by the Pocket, where Devices is a sibling sheet; nil elsewhere
    /// (the Settings window), where the row says where Devices lives instead.
    var openDevices: (@MainActor () -> Void)? {
        get { self[OpenDevicesKey.self] }
        set { self[OpenDevicesKey.self] = newValue }
    }
}
#endif
