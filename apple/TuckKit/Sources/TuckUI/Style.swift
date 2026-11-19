import SwiftUI
import TuckKit

// MARK: - Type

extension TuckTokens.TypeStyle {
    var font: Font {
        let w: Font.Weight = switch weight {
        case ..<250: .ultraLight
        case ..<350: .light
        case ..<450: .regular
        case ..<550: .medium
        case ..<650: .semibold
        case ..<750: .bold
        default: .heavy
        }
        let design: Font.Design = switch family {
        case .ui: .default
        case .display: .rounded
        case .secret: .monospaced
        }
        #if os(iOS)
        // iOS: the token sizes are desktop sizes, so map the ramp onto text styles that follow Dynamic Type.
        let textStyle: Font.TextStyle = switch size {
        case 28...: .title
        case 26..<28: .title2
        case 20..<26: .title3
        case 13.5..<20: .body
        case 12..<13.5: .subheadline
        default: .caption
        }
        let f = Font.system(textStyle, design: design, weight: w)
        #else
        let f = Font.system(size: size, weight: w, design: design)
        #endif
        return tabular ? f.monospacedDigit() : f
    }
}

extension View {
    /// Applies a token type style: font, tracking and case.
    func tuckType(_ style: TuckTokens.TypeStyle) -> some View {
        font(style.font)
            .tracking(style.trackingEm * style.size)
            .textCase(style.uppercase ? .uppercase : nil)
    }
}

// MARK: - Metrics

/// Control sizes that differ between a pointer-driven Mac and a touch-driven iPhone or iPad.
enum TuckMetrics {
    #if os(iOS)
    /// Buttons and icon buttons: at least 44 pt (HIG touch target).
    static let control: CGFloat = TuckTokens.HitTargets.mobile
    /// Text fields.
    static let field: CGFloat = 48
    static let fieldShort: CGFloat = TuckTokens.HitTargets.mobile
    static let icon: CGFloat = TuckTokens.HitTargets.mobile
    static let rowMonogram: CGFloat = 36
    static let pageMargin: CGFloat = TuckTokens.Spacing.lg
    #else
    static let control: CGFloat = TuckTokens.Layout.buttonHeight
    static let field: CGFloat = TuckTokens.Layout.buttonHeight + 6
    static let fieldShort: CGFloat = TuckTokens.Layout.buttonHeight + 2
    static let icon: CGFloat = TuckTokens.HitTargets.desktop + 4
    static let rowMonogram: CGFloat = 28
    static let pageMargin: CGFloat = TuckTokens.Spacing.xl * 2
    #endif
}

extension View {
    /// No automatic capital letters in usernames, URLs and secrets (iOS only).
    func tuckNoAutocapitalization() -> some View {
        #if os(iOS)
        textInputAutocapitalization(.never)
        #else
        self
        #endif
    }

    /// On iOS, scrolls so large Dynamic Type sizes never push content off screen; centred when it fits.
    /// On macOS the content is left as is.
    @ViewBuilder func tuckScrollableCentered() -> some View {
        #if os(iOS)
        ScrollView {
            self
        }
        .scrollBounceBehavior(.basedOnSize)
        .defaultScrollAnchor(.center)
        #else
        self
        #endif
    }
}

/// Two button groups side by side, stacking (primary first) when they don't fit, e.g. at large text sizes.
struct AdaptiveButtonRow<Leading: View, Trailing: View>: View {
    @ViewBuilder let leading: Leading
    @ViewBuilder let trailing: Trailing

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack { leading; Spacer(); trailing }
            VStack(spacing: TuckTokens.Spacing.sm) { trailing; leading }
        }
    }
}

// MARK: - Contrast-aware fills and ink

/// Vibrant fill for groups and controls; switches to the stronger variant under Increase Contrast.
struct TuckFill: ShapeStyle {
    var strong = false
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        let high = environment.colorSchemeContrast == .increased
        switch (strong, high) {
        case (false, false): return TuckTokens.Fills.fill
        case (true, false): return TuckTokens.Fills.fill2
        case (false, true): return TuckTokens.Fills.fillContrast
        case (true, true): return TuckTokens.Fills.fill2Contrast
        }
    }
}

/// Secondary ink; uses the contrast ink-2 under Increase Contrast.
struct TuckInk2: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        environment.colorSchemeContrast == .increased
            ? TuckTokens.Colors.ink2Contrast : TuckTokens.Colors.ink2
    }
}

/// 1 px hairline; solid Soft Ink under Increase Contrast (DESIGN.md Fallbacks).
struct TuckHairline: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        environment.colorSchemeContrast == .increased
            ? TuckTokens.Colors.ink2Contrast : TuckTokens.Fills.hairline
    }
}

/// The shared text-field chrome: vibrant fill, a hairline at rest, and the 1.5 px ink focus ring (DESIGN.md Inputs).
/// `focused` comes from the caller's `@FocusState`; the ring never animates.
private struct TuckFieldChrome: ViewModifier {
    let focused: Bool
    let radius: CGFloat
    let minHeight: CGFloat
    var ringOpacity = 1.0
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .padding(.horizontal, TuckTokens.Spacing.md)
            .frame(minHeight: minHeight)
            .background(TuckFill(), in: shape)
            .overlay {
                shape.strokeBorder(TuckHairline(), lineWidth: 1)
            }
            .overlay {
                shape.strokeBorder(TuckTokens.Colors.ink, lineWidth: 1.5)
                    .opacity(focused ? ringOpacity : 0)
                    .allowsHitTesting(false)
            }
            .contentShape(shape)
    }
}

extension View {
    /// Fill, hairline and focus ring for a text field. Pass `focused` from the field's `@FocusState`.
    func tuckField(
        focused: Bool, minHeight: CGFloat = TuckMetrics.field,
        radius: CGFloat = TuckTokens.Radii.button, ringOpacity: Double = 1
    ) -> some View {
        modifier(TuckFieldChrome(focused: focused, radius: radius, minHeight: minHeight, ringOpacity: ringOpacity))
    }

    /// Neutral accent for pickers, checkboxes, sliders and carets, so the lining violet stays on the one primary
    /// action (The One Tint Rule).
    func tuckNeutralControls() -> some View {
        tint(TuckInk2())
    }
}

// MARK: - Secret text

/// The class of one character of a generated or revealed secret.
enum SecretCharacterClass: Equatable {
    case digit, symbol, other

    init(_ c: Character) {
        if c.isASCII, c.isNumber { self = .digit }
        else if c.isLetter || c.isWhitespace || c.isNumber { self = .other }
        else { self = .symbol }
    }
}

/// A secret with digits bold in Lining Ink and symbols underlined in Warn, so classes differ by weight and
/// underline as well as colour (DESIGN.md Secret type, The Not By Colour Rule).
func secretAttributed(_ text: String) -> AttributedString {
    var out = AttributedString()
    for ch in text {
        var piece = AttributedString(String(ch))
        switch SecretCharacterClass(ch) {
        case .digit:
            piece.inlinePresentationIntent = .stronglyEmphasized
            piece.foregroundColor = TuckTokens.Colors.liningInk
        case .symbol:
            piece.underlineStyle = Text.LineStyle(pattern: .solid, color: TuckTokens.Colors.warn)
        case .other:
            break
        }
        out.append(piece)
    }
    return out
}

// MARK: - Motion

extension Animation {
    static func tuck(_ duration: Double) -> Animation {
        let c = TuckTokens.Motion.easeOut
        return .timingCurve(c[0], c[1], c[2], c[3], duration: duration)
    }
    static var sheetOpen: Animation { .tuck(TuckTokens.Motion.sheetOpenDuration) }
    static var sheetClose: Animation { .tuck(TuckTokens.Motion.sheetCloseDuration) }
}

// MARK: - Buttons

/// Secondary action: a vibrant fill (never glass on glass).
struct TuckButtonStyle: ButtonStyle {
    var prominent = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let active = isEnabled && (hovering || configuration.isPressed)
        configuration.label
            .tuckType(TuckTokens.Typography.title)
            .foregroundStyle(isEnabled ? AnyShapeStyle(TuckTokens.Colors.ink) : AnyShapeStyle(TuckInk2()))
            .frame(maxWidth: .infinity, minHeight: TuckMetrics.control)
            .padding(.horizontal, TuckTokens.Spacing.md)
            .background(TuckFill(strong: active),
                        in: RoundedRectangle(cornerRadius: TuckTokens.Radii.button))
            .scaleEffect(isEnabled && configuration.isPressed && !reduceMotion ? 0.98 : 1)
            .animation(reduceMotion ? nil : .tuck(TuckTokens.Motion.pressDuration), value: configuration.isPressed)
            .onHover { hovering = $0 }
            .contentShape(RoundedRectangle(cornerRadius: TuckTokens.Radii.button))
    }
}

/// Icon-only button with the desktop hit target.
struct TuckIconButtonStyle: ButtonStyle {
    var selected = false
    /// The 28 pt desktop minimum instead of the default 32 pt (rows).
    var compact = false
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            #if os(iOS)
            .font(.body.weight(.medium))
            #else
            .font(.system(size: 14, weight: .medium))
            #endif
            .foregroundStyle(selected ? AnyShapeStyle(TuckTokens.Colors.ink) : AnyShapeStyle(TuckInk2()))
            .frame(minWidth: compact ? TuckTokens.HitTargets.desktop : TuckMetrics.icon,
                   minHeight: compact ? TuckTokens.HitTargets.desktop : TuckMetrics.icon)
            .background(
                TuckFill(strong: configuration.isPressed || selected),
                in: RoundedRectangle(cornerRadius: TuckTokens.Radii.button)
            )
            .opacity(hovering || selected || configuration.isPressed ? 1 : 0.92)
            .onHover { hovering = $0 }
            .contentShape(RoundedRectangle(cornerRadius: TuckTokens.Radii.button))
    }
}

/// A primary button that can't be pressed: legible secondary ink on a vibrant fill (the system's dimmed glass nearly
/// vanishes on Paper in light mode).
private struct TuckDisabledPrimaryStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .tuckType(TuckTokens.Typography.title)
            .foregroundStyle(TuckInk2())
            .padding(.horizontal, TuckTokens.Spacing.md)
            .frame(minHeight: TuckMetrics.control + 6)
            .background(TuckFill(strong: true), in: Capsule())
            .overlay(Capsule().strokeBorder(TuckHairline(), lineWidth: 1))
    }
}

private struct TuckPrimaryButton: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        if isEnabled {
            content
                .buttonStyle(.glassProminent)
                .tint(TuckTokens.Colors.lining)
                .controlSize(.large)
        } else {
            content.buttonStyle(TuckDisabledPrimaryStyle())
        }
    }
}

extension View {
    /// The one prominent action: system glass, tinted with the lining violet. Legible when disabled.
    func tuckPrimaryButton() -> some View {
        modifier(TuckPrimaryButton())
    }
}

// MARK: - Monogram

struct Monogram: View {
    let title: String
    /// Hue key: the site host when there is one, else the title.
    let key: String
    var size: CGFloat = 30
    @ScaledMetric(relativeTo: .body) private var scale: CGFloat = 1

    private var hue: Color { TuckTokens.Monogram.all[MonogramHash.hueIndex(for: key)] }

    var body: some View {
        let radius = size == TuckTokens.Layout.monogramHero
            ? TuckTokens.Radii.monogramHero : size * TuckTokens.Monogram.radiusRatio
        let side = size * min(scale, 1.6)
        RoundedRectangle(cornerRadius: radius)
            .fill(hue)
            .frame(width: side, height: side)
            .overlay {
                Text(String(title.first.map { Character($0.uppercased()) } ?? "?"))
                    .font(.system(size: side * 0.46, weight: .semibold, design: .rounded))
                    .foregroundStyle(TuckTokens.Monogram.text)
            }
            .accessibilityHidden(true)
    }

    init(item: ItemSummary, size: CGFloat = 30) {
        self.title = item.title
        self.key = item.primaryHost ?? item.title
        self.size = size
    }

    init(title: String, key: String, size: CGFloat = 30) {
        self.title = title
        self.key = key
        self.size = size
    }
}

extension MonogramHash {
    static func color(for item: ItemSummary) -> Color {
        TuckTokens.Monogram.all[hueIndex(for: item.primaryHost ?? item.title)]
    }
}

// MARK: - Strength meter

struct StrengthMeter: View {
    /// 0...4
    let level: Int
    let label: String

    private var color: Color {
        switch level {
        case ..<2: TuckTokens.Colors.danger
        case 2: TuckTokens.Colors.warn
        default: TuckTokens.Colors.ok
        }
    }

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.sm) {
            HStack(spacing: 3) {
                ForEach(0..<4, id: \.self) { i in
                    Capsule()
                        .fill(i < max(level, 1) ? AnyShapeStyle(color) : AnyShapeStyle(TuckFill(strong: true)))
                        .frame(height: 4)
                }
            }
            Text(label)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .fixedSize()
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Strength")
        .accessibilityValue(label)
    }
}

// MARK: - Live codes

/// A short step each second, so the ring rests between ticks.
struct CodeRing: View {
    let remaining: Int
    let period: Int
    var size: CGFloat = 22
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let fraction = period > 0 ? Double(remaining) / Double(period) : 0
        ZStack {
            Circle().stroke(TuckFill(strong: true), lineWidth: 3)
            Circle()
                .trim(from: 0, to: fraction)
                .stroke(TuckTokens.Colors.lining, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.3), value: remaining)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// Polls the vault core once per second for the codes it is shown.
@Observable
final class CodeTicker {
    private(set) var codes: [String: TotpCode] = [:]

    func run(ids: [String], model: AppModel) async {
        while !Task.isCancelled {
            for id in ids {
                if let code = await model.totp(id: id) { codes[id] = code }
            }
            let ms = Int(Date.now.timeIntervalSince1970 * 1000) % 1000
            try? await Task.sleep(for: .milliseconds(max(50, 1000 - ms)))
        }
    }
}

private struct LiveCodesVisibleKey: EnvironmentKey {
    static let defaultValue = true
}

extension EnvironmentValues {
    /// False while the codes can't be seen (the Mac Pocket sets it from its panel).
    var liveCodesVisible: Bool {
        get { self[LiveCodesVisibleKey.self] }
        set { self[LiveCodesVisibleKey.self] = newValue }
    }
}

enum LiveCodes {
    static func shouldRun(visible: Bool, scenePhase: ScenePhase, pausesWhenInactive: Bool) -> Bool {
        visible && (!pausesWhenInactive || scenePhase == .active)
    }

    /// iOS stops polling when the app isn't active; Mac codes keep ticking while another app is frontmost.
    static var pausesWhenInactive: Bool {
        #if os(iOS)
        true
        #else
        false
        #endif
    }
}

private struct LiveCodesModifier: ViewModifier {
    let ticker: CodeTicker
    let ids: [String]
    let model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.liveCodesVisible) private var visible

    private struct Key: Hashable {
        let ids: [String]
        let running: Bool
    }

    func body(content: Content) -> some View {
        let running = LiveCodes.shouldRun(visible: visible, scenePhase: scenePhase,
                                          pausesWhenInactive: LiveCodes.pausesWhenInactive)
        content.task(id: Key(ids: ids, running: running)) {
            guard running, !ids.isEmpty else { return }
            await ticker.run(ids: ids, model: model)
        }
    }
}

extension View {
    /// Polls `ticker` for `ids` only while the codes can be seen.
    func liveCodes(_ ticker: CodeTicker, ids: [String], model: AppModel) -> some View {
        modifier(LiveCodesModifier(ticker: ticker, ids: ids, model: model))
    }
}

func groupedCode(_ code: String) -> String {
    guard code.count == 6 else { return code }
    return code.prefix(3) + " " + code.suffix(3)
}

/// Digits read one by one, then the time left: "1 2 2 7 1 0, 28 seconds left".
func spokenCode(_ code: TotpCode) -> String {
    "\(code.code.map(String.init).joined(separator: " ")), \(code.secondsRemaining) seconds left"
}

struct LiveCodeLabel: View {
    let code: TotpCode?
    var style = TuckTokens.Typography.code

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            Text(code.map { groupedCode($0.code) } ?? "--- ---")
                .tuckType(style)
                .foregroundStyle(TuckTokens.Colors.ink)
                .contentTransition(.identity)
            if let code {
                CodeRing(remaining: Int(code.secondsRemaining), period: Int(code.period))
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("One-time code")
        .accessibilityValue(code.map(spokenCode) ?? "Loading")
    }
}

// MARK: - Environment

private struct OpenVaultWindowKey: EnvironmentKey {
    static let defaultValue: @MainActor () -> Void = {}
}

extension EnvironmentValues {
    /// Opens (and activates) the vault window. Set by the app.
    public var openVaultWindow: @MainActor () -> Void {
        get { self[OpenVaultWindowKey.self] }
        set { self[OpenVaultWindowKey.self] = newValue }
    }
}

/// Name and kind of this device for the footer and Devices sheet.
enum DeviceInfo {
    static var name: String {
        #if os(macOS)
        Host.current().localizedName ?? "This Mac"
        #else
        UIDevice.current.name
        #endif
    }
    static var kind: String {
        #if os(macOS)
        "This Mac"
        #else
        UIDevice.current.userInterfaceIdiom == .pad ? "This iPad" : "This iPhone"
        #endif
    }
    static var symbol: String {
        #if os(macOS)
        "laptopcomputer"
        #else
        UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        #endif
    }
}
