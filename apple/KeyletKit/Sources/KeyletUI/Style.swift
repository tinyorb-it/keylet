import SwiftUI
import KeyletKit

// MARK: - Type

extension KeyletTokens.TypeStyle {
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
    func keyletType(_ style: KeyletTokens.TypeStyle) -> some View {
        font(style.font)
            .tracking(style.trackingEm * style.size)
            .textCase(style.uppercase ? .uppercase : nil)
    }
}

// MARK: - Metrics

/// Control sizes that differ between a pointer-driven Mac and a touch-driven iPhone or iPad.
enum KeyletMetrics {
    #if os(iOS)
    /// Buttons and icon buttons: at least 44 pt (HIG touch target).
    static let control: CGFloat = KeyletTokens.HitTargets.mobile
    /// Text fields.
    static let field: CGFloat = 48
    static let fieldShort: CGFloat = KeyletTokens.HitTargets.mobile
    static let icon: CGFloat = KeyletTokens.HitTargets.mobile
    static let rowMonogram: CGFloat = 36
    static let pageMargin: CGFloat = KeyletTokens.Spacing.lg
    #else
    static let control: CGFloat = KeyletTokens.Layout.buttonHeight
    static let field: CGFloat = KeyletTokens.Layout.buttonHeight + 6
    static let fieldShort: CGFloat = KeyletTokens.Layout.buttonHeight + 2
    static let icon: CGFloat = KeyletTokens.HitTargets.desktop + 4
    static let rowMonogram: CGFloat = 28
    static let pageMargin: CGFloat = KeyletTokens.Spacing.xl * 2
    #endif
}

extension View {
    /// No automatic capital letters in usernames, URLs and secrets (iOS only).
    func keyletNoAutocapitalization() -> some View {
        #if os(iOS)
        textInputAutocapitalization(.never)
        #else
        self
        #endif
    }

    /// On iOS, scrolls so large Dynamic Type sizes never push content off screen; centred when it fits.
    /// On macOS the content is left as is.
    @ViewBuilder func keyletScrollableCentered() -> some View {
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
            VStack(spacing: KeyletTokens.Spacing.sm) { trailing; leading }
        }
    }
}

// MARK: - Contrast-aware fills and ink

/// Vibrant fill for groups and controls; switches to the stronger variant under Increase Contrast.
struct KeyletFill: ShapeStyle {
    var strong = false
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        let high = environment.colorSchemeContrast == .increased
        switch (strong, high) {
        case (false, false): return KeyletTokens.Fills.fill
        case (true, false): return KeyletTokens.Fills.fill2
        case (false, true): return KeyletTokens.Fills.fillContrast
        case (true, true): return KeyletTokens.Fills.fill2Contrast
        }
    }
}

/// The system's selected-text colour, or nil when the view isn't on a selected Mac list row. An active list draws its
/// selection in the owner's accent colour, on which Keylet's own colours are hard to read (ink-2 on the default blue in
/// light mode: 2.2:1).
nonisolated private func selectedRowInk(_ environment: EnvironmentValues) -> Color? {
    #if os(macOS)
    if environment.backgroundProminence == .increased { return Color(nsColor: .alternateSelectedControlTextColor) }
    #endif
    return nil
}

/// Primary ink for list rows; follows the system's colour on a selected row.
struct KeyletInk: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        selectedRowInk(environment) ?? KeyletTokens.Colors.ink
    }
}

/// Secondary ink; uses the contrast ink-2 under Increase Contrast and follows the system's colour on a selected row.
struct KeyletInk2: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        if let selected = selectedRowInk(environment) { return selected }
        return environment.colorSchemeContrast == .increased
            ? KeyletTokens.Colors.ink2Contrast : KeyletTokens.Colors.ink2
    }
}

/// Lining for the live-code ring; follows the system's colour on a selected row.
struct KeyletLining: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        selectedRowInk(environment) ?? KeyletTokens.Colors.lining
    }
}

/// 1 px hairline; solid Soft Ink under Increase Contrast (DESIGN.md Fallbacks).
struct KeyletHairline: ShapeStyle {
    func resolve(in environment: EnvironmentValues) -> some ShapeStyle {
        environment.colorSchemeContrast == .increased
            ? KeyletTokens.Colors.ink2Contrast : KeyletTokens.Fills.hairline
    }
}

/// The shared text-field chrome: vibrant fill, a hairline at rest, and the 1.5 px ink focus ring (DESIGN.md Inputs).
/// `focused` comes from the caller's `@FocusState`; the ring never animates.
private struct KeyletFieldChrome: ViewModifier {
    let focused: Bool
    let radius: CGFloat
    let minHeight: CGFloat
    var ringOpacity = 1.0
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .frame(minHeight: minHeight)
            .background(KeyletFill(), in: shape)
            .overlay {
                shape.strokeBorder(KeyletHairline(), lineWidth: 1)
            }
            .overlay {
                shape.strokeBorder(KeyletTokens.Colors.ink, lineWidth: 1.5)
                    .opacity(focused ? ringOpacity : 0)
                    .allowsHitTesting(false)
            }
            .contentShape(shape)
    }
}

extension View {
    /// Fill, hairline and focus ring for a text field. Pass `focused` from the field's `@FocusState`.
    func keyletField(
        focused: Bool, minHeight: CGFloat = KeyletMetrics.field,
        radius: CGFloat = KeyletTokens.Radii.button, ringOpacity: Double = 1
    ) -> some View {
        modifier(KeyletFieldChrome(focused: focused, radius: radius, minHeight: minHeight, ringOpacity: ringOpacity))
    }

    /// Neutral accent for pickers, checkboxes, sliders and carets, so the lining violet stays on the one primary
    /// action (The One Tint Rule).
    func keyletNeutralControls() -> some View {
        tint(KeyletInk2())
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
            piece.foregroundColor = KeyletTokens.Colors.liningInk
        case .symbol:
            piece.underlineStyle = Text.LineStyle(pattern: .solid, color: KeyletTokens.Colors.warn)
        case .other:
            break
        }
        out.append(piece)
    }
    return out
}

// MARK: - Motion

extension Animation {
    static func keylet(_ duration: Double) -> Animation {
        let c = KeyletTokens.Motion.easeOut
        return .timingCurve(c[0], c[1], c[2], c[3], duration: duration)
    }
    static var sheetOpen: Animation { .keylet(KeyletTokens.Motion.sheetOpenDuration) }
    static var sheetClose: Animation { .keylet(KeyletTokens.Motion.sheetCloseDuration) }
}

// MARK: - Buttons

/// Secondary action: a vibrant fill (never glass on glass).
struct KeyletButtonStyle: ButtonStyle {
    var prominent = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let active = isEnabled && (hovering || configuration.isPressed)
        configuration.label
            .keyletType(KeyletTokens.Typography.title)
            .foregroundStyle(isEnabled ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
            .frame(maxWidth: .infinity, minHeight: KeyletMetrics.control)
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .background(KeyletFill(strong: active),
                        in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.button))
            .scaleEffect(isEnabled && configuration.isPressed && !reduceMotion ? 0.98 : 1)
            .animation(reduceMotion ? nil : .keylet(KeyletTokens.Motion.pressDuration), value: configuration.isPressed)
            .onHover { hovering = $0 }
            .contentShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.button))
    }
}

/// Icon-only button with the desktop hit target.
struct KeyletIconButtonStyle: ButtonStyle {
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
            .foregroundStyle(selected ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
            .frame(minWidth: compact ? KeyletTokens.HitTargets.desktop : KeyletMetrics.icon,
                   minHeight: compact ? KeyletTokens.HitTargets.desktop : KeyletMetrics.icon)
            .background(
                KeyletFill(strong: configuration.isPressed || selected),
                in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.button)
            )
            .opacity(hovering || selected || configuration.isPressed ? 1 : 0.92)
            .onHover { hovering = $0 }
            .contentShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.button))
    }
}

/// A primary button that can't be pressed: legible secondary ink on a vibrant fill (the system's dimmed glass nearly
/// vanishes on Paper in light mode).
private struct KeyletDisabledPrimaryStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .keyletType(KeyletTokens.Typography.title)
            .foregroundStyle(KeyletInk2())
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .frame(minHeight: KeyletMetrics.control + 6)
            .background(KeyletFill(strong: true), in: Capsule())
            .overlay(Capsule().strokeBorder(KeyletHairline(), lineWidth: 1))
    }
}

private struct KeyletPrimaryButton: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        if isEnabled {
            content
                .buttonStyle(.glassProminent)
                .tint(KeyletTokens.Colors.lining)
                .controlSize(.large)
        } else {
            content.buttonStyle(KeyletDisabledPrimaryStyle())
        }
    }
}

extension View {
    /// The one prominent action: system glass, tinted with the lining violet. Legible when disabled.
    func keyletPrimaryButton() -> some View {
        modifier(KeyletPrimaryButton())
    }
}

// MARK: - Monogram

extension View {
    /// Lets the monograms below show each site's own icon (macOS; iOS keeps letters).
    @ViewBuilder func siteIcons(_ model: AppModel) -> some View {
        #if os(macOS)
        environment(\.siteIcons, model.siteIcons)
        #else
        self
        #endif
    }
}

struct Monogram: View {
    let title: String
    /// Hue key: the site host when there is one, else the title.
    let key: String
    /// The site whose own icon replaces the letter once it is known; nil for devices and the like.
    let host: String?
    var size: CGFloat = 30
    @ScaledMetric(relativeTo: .body) private var scale: CGFloat = 1
    @Environment(\.siteIcons) private var icons

    private var hue: Color { KeyletTokens.Monogram.all[MonogramHash.hueIndex(for: key)] }

    /// The 84 pt hero keeps its letter: a 16 pt favicon blown up that far only looks blurry.
    private var wantsIcon: Bool { host != nil && size < KeyletTokens.Layout.monogramHero }

    var body: some View {
        let radius = size == KeyletTokens.Layout.monogramHero
            ? KeyletTokens.Radii.monogramHero : size * KeyletTokens.Monogram.radiusRatio
        let side = size * min(scale, 1.6)
        let slot = wantsIcon && icons?.isEnabled == true ? host.flatMap { icons?.slot(for: $0) } : nil
        ZStack {
            RoundedRectangle(cornerRadius: radius)
                .fill(hue)
                .frame(width: side, height: side)
                .overlay {
                    Text(String(title.first.map { Character($0.uppercased()) } ?? "?"))
                        .font(.system(size: side * 0.46, weight: .semibold, design: .rounded))
                        .foregroundStyle(KeyletTokens.Monogram.text)
                }
            if let image = slot?.image {
                SiteIconTile(image: image, full: slot?.full ?? false, side: side, radius: radius)
            }
        }
        .frame(width: side, height: side)
        .task(id: IconRequest(host: wantsIcon ? host : nil, epoch: icons?.epoch ?? 0, enabled: icons?.isEnabled ?? false)) {
            guard let host, wantsIcon else { return }
            await icons?.load(host: host)
        }
        .accessibilityHidden(true)
    }

    private struct IconRequest: Hashable {
        let host: String?
        let epoch: Int
        let enabled: Bool
    }

    init(item: ItemSummary, size: CGFloat = 30) {
        self.title = item.title
        self.key = item.primaryHost ?? item.title
        self.host = item.primaryHost
        self.size = size
    }

    init(title: String, key: String, size: CGFloat = 30) {
        self.title = title
        self.key = key
        self.host = nil
        self.size = size
    }
}

extension MonogramHash {
    static func color(for item: ItemSummary) -> Color {
        KeyletTokens.Monogram.all[hueIndex(for: item.primaryHost ?? item.title)]
    }
}

// MARK: - Strength meter

struct StrengthMeter: View {
    /// 0...4
    let level: Int
    let label: String

    private var color: Color {
        switch level {
        case ..<2: KeyletTokens.Colors.danger
        case 2: KeyletTokens.Colors.warn
        default: KeyletTokens.Colors.ok
        }
    }

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            HStack(spacing: 3) {
                ForEach(0..<4, id: \.self) { i in
                    Capsule()
                        .fill(i < max(level, 1) ? AnyShapeStyle(color) : AnyShapeStyle(KeyletFill(strong: true)))
                        .frame(height: 4)
                }
            }
            Text(label)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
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
            Circle().stroke(KeyletFill(strong: true), lineWidth: 3)
            Circle()
                .trim(from: 0, to: fraction)
                .stroke(KeyletLining(), style: StrokeStyle(lineWidth: 3, lineCap: .round))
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
    var style = KeyletTokens.Typography.code
    /// While true the digits read "Copied" (#22).
    var copied = false
    var animated = true

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            CodeDigits(text: code.map { groupedCode($0.code) } ?? "--- ---", copied: copied, animated: animated)
                .keyletType(style)
                .foregroundStyle(KeyletTokens.Colors.ink)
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
