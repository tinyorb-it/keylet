import SwiftUI
import KeyletKit

// The password generator (Pocket sheet and Mac window sheet): type, length, character-set chips, a live preview and a
// strength meter (#25). The length slider resizes the current password instead of replacing it (#24).

/// Grows or shrinks a generated password by a few characters (#24), keeping what is already there.
enum PasswordResizer {
    /// Whether `c` belongs to a class the options turned on, and which.
    private enum Class: CaseIterable { case lower, upper, digit, symbol }

    private static func classOf(_ c: Character) -> Class? {
        if c.isASCII, c.isLowercase { return .lower }
        if c.isASCII, c.isUppercase { return .upper }
        if c.isASCII, c.isNumber { return .digit }
        if !c.isLetter, !c.isNumber { return .symbol }
        return nil
    }

    private static func enabled(_ options: PasswordOptions) -> [Class] {
        Class.allCases.filter {
            switch $0 {
            case .lower: options.lowercase
            case .upper: options.uppercase
            case .digit: options.digits
            case .symbol: options.symbols
            }
        }
    }

    /// `text` at `length` characters. Longer: `fresh(n)` supplies `n` new random characters that follow the options
    /// (the caller draws them from the secure generator). Shorter: the end is cut, and if that dropped a whole class
    /// the options turned on, one character from a class that has spare ones is swapped for a fresh one of it.
    static func resize(_ text: String, to length: Int, options: PasswordOptions,
                       fresh: (_ count: Int) throws -> [Character]) rethrows -> String {
        var chars = Array(text)
        if length > chars.count {
            chars += try fresh(length - chars.count)
        } else if length < chars.count {
            chars.removeLast(chars.count - length)
        }
        let wanted = enabled(options)
        for missing in wanted where !chars.contains(where: { classOf($0) == missing }) {
            // A character of the missing class, from a fresh sample.
            var replacement: Character?
            for _ in 0..<8 where replacement == nil {
                replacement = try fresh(max(8, length)).first { classOf($0) == missing }
            }
            guard let replacement else { continue }
            var counts: [Class: Int] = [:]
            for c in chars { if let k = classOf(c) { counts[k, default: 0] += 1 } }
            // Only swap out a character whose class keeps another one (or whose class is not wanted at all).
            let spare = chars.indices.filter {
                guard let k = classOf(chars[$0]) else { return true }
                return !wanted.contains(k) || (counts[k] ?? 0) > 1
            }
            if let at = spare.randomElement() { chars[at] = replacement }
        }
        return String(chars)
    }
}

@Observable
final class GeneratorModel {
    enum Mode: String, CaseIterable { case password = "Password", passphrase = "Passphrase", pin = "PIN" }

    /// One character set of a password, as a chip.
    enum CharSet: CaseIterable, Identifiable {
        case upper, lower, digits, symbols
        var id: Self { self }
        var chipLabel: String {
            switch self {
            case .upper: "A–Z"
            case .lower: "a–z"
            case .digits: "0–9"
            case .symbols: "!@#"
            }
        }
        var spokenName: String {
            switch self {
            case .upper: "Uppercase letters"
            case .lower: "Lowercase letters"
            case .digits: "Digits"
            case .symbols: "Symbols"
            }
        }
    }

    // A setter fires `didSet` even when the value did not change (a slider held at its end writes the same value
    // on every drag event), so each one compares with the old value first.
    var mode = Mode.password { didSet { if mode != oldValue { regenerate() } } }
    /// Dragging changes the length by whole characters; the current password grows or shrinks, it is not replaced.
    var length = 20.0 {
        didSet { if Int(length) != Int(oldValue) { resizeCurrent() } }
    }
    var lowercase = true { didSet { if lowercase != oldValue { regenerate() } } }
    var uppercase = true { didSet { if uppercase != oldValue { regenerate() } } }
    var digits = true { didSet { if digits != oldValue { regenerate() } } }
    var symbols = true { didSet { if symbols != oldValue { regenerate() } } }
    var avoidAmbiguous = false { didSet { if avoidAmbiguous != oldValue { regenerate() } } }
    var words = 5.0 { didSet { if Int(words) != Int(oldValue) { regenerate() } } }
    var capitalize = false { didSet { if capitalize != oldValue { regenerate() } } }
    var includeNumber = false { didSet { if includeNumber != oldValue { regenerate() } } }
    /// Digits of a PIN; like the password length it grows or shrinks the current one.
    var pinLength = 6.0 { didSet { if Int(pinLength) != Int(oldValue) { resizeCurrent() } } }

    static let pinRange = 4.0...12.0

    private(set) var output: Generated?
    private(set) var error: String?

    init() { regenerate() }

    var rating: EntropyRating? { output.map { Generator.rating(forEntropyBits: $0.entropyBits) } }

    // MARK: Character-set chips

    func isOn(_ set: CharSet) -> Bool {
        switch set {
        case .upper: uppercase
        case .lower: lowercase
        case .digits: digits
        case .symbols: symbols
        }
    }

    var enabledSetCount: Int { CharSet.allCases.filter(isOn).count }

    /// A password needs at least one set, so the last one that is on stays on.
    func canToggle(_ set: CharSet) -> Bool { !isOn(set) || enabledSetCount > 1 }

    /// Flips a set (a new password is made). Returns false, changing nothing, for the last one that is on.
    @discardableResult
    func toggle(_ set: CharSet) -> Bool {
        guard canToggle(set) else { return false }
        switch set {
        case .upper: uppercase.toggle()
        case .lower: lowercase.toggle()
        case .digits: digits.toggle()
        case .symbols: symbols.toggle()
        }
        return true
    }

    // MARK: Generating

    private var passwordOptions: PasswordOptions {
        PasswordOptions(length: UInt32(length), lowercase: lowercase, uppercase: uppercase,
                        digits: digits, symbols: symbols, avoidAmbiguous: avoidAmbiguous)
    }

    /// The length changed: append or cut characters of the current password. Falls back to a fresh one when there
    /// is none yet.
    func resizeCurrent() {
        guard let current = output?.text, !current.isEmpty else { return regenerate() }
        switch mode {
        case .password: resizePassword(current)
        case .pin: setPin(Self.resizedPin(current, to: Int(pinLength)))
        case .passphrase: regenerate()
        }
    }

    private func resizePassword(_ current: String) {
        let options = passwordOptions
        do {
            let text = try PasswordResizer.resize(current, to: Int(length), options: options) { count in
                var sample = try Generator.password(PasswordOptions(
                    length: UInt32(max(8, count)), lowercase: options.lowercase, uppercase: options.uppercase,
                    digits: options.digits, symbols: options.symbols, avoidAmbiguous: options.avoidAmbiguous)).text
                defer { sample = "" }
                return Array(sample.shuffled().prefix(max(count, 0)))
            }
            // The entropy of a random password depends only on its options and length.
            let bits = try Generator.password(options).entropyBits
            output = Generated(text: text, entropyBits: bits)
            error = nil
        } catch {
            regenerate()
        }
    }

    /// A PIN of `length` digits: the current one cut, or extended with fresh random digits.
    static func resizedPin(_ pin: String, to length: Int) -> String {
        let digits = pin.filter(\.isNumber)
        if digits.count >= length { return String(digits.prefix(length)) }
        return digits + randomDigits(length - digits.count)
    }

    static func randomDigits(_ count: Int) -> String {
        String((0..<max(count, 0)).map { _ in Character(String(Int.random(in: 0...9))) })
    }

    private func setPin(_ text: String) {
        output = Generated(text: text, entropyBits: Double(text.count) * log2(10.0))
        error = nil
    }

    func regenerate() {
        do {
            switch mode {
            case .password:
                // At least one class must stay on; fall back to lowercase.
                if !(lowercase || uppercase || digits || symbols) { lowercase = true; return }
                output = try Generator.password(PasswordOptions(
                    length: UInt32(length), lowercase: lowercase, uppercase: uppercase,
                    digits: digits, symbols: symbols, avoidAmbiguous: avoidAmbiguous))
            case .passphrase:
                output = try Generator.passphrase(PassphraseOptions(
                    words: UInt32(words), separator: "-", capitalize: capitalize, includeNumber: includeNumber))
            case .pin:
                setPin(Self.randomDigits(Int(pinLength)))
            }
            error = nil
        } catch {
            output = nil
            self.error = (error as? LocalizedError)?.errorDescription ?? "Couldn't generate that."
        }
    }
}

// MARK: - View

struct GenerateSheet: View {
    let model: AppModel
    @State private var gen = GeneratorModel()
    @State private var flash = CopyFlash()
    /// What this device remembers of past copies (#26); loaded when the sheet opens, reloaded after a copy.
    @State private var history: [GeneratorEntryRecord] = []
    /// Counts presses of "Generate another", to turn its arrow once per press.
    @State private var turns = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Picker("Type", selection: $gen.mode) {
                    ForEach(GeneratorModel.Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Type")

                preview

                if let rating = gen.rating {
                    StrengthMeter(level: Int(rating.level),
                                  label: "\(rating.label) · \(Int(gen.output?.entropyBits ?? 0)) bits")
                }
                if let error = gen.error {
                    Text(error).foregroundStyle(KeyletTokens.Colors.danger).keyletType(KeyletTokens.Typography.body)
                }

                controls

                copyButton

                if !history.isEmpty {
                    GeneratorHistoryList(model: model, entries: history) {
                        await model.clearGeneratorHistory()
                        history = await model.generatorHistory()
                    }
                }
            }
            .keyletType(KeyletTokens.Typography.body)
            .padding(.horizontal, KeyletTokens.Spacing.lg)
            .padding(.bottom, KeyletTokens.Spacing.md)
        }
        .task { history = await model.generatorHistory() }
    }

    // MARK: Preview

    /// The live preview: it changes the moment a chip, the slider or the type changes.
    private var preview: some View {
        HStack {
            Text(gen.output.map { secretAttributed($0.text) } ?? AttributedString(" "))
                .keyletType(KeyletTokens.Typography.secret)
                .lineLimit(3)
                .minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                .textSelection(.enabled)
                .accessibilityLabel("Generated \(gen.mode.rawValue.lowercased())")
                .accessibilityValue(Text(verbatim: gen.output?.text ?? "").speechSpellsOutCharacters(gen.mode != .passphrase))
            Button {
                turns += 1
                gen.regenerate()
            } label: {
                Image(systemName: "arrow.clockwise")
                    .rotationEffect(.degrees(Double(turns) * 360))
                    .animation(reduceMotion || InputOrigin.isKeyboard ? nil : .keylet(0.3), value: turns)
            }
            .buttonStyle(KeyletIconButtonStyle())
            .accessibilityLabel("Generate another")
            .help("Generate another")
        }
        .padding(KeyletTokens.Spacing.md)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
    }

    // MARK: Controls

    @ViewBuilder private var controls: some View {
        switch gen.mode {
        case .password:
            sliderRow("Length", value: $gen.length, range: 8...64, shown: Int(gen.length))
            ChipFlow {
                ForEach(GeneratorModel.CharSet.allCases) { set in
                    GeneratorChip(title: set.chipLabel, spokenName: set.spokenName, isOn: gen.isOn(set),
                                  locked: !gen.canToggle(set)) { gen.toggle(set) }
                }
                GeneratorChip(title: "No look-alikes", spokenName: "Skip look-alike characters",
                              isOn: gen.avoidAmbiguous, locked: false) { gen.avoidAmbiguous.toggle(); return true }
            }
        case .passphrase:
            sliderRow("Words", value: $gen.words, range: 3...10, shown: Int(gen.words))
            ChipFlow {
                GeneratorChip(title: "Capitalise", spokenName: "Capitalise words", isOn: gen.capitalize, locked: false) {
                    gen.capitalize.toggle(); return true
                }
                GeneratorChip(title: "Add a number", spokenName: "Add a number", isOn: gen.includeNumber, locked: false) {
                    gen.includeNumber.toggle(); return true
                }
            }
        case .pin:
            sliderRow("Digits", value: $gen.pinLength, range: GeneratorModel.pinRange, shown: Int(gen.pinLength))
            Text("A PIN is short on purpose. Use one only where a site or device asks for a PIN.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func sliderRow(_ title: String, value: Binding<Double>, range: ClosedRange<Double>, shown: Int) -> some View {
        HStack {
            Text(title).frame(minWidth: 52, alignment: .leading)
            Slider(value: value, in: range, step: 1)
            Text("\(shown)").monospacedDigit().frame(minWidth: 26, alignment: .trailing)
        }
        // One adjustable element for the caption, slider and number, so VoiceOver reads "Length, 20" once.
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue("\(shown)")
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: value.wrappedValue = min(range.upperBound, value.wrappedValue + 1)
            case .decrement: value.wrappedValue = max(range.lowerBound, value.wrappedValue - 1)
            @unknown default: break
            }
        }
    }

    // MARK: Copy

    private var copyButton: some View {
        let copied = flash.isActive()
        return Button {
            guard let text = gen.output?.text else { return }
            flash.fire()
            // Copying is "using" the value, so it is remembered here; a slider tick or a new roll never is.
            let kind: GeneratorKindRecord = gen.mode == .passphrase ? .passphrase : .password
            Task {
                await model.copyGenerated(text, kind: kind)
                history = await model.generatorHistory()
            }
        } label: {
            Label {
                Text(copied ? "Copied" : "Copy").contentTransition(.opacity)
            } icon: {
                CopyIcon(copied: copied, animated: flash.animated)
            }
            .animation(CopyFeedback.animation(reduceMotion: reduceMotion, animated: flash.animated), value: copied)
            .frame(maxWidth: .infinity, minHeight: KeyletTokens.Layout.buttonXlHeight - 16)
        }
        .keyletPrimaryButton()
        .disabled(gen.output == nil)
    }
}

// MARK: - Chips

/// A toggle chip (DESIGN.md Chip (toggle)): 30 pt, 10 pt radius, vibrant fill; on is fill 2, a 1.5 pt Soft Ink ring,
/// ink text and a leading check. The check's room is always kept, so a chip never changes width when toggled.
struct GeneratorChip: View {
    let title: String
    let spokenName: String
    let isOn: Bool
    /// The last set that is on: tapping does nothing.
    let locked: Bool
    /// Flips the chip's setting; false when it refused.
    let toggle: () -> Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    var body: some View {
        Button {
            let flip = { if toggle() { Haptics.play(.toggle) } }
            if reduceMotion || InputOrigin.isKeyboard {
                var t = Transaction()
                t.disablesAnimations = true
                withTransaction(t, flip)
            } else {
                flip()
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "checkmark")
                    .font(.system(size: 10, weight: .bold))
                    .opacity(isOn ? 1 : 0)
                    .scaleEffect(isOn ? 1 : 0.6)
                    .frame(width: 11)
                Text(title).keyletType(KeyletTokens.Typography.title)
            }
            .foregroundStyle(isOn ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .frame(minHeight: 30)
            .background(KeyletFill(strong: isOn || hovering),
                        in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip, style: .continuous)
                    .strokeBorder(KeyletInk2(), lineWidth: 1.5)
                    .opacity(isOn ? 1 : 0)
            }
            .animation(.keylet(KeyletTokens.Motion.colorDuration), value: isOn)
            .contentShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip, style: .continuous))
        }
        .buttonStyle(ChipPressStyle())
        .onHover { hovering = $0 }
        .accessibilityLabel(spokenName)
        .accessibilityValue(isOn ? "On" : "Off")
        .accessibilityAddTraits(.isToggle)
        .accessibilityHint(locked ? "At least one set has to stay on" : "")
        .help(locked ? "At least one set has to stay on" : spokenName)
    }
}

/// Press feedback only: a small scale, none under Reduce Motion.
private struct ChipPressStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : .keylet(KeyletTokens.Motion.pressDuration), value: configuration.isPressed)
    }
}

/// Chips side by side, wrapping onto the next line when the row is full.
struct ChipFlow: Layout {
    var spacing: CGFloat = KeyletTokens.Spacing.sm

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        layout(in: proposal.width ?? .infinity, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let result = layout(in: bounds.width, subviews: subviews)
        for (subview, origin) in zip(subviews, result.origins) {
            subview.place(at: CGPoint(x: bounds.minX + origin.x, y: bounds.minY + origin.y), proposal: .unspecified)
        }
    }

    private func layout(in width: CGFloat, subviews: Subviews) -> (size: CGSize, origins: [CGPoint]) {
        var origins: [CGPoint] = []
        var x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, maxX: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0, x + size.width > width { x = 0; y += rowHeight + spacing; rowHeight = 0 }
            origins.append(CGPoint(x: x, y: y))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
            maxX = max(maxX, x - spacing)
        }
        return (CGSize(width: maxX, height: y + rowHeight), origins)
    }
}

