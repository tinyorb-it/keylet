import SwiftUI
import KeyletKit
#if canImport(AppKit)
import AppKit
#endif

// Copy feedback shared by the Mac window and the Pocket (#21, #22): the copy icon morphs to a check, a one-time code
// morphs into "Copied", and a trackpad tap says so. DESIGN.md: Components > Buttons (Copy morph) and Motion.

/// Timing and motion of the "Copied" state.
enum CopyFeedback {
    /// How long a copied state stays up before the digits or the icon come back.
    static let visibleFor: Duration = .milliseconds(1500)
    /// The crossfade (opacity, scale .8, 2 px blur) lasts 150 ms.
    static let morphDuration = KeyletTokens.Motion.copyDuration

    /// The morph's animation, or nil for an instant swap: Reduce Motion asks for one, and a copy made from the
    /// keyboard never animates (The Silent Keyboard Rule).
    static func animation(reduceMotion: Bool, animated: Bool = true) -> Animation? {
        reduceMotion || !animated ? nil : .keylet(morphDuration)
    }
}

/// Where the event being handled came from.
enum InputOrigin {
    /// True while a key press is being handled (Return or Space on a focused control, a menu shortcut, the global
    /// hot key). Reading it before any `await` in an action sees the event that triggered the action.
    @MainActor static var isKeyboard: Bool {
        #if os(macOS)
        switch NSApp?.currentEvent?.type {
        case .keyDown, .keyUp, .flagsChanged: true
        default: false
        }
        #else
        false
        #endif
    }
}

// MARK: - Haptics

/// A tap on the trackpad (the Mac's Force Touch actuator) for the few moments that deserve one. iOS plays its own
/// feedback (`sensoryFeedback`), so this does nothing there.
enum Haptics {
    enum Kind: Equatable, Sendable {
        /// Something was copied.
        case copy
        /// A switch, chip or reveal toggled.
        case toggle
        /// A login was saved.
        case save
        /// A login was moved to the Trash, restored or deleted.
        case delete
    }

    /// Tests bind a recorder to their own task (`Haptics.$recorder.withValue`) to see which haptics fire. Task-local,
    /// so tests running in parallel never see each other's haptics.
    @TaskLocal static var recorder: HapticRecorder?

    #if os(macOS)
    static func pattern(for kind: Kind) -> NSHapticFeedbackManager.FeedbackPattern {
        switch kind {
        case .copy: .generic
        case .toggle: .alignment
        case .save, .delete: .levelChange
        }
    }
    #endif

    @MainActor static func play(_ kind: Kind) {
        if let recorder { recorder.played.append(kind); return }
        #if os(macOS)
        NSHapticFeedbackManager.defaultPerformer.perform(pattern(for: kind), performanceTime: .default)
        #endif
    }
}

// MARK: - Local copied state

/// "Copied" for things that are not a stored item field (a field in the detail pane, a generated password), which the
/// model's `lastCopy` does not cover. One flash can serve several buttons: each passes its own key.
@MainActor @Observable
final class CopyFlash {
    private(set) var key: String?
    /// False when the copy came from the keyboard: the change is then instant.
    private(set) var animated = true
    private let visibleFor: Duration
    private var timer: Task<Void, Never>?

    init(visibleFor: Duration = CopyFeedback.visibleFor) {
        self.visibleFor = visibleFor
    }

    /// Shows the copied state for `key`; copying again restarts the timer.
    func fire(_ key: String = "") {
        animated = !InputOrigin.isKeyboard
        self.key = key
        timer?.cancel()
        timer = Task { [visibleFor] in
            try? await Task.sleep(for: visibleFor)
            guard !Task.isCancelled else { return }
            self.key = nil
        }
    }

    func isActive(_ key: String = "") -> Bool { self.key == key }
}

// MARK: - Icon

/// The copy icon that morphs into a check: both symbols are always laid out, so nothing around them moves.
struct CopyIcon: View {
    let copied: Bool
    var animated = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Image(systemName: "doc.on.doc")
                .opacity(copied ? 0 : 1)
                .scaleEffect(copied ? 0.8 : 1)
                .blur(radius: copied ? 2 : 0)
            Image(systemName: "checkmark")
                .foregroundStyle(KeyletTokens.Colors.ok)
                .opacity(copied ? 1 : 0)
                .scaleEffect(copied ? 1 : 0.8)
                .blur(radius: copied ? 0 : 2)
        }
        .animation(CopyFeedback.animation(reduceMotion: reduceMotion, animated: animated), value: copied)
        .accessibilityHidden(true)
    }
}

// MARK: - One-time codes

/// The digits of a code, crossfading into "Copied" while `copied`. Both are laid out, so the width never changes.
struct CodeDigits: View {
    let text: String
    let copied: Bool
    var animated = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack(alignment: .leading) {
            Text(text)
                .opacity(copied ? 0 : 1)
                .blur(radius: copied ? 2 : 0)
            Text("Copied")
                .opacity(copied ? 1 : 0)
                .blur(radius: copied ? 0 : 2)
        }
        .animation(CopyFeedback.animation(reduceMotion: reduceMotion, animated: animated), value: copied)
    }
}

/// A plain-looking control for a code that copies on click: no icon, a quiet plate on hover so it reads as pressable
/// (#22). Return and Space copy while it has keyboard focus.
struct CodeCopyStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, KeyletTokens.Spacing.sm)
            .padding(.vertical, 3)
            .background(
                hovering || configuration.isPressed ? AnyShapeStyle(KeyletFill()) : AnyShapeStyle(Color.clear),
                in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip, style: .continuous))
            .scaleEffect(isEnabled && configuration.isPressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : .keylet(KeyletTokens.Motion.pressDuration), value: configuration.isPressed)
            .onHover { hovering = $0 }
            .contentShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip, style: .continuous))
    }
}

/// A live code you click to copy. VoiceOver says "Copy code" and reads the digits and the time left.
struct CodeCopyButton: View {
    let code: TotpCode?
    let copied: Bool
    var animated = true
    var font: Font = .system(size: 15, weight: .semibold, design: .rounded).monospacedDigit()
    var ringSize: CGFloat? = 16
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: KeyletTokens.Spacing.sm) {
                CodeDigits(text: code.map { groupedCode($0.code) } ?? "--- ---", copied: copied, animated: animated)
                    .font(font)
                    .foregroundStyle(KeyletTokens.Colors.ink)
                if let code, let ringSize {
                    CodeRing(remaining: Int(code.secondsRemaining), period: Int(code.period), size: ringSize)
                }
            }
        }
        .buttonStyle(CodeCopyStyle())
        .disabled(code == nil)
        .accessibilityLabel("Copy code")
        .accessibilityValue(copied ? "Copied" : code.map(spokenCode) ?? "Loading")
        .help("Copy code")
    }
}

/// Collects the haptics played while it is bound to `Haptics.recorder` (tests).
@MainActor final class HapticRecorder {
    var played: [Haptics.Kind] = []
    init() {}
}
