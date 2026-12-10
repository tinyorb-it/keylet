import CoreGraphics
import SwiftUI
import KeyletKit

/// What caused a change: the keyboard never animates (DESIGN.md, the Silent Keyboard Rule).
nonisolated public enum PocketTrigger: Equatable, Sendable { case keyboard, pointer }

/// Whether a panel change (open, close, resize) should animate.
nonisolated public enum PocketMotion {
    public static func animates(_ trigger: PocketTrigger, reduceMotion: Bool) -> Bool {
        trigger == .pointer && !reduceMotion
    }
}

/// What the Pocket is showing, as far as its height is concerned.
nonisolated public enum PocketFitKind: Equatable, Sendable {
    /// The hero or the empty-vault prompt, hugging its measured body (`nil` until measured, and for the
    /// setup/unlock screens: the full height).
    case home(bodyHeight: CGFloat?)
    /// Search results (items plus commands): `count` rows under `headings` group headings.
    case results(count: Int, headings: Int = 0)
    /// A search with no match: the compact empty state.
    case empty
    /// Any sheet: the full home height, as in the prototype.
    case sheet
}

/// The Pocket's request for a panel height, reported to the host through `PocketFitKey`.
nonisolated public struct PocketFit: Equatable, Sendable {
    public var kind: PocketFitKind
    /// What caused this state; decides whether the resize animates.
    public var trigger: PocketTrigger

    public init(kind: PocketFitKind = .home(bodyHeight: nil), trigger: PocketTrigger = .keyboard) {
        self.kind = kind
        self.trigger = trigger
    }
}

nonisolated public struct PocketFitKey: PreferenceKey {
    public static let defaultValue = PocketFit()
    public static func reduce(value: inout PocketFit, nextValue: () -> PocketFit) { value = nextValue() }
}

/// Pure sizing and placement rules for the menu-bar Pocket (the prototype's `homeH`, `fitQuery` and `gFit`).
nonisolated public enum PocketLayout {
    /// Gap between the menu bar and the panel's top edge.
    public static let topGap: CGFloat = 4
    /// Minimum distance from the screen's visible edges.
    public static let edgeMargin: CGFloat = 8
    /// Vertical room kept free on small screens (the prototype's `innerHeight - 66`).
    public static let screenReserve: CGFloat = 16

    /// Chrome above the body: search field row (12 top, 44, 8 bottom).
    static let searchBlockHeight = KeyletTokens.Spacing.md + KeyletTokens.Layout.searchHeight + KeyletTokens.Spacing.sm
    static let listVerticalPadding: CGFloat = 6
    static let rowSpacing: CGFloat = 2
    /// A result group heading ("Logins", "Actions").
    static let headingHeight: CGFloat = 24
    public static let keysBarHeight: CGFloat = 32
    /// Body height of the compact "Nothing like that yet" state.
    public static let emptyBodyHeight: CGFloat = 170

    /// The home body's height: the hero (or empty prompt) plus the read-only notice above it, when there is one.
    /// `nil` until the content is measured.
    public static func homeBody(content: CGFloat?, banner: CGFloat?) -> CGFloat? {
        content.map { $0 + (banner ?? 0) }
    }

    /// The tallest the panel may be on a screen whose usable height is `visibleHeight`.
    public static func maxHeight(visibleHeight: CGFloat) -> CGFloat {
        max(KeyletTokens.Layout.panelMinHeight, min(KeyletTokens.Layout.panelHeight, visibleHeight - screenReserve))
    }

    /// Panel height for a state: sheets use the full height (so they never jump), home and results hug their rows
    /// (never below the minimum), the empty state is compact.
    public static func height(for kind: PocketFitKind, maxHeight: CGFloat) -> CGFloat {
        let footer = KeyletTokens.Layout.footerHeight
        let natural: CGFloat
        switch kind {
        case .sheet:
            return maxHeight
        case .home(let body):
            guard let body else { return maxHeight }
            natural = searchBlockHeight + body + footer
        case .results(let count, let headings):
            let rows = CGFloat(count) * KeyletTokens.Layout.rowHeight + CGFloat(max(0, count - 1)) * rowSpacing
                + CGFloat(headings) * headingHeight
            natural = searchBlockHeight + listVerticalPadding + rows + keysBarHeight + footer
        case .empty:
            natural = searchBlockHeight + emptyBodyHeight + footer
        }
        return min(maxHeight, max(KeyletTokens.Layout.panelMinHeight, natural.rounded()))
    }

    /// The panel frame (AppKit coordinates, origin bottom-left) centred under `anchorX`, clamped horizontally to
    /// `visibleFrame` and with its top edge just below the menu bar.
    public static func frame(size: CGSize, anchorX: CGFloat, visibleFrame: CGRect) -> CGRect {
        let minX = visibleFrame.minX + edgeMargin
        let maxX = max(minX, visibleFrame.maxX - edgeMargin - size.width)
        let x = min(max(anchorX - size.width / 2, minX), maxX)
        return CGRect(x: x.rounded(), y: (visibleFrame.maxY - topGap - size.height).rounded(),
                      width: size.width, height: size.height)
    }

    /// The frame the panel opens at for `kind`: the height for that state, centred under `anchorX`. Opening never
    /// animates and never depends on where an earlier resize got to, so every opening is the same for the same state.
    public static func openingFrame(kind: PocketFitKind, anchorX: CGFloat, visibleFrame: CGRect) -> CGRect {
        let size = CGSize(width: KeyletTokens.Layout.panelWidth,
                          height: height(for: kind, maxHeight: maxHeight(visibleHeight: visibleFrame.height)))
        return frame(size: size, anchorX: anchorX, visibleFrame: visibleFrame)
    }

    /// The frame a resize should head for, or nil when the panel is already there.
    /// `target` is the frame the panel was last told to take, *not* its current (possibly mid-animation) frame: judging
    /// by the live frame skips a request that happens to equal a mid-flight height and leaves the animation running to a
    /// stale size.
    public static func fittedFrame(target: CGRect, kind: PocketFitKind, visibleFrame: CGRect) -> CGRect? {
        let wanted = height(for: kind, maxHeight: maxHeight(visibleHeight: visibleFrame.height))
        guard abs(target.height - wanted) >= 1 else { return nil }
        return resized(target, toHeight: wanted)
    }

    /// `frame` with a new height and the same top edge (the panel grows and shrinks downwards).
    public static func resized(_ frame: CGRect, toHeight height: CGFloat) -> CGRect {
        CGRect(x: frame.minX, y: frame.maxY - height, width: frame.width, height: height)
    }
}

// MARK: - Presentation

/// Shared between the panel host (AppKit) and the Pocket view.
@Observable
public final class PocketPresentation {
    /// Bumped each time the panel opens; the Pocket resets (empty search, no sheet) and focuses search.
    public private(set) var showTick = 0
    /// Drives the click-open scale-in.
    public var isShown = true
    /// True from `willShow()` until `didHide()`; live codes poll only while it holds.
    public private(set) var isVisible = false
    @ObservationIgnored public var fitHandler: ((PocketFit) -> Void)?

    public init() {}

    public func willShow() {
        showTick += 1
        isVisible = true
    }
    public func didHide() { isVisible = false }
    func report(_ fit: PocketFit) { fitHandler?(fit) }
}

private struct PocketPresentationKey: EnvironmentKey {
    static let defaultValue = PocketPresentation()
}

private struct DismissPocketKey: EnvironmentKey {
    static let defaultValue: @MainActor () -> Void = {}
}

private struct ActivateBrowserKey: EnvironmentKey {
    static let defaultValue: @MainActor (String) -> Void = { _ in }
}

extension EnvironmentValues {
    /// Brings the named browser ("Yab") to the front after a fill from the site section. Set by the Mac app.
    public var activateBrowser: @MainActor (String) -> Void {
        get { self[ActivateBrowserKey.self] }
        set { self[ActivateBrowserKey.self] = newValue }
    }
    public var pocketPresentation: PocketPresentation {
        get { self[PocketPresentationKey.self] }
        set { self[PocketPresentationKey.self] = newValue }
    }
    /// Closes the menu-bar panel (Escape with nothing left to clear). Set by the Mac app; a no-op elsewhere.
    public var dismissPocket: @MainActor () -> Void {
        get { self[DismissPocketKey.self] }
        set { self[DismissPocketKey.self] = newValue }
    }
}
