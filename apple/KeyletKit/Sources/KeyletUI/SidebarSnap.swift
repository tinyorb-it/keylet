import CoreGraphics

/// The vault window's sidebar (the scope column) width rules (#23): double-click the divider and it goes back to the
/// default. Pure, so the numbers are tested.
///
/// Dragging used to snap near the default by moving the divider from inside the split view's resize notification. On
/// macOS 26 that re-entered SwiftUI's column sizing during AppKit's constraint pass, which looped until AppKit aborted
/// ("too many Update Constraints passes"): resizing the sidebar crashed the app. The drag is the system's own now.
nonisolated public enum SidebarSnap {
    public static let defaultWidth: CGFloat = 220
    public static let minWidth: CGFloat = 190
    public static let maxWidth: CGFloat = 300
    /// How far from the divider a double-click still counts as on it.
    public static let dividerSlop: CGFloat = 8

    /// Whether a click at `x` hit the divider that sits at `dividerX`.
    public static func isOnDivider(x: CGFloat, dividerX: CGFloat) -> Bool {
        abs(x - dividerX) <= dividerSlop
    }
}

#if os(macOS)
import AppKit
import SwiftUI

extension View {
    /// Adds the double-click reset to the sidebar divider of the window this view is in, and makes the sidebar open in
    /// one smooth move.
    func sidebarSnapping() -> some View {
        background(SidebarSnapHost().frame(width: 0, height: 0).accessibilityHidden(true))
    }
}

private struct SidebarSnapHost: NSViewRepresentable {
    func makeNSView(context: Context) -> SidebarSnapView { SidebarSnapView() }
    func updateNSView(_ view: SidebarSnapView, context: Context) {}
}

/// Finds the window's sidebar split view (SwiftUI builds it around this view), sets how it opens, and watches for a
/// double-click on its divider. It never moves the divider while a resize is in progress.
private final class SidebarSnapView: NSView {
    private weak var split: NSSplitView?
    private var mouseMonitor: Any?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        detach()
        guard window != nil else { return }
        attach(attempt: 0)
    }

    /// The split view appears a moment after this view does; look a few times.
    private func attach(attempt: Int) {
        guard let content = window?.contentView else { return }
        guard let split = Self.sidebarSplit(in: content) else {
            if attempt < 8 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak self] in self?.attach(attempt: attempt + 1) }
            }
            return
        }
        self.split = split
        // By default AppKit wants to widen the window for an opening sidebar. Below about 1150 points it then slid the
        // sidebar to half its width and jumped the rest. This makes it take the room from the other columns.
        (split.delegate as? NSSplitViewController)?.splitViewItems.first?.collapseBehavior = .useConstraints
        mouseMonitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
            MainActor.assumeIsolated { self?.handleMouseDown(event) }
            return event
        }
    }

    private func detach() {
        if let mouseMonitor { NSEvent.removeMonitor(mouseMonitor) }
        mouseMonitor = nil
        split = nil
    }

    isolated deinit { detach() }

    private static func sidebarSplit(in root: NSView) -> NSSplitView? {
        var queue = [root]
        while !queue.isEmpty {
            let view = queue.removeFirst()
            if let split = view as? NSSplitView, split.isVertical, split.arrangedSubviews.count >= 2 { return split }
            queue.append(contentsOf: view.subviews)
        }
        return nil
    }

    private func handleMouseDown(_ event: NSEvent) {
        guard event.clickCount == 2, event.window === window, let split, let sidebar = split.arrangedSubviews.first else { return }
        let point = split.convert(event.locationInWindow, from: nil)
        guard split.bounds.contains(point), SidebarSnap.isOnDivider(x: point.x, dividerX: sidebar.frame.maxX) else { return }
        // After the click's own event handling and layout, never inside them.
        let target = sidebar.frame.minX + SidebarSnap.defaultWidth
        DispatchQueue.main.async { [weak split] in split?.setPosition(target, ofDividerAt: 0) }
    }
}
#endif
