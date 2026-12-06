import CoreGraphics

/// The vault window's sidebar (the scope column) width rules (#23): drag within a few points of the default and it snaps there;
/// double-click the divider and it goes back to the default. Pure, so the numbers are tested.
nonisolated public enum SidebarSnap {
    public static let defaultWidth: CGFloat = 220
    public static let minWidth: CGFloat = 190
    public static let maxWidth: CGFloat = 300
    /// Dragging this close (either side) to the default snaps to it.
    public static let threshold: CGFloat = 12
    /// How far from the divider a double-click still counts as on it.
    public static let dividerSlop: CGFloat = 8

    /// The width to snap a dragged `width` to, or nil when it is already there or too far away.
    public static func snapTarget(for width: CGFloat) -> CGFloat? {
        let distance = abs(width - defaultWidth)
        return distance <= threshold && distance > 0.5 ? defaultWidth : nil
    }

    /// Whether a click at `x` hit the divider that sits at `dividerX`.
    public static func isOnDivider(x: CGFloat, dividerX: CGFloat) -> Bool {
        abs(x - dividerX) <= dividerSlop
    }
}

#if os(macOS)
import AppKit
import SwiftUI

extension View {
    /// Adds snapping and double-click reset to the sidebar divider of the window this view is in.
    func sidebarSnapping() -> some View {
        background(SidebarSnapHost().frame(width: 0, height: 0).accessibilityHidden(true))
    }
}

private struct SidebarSnapHost: NSViewRepresentable {
    func makeNSView(context: Context) -> SidebarSnapView { SidebarSnapView() }
    func updateNSView(_ view: SidebarSnapView, context: Context) {}
}

/// Finds the window's sidebar split view (SwiftUI builds it around this view) and watches its divider.
private final class SidebarSnapView: NSView {
    private weak var split: NSSplitView?
    private var resizeObserver: NSObjectProtocol?
    private var mouseMonitor: Any?
    private var snapping = false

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
        resizeObserver = NotificationCenter.default.addObserver(
            forName: NSSplitView.didResizeSubviewsNotification, object: split, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.splitDidResize() }
        }
        mouseMonitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
            MainActor.assumeIsolated { self?.handleMouseDown(event) }
            return event
        }
    }

    private func detach() {
        if let resizeObserver { NotificationCenter.default.removeObserver(resizeObserver) }
        if let mouseMonitor { NSEvent.removeMonitor(mouseMonitor) }
        resizeObserver = nil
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

    /// While the mouse is down (a drag of the divider), a width near the default is pulled to it.
    private func splitDidResize() {
        guard !snapping, NSEvent.pressedMouseButtons & 1 != 0, let split, let sidebar = split.arrangedSubviews.first,
              let target = SidebarSnap.snapTarget(for: sidebar.frame.width) else { return }
        snapping = true
        split.setPosition(sidebar.frame.minX + target, ofDividerAt: 0)
        snapping = false
    }

    private func handleMouseDown(_ event: NSEvent) {
        guard event.clickCount == 2, event.window === window, let split, let sidebar = split.arrangedSubviews.first else { return }
        let point = split.convert(event.locationInWindow, from: nil)
        guard split.bounds.contains(point), SidebarSnap.isOnDivider(x: point.x, dividerX: sidebar.frame.maxX) else { return }
        split.setPosition(sidebar.frame.minX + SidebarSnap.defaultWidth, ofDividerAt: 0)
    }
}
#endif
