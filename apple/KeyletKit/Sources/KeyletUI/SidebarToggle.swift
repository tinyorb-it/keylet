#if os(macOS)
import AppKit
import KeyletKit
import SwiftUI

extension View {
    /// Puts the vault window's sidebar button beside the traffic lights, where it stays while the sidebar moves.
    ///
    /// The system's own toggle belongs to the sidebar's part of the toolbar. While the sidebar opens, macOS drops it
    /// until that part is wide enough, so it vanished, the buttons beside it jumped into its place, and it popped back
    /// at the end. Use this with `.toolbar(removing: .sidebarToggle)` on the sidebar column.
    func fixedSidebarToggle(_ visibility: Binding<NavigationSplitViewVisibility>) -> some View {
        background(SidebarToggleHost(visibility: visibility).frame(width: 0, height: 0).accessibilityHidden(true))
    }
}

extension NavigationSplitViewVisibility {
    /// Whether a three-column window shows its sidebar. SwiftUI's `==` can't tell `.automatic` from `.doubleColumn`,
    /// so the window must start at `.all`, never `.automatic`.
    var showsSidebar: Bool { self == .all }
}

/// What the sidebar button should do when it is clicked while the sidebar is still moving. Changing the split view
/// halfway makes SwiftUI write the old state back, so quick clicks got lost. A move always finishes; clicks made
/// meanwhile count, and one more move follows if they leave the sidebar on the wrong side.
nonisolated struct SidebarMoves: Equatable {
    /// How long to let the sidebar slide and settle. Measured: after 350 or 450 ms the next move sometimes left the
    /// sidebar squeezed to its minimum width. `withAnimation`'s completion can't tell: it fires mid-slide.
    static let duration = Duration.milliseconds(550)

    /// Where the clicks so far want the sidebar, while it is moving; nil when it is at rest.
    private(set) var wanted: Bool?

    /// Counts a click. Returns the move to start now, or nil while one is still running.
    mutating func click(shown: Bool) -> Bool? {
        let atRest = wanted == nil
        let target = !(wanted ?? shown)
        wanted = target
        return atRest ? target : nil
    }

    /// Call when a move to `reached` ends. Returns the next move, or nil when the sidebar is where it should be.
    mutating func finished(reached: Bool) -> Bool? {
        if let wanted, wanted != reached { return wanted }
        wanted = nil
        return nil
    }
}

private struct SidebarToggleButton: View {
    @Binding var visibility: NavigationSplitViewVisibility
    @State private var moves = SidebarMoves()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let title = visibility.showsSidebar ? "Hide Sidebar" : "Show Sidebar"
        Button {
            if let shown = moves.click(shown: visibility.showsSidebar) { move(toShown: shown) }
        } label: {
            Image(systemName: "sidebar.leading")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(KeyletTokens.Colors.ink)
                .frame(width: 34, height: 34)
        }
        .buttonStyle(GlassPressStyle())
        .glassEffect(.regular, in: Circle())
        .help(title)
        .accessibilityLabel(title)
        .accessibilityIdentifier("toolbar.sidebar")
        .padding(.leading, KeyletTokens.Spacing.sm)
        .frame(maxHeight: .infinity)
    }

    private func move(toShown shown: Bool) {
        withAnimation(reduceMotion ? nil : .default) { visibility = shown ? .all : .doubleColumn }
        Task {
            try? await Task.sleep(for: SidebarMoves.duration)
            if let next = moves.finished(reached: shown) { move(toShown: next) }
        }
    }
}

/// Clicks on the button work like clicks on the system's toolbar buttons: the first one counts even when Keylet is in
/// the background, and pressing it never drags the window.
private final class TitlebarButtonHostingView: NSHostingView<SidebarToggleButton> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override var mouseDownCanMoveWindow: Bool { false }
}

private struct SidebarToggleHost: NSViewRepresentable {
    @Binding var visibility: NavigationSplitViewVisibility

    func makeNSView(context: Context) -> SidebarToggleView {
        SidebarToggleView(button: SidebarToggleButton(visibility: $visibility))
    }

    func updateNSView(_ view: SidebarToggleView, context: Context) {
        view.host.rootView = SidebarToggleButton(visibility: $visibility)
    }
}

/// Adds the button to the window's title bar while the vault is on screen. The lock screen uses the same window, so
/// the button leaves with the vault.
private final class SidebarToggleView: NSView {
    let host: TitlebarButtonHostingView
    private let accessory = NSTitlebarAccessoryViewController()

    init(button: SidebarToggleButton) {
        host = TitlebarButtonHostingView(rootView: button)
        super.init(frame: .zero)
        host.frame.size = host.fittingSize
        accessory.layoutAttribute = .leading
        accessory.view = host
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func viewWillMove(toWindow newWindow: NSWindow?) {
        super.viewWillMove(toWindow: newWindow)
        guard newWindow !== window, let index = window?.titlebarAccessoryViewControllers.firstIndex(of: accessory) else { return }
        window?.removeTitlebarAccessoryViewController(at: index)
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window, !window.titlebarAccessoryViewControllers.contains(accessory) else { return }
        window.addTitlebarAccessoryViewController(accessory)
    }
}
#endif
