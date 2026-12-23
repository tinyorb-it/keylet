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
    var togglingSidebar: NavigationSplitViewVisibility { showsSidebar ? .doubleColumn : .all }
}

private struct SidebarToggleButton: View {
    @Binding var visibility: NavigationSplitViewVisibility
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let title = visibility.showsSidebar ? "Hide Sidebar" : "Show Sidebar"
        Button {
            withAnimation(reduceMotion ? nil : .default) { visibility = visibility.togglingSidebar }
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
    let host: NSHostingView<SidebarToggleButton>
    private let accessory = NSTitlebarAccessoryViewController()

    init(button: SidebarToggleButton) {
        host = NSHostingView(rootView: button)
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
