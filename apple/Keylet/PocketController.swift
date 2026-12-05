import AppKit
import Carbon.HIToolbox
import SwiftUI
import KeyletKit
import KeyletUI

/// A borderless, transparent panel that takes keyboard focus without activating the app, so the app the user came
/// from stays frontmost and they can paste straight back into it (Spotlight-style).
final class PocketPanel: NSPanel {
    var resizeDuration: TimeInterval = KeyletTokens.Motion.heightFitDuration

    init(contentRect: NSRect) {
        super.init(contentRect: contentRect, styleMask: [.borderless, .nonactivatingPanel],
                   backing: .buffered, defer: true)
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        isFloatingPanel = true  // sets the floating level; the level below must come after it
        level = .popUpMenu
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        isMovable = false
        animationBehavior = .none
        titleVisibility = .hidden
        title = "Keylet Pocket"  // borderless, so never drawn; gives the panel an accessible name
        setAccessibilityLabel("Keylet Pocket")
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

/// The menu-bar item and the Pocket panel under it: toggled by a click on the item or by ⌥⇧Space.
@MainActor
final class PocketController: NSObject, NSWindowDelegate, NSMenuDelegate {
    private let model: AppModel
    private let presentation = PocketPresentation()
    private let statusItem: NSStatusItem
    private let panel: PocketPanel
    private var hotKey: GlobalHotKey?
    private var lockItem: NSMenuItem?

    private var fit = PocketFit()
    /// The last measured home state, so the next opening starts at the right height without a resize.
    private var lastHome = PocketFitKind.home(bodyHeight: nil)
    private var globalMonitor: Any?
    private var localMonitor: Any?
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []
    /// Where the last status-item click landed: the fallback anchor when the item's window reports no usable frame.
    private var clickX: CGFloat?
    /// Invalidates in-flight fade-outs when the panel is shown again.
    private var generation = 0
    /// DEBUG `--pocket-open`: the vault window opening at launch must not close the panel by taking key.
    private var closesOnResignKey = true
    /// A site lookup is in flight before opening; further opens wait for it.
    private var resolvingSite = false

    var isOpen: Bool { panel.isVisible }

    init(model: AppModel) {
        self.model = model
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        panel = PocketPanel(contentRect: NSRect(x: 0, y: 0, width: KeyletTokens.Layout.panelWidth,
                                                height: KeyletTokens.Layout.panelHeight))
        super.init()

        configureStatusItem()
        configurePanel()
        // TODO: customisable shortcut in Settings
        hotKey = GlobalHotKey(keyCode: kVK_Space, modifiers: optionKey | shiftKey) { [weak self] in
            self?.toggle(trigger: .keyboard)
        }
        observeLocking()

        #if DEBUG
        if LaunchOptions.current.pocketOpen {
            closesOnResignKey = false
            Task {
                try? await Task.sleep(for: .seconds(1))
                show(trigger: .keyboard)
            }
        }
        #endif
    }

    isolated deinit {
        for (center, token) in observers { center.removeObserver(token) }
        removeMonitors()
        NSStatusBar.system.removeStatusItem(statusItem)
    }

    // MARK: Setup

    private func configureStatusItem() {
        guard let button = statusItem.button else { return }
        let image = NSImage(systemSymbolName: "lock.rectangle.stack", accessibilityDescription: "Keylet")
        image?.isTemplate = true
        button.image = image
        button.toolTip = "Keylet"
        button.target = self
        button.action = #selector(statusItemClicked(_:))
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
    }

    private func configurePanel() {
        presentation.fitHandler = { [weak self] fit in self?.apply(fit) }
        let root = PocketView(model: model)
            .environment(\.pocketPresentation, presentation)
            .environment(\.dismissPocket) { [weak self] in self?.close(trigger: .keyboard) }
            .environment(\.openVaultWindow) { [weak self] in self?.openVaultWindow() }
            .environment(\.activateBrowser) { name in Self.activateBrowser(named: name) }
        let host = NSHostingView(rootView: root)
        host.sizingOptions = []  // the panel, not the content, owns the window size
        panel.contentView = host
        panel.delegate = self
    }

    private func observeLocking() {
        let close: @Sendable (Notification) -> Void = { [weak self] _ in
            MainActor.assumeIsolated { self?.close(trigger: .keyboard) }
        }
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: close)))
        let distributed = DistributedNotificationCenter.default()
        observers.append((distributed, distributed.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: close)))
    }

    // MARK: Status item

    @objc private func statusItemClicked(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        clickX = NSEvent.mouseLocation.x
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            showMenu()
        } else {
            toggle(trigger: .pointer)
        }
    }

    private func showMenu() {
        close(trigger: .keyboard)
        let menu = NSMenu()
        menu.delegate = self
        menu.addItem(withTitle: "Open Keylet", action: #selector(openVaultWindowAction), keyEquivalent: "").target = self
        let lock = menu.addItem(withTitle: "Lock", action: #selector(lockAction), keyEquivalent: "")
        lock.target = self
        lockItem = lock
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Keylet", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        lockItem?.isEnabled = model.phase == .unlocked
    }

    @objc private func openVaultWindowAction() { openVaultWindow() }
    @objc private func lockAction() { model.lock() }

    func openVaultWindow() {
        close(trigger: .keyboard)
        NSApp.activate()
        if let window = NSApp.windows.first(where: { $0.identifier?.rawValue.contains("vault") == true }) {
            window.makeKeyAndOrderFront(nil)
        } else {
            // The window was closed: reopening the running app brings SwiftUI's main window back.
            NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: .init())
        }
    }

    // MARK: Show and hide

    func toggle(trigger: PocketTrigger) {
        if isOpen { close(trigger: trigger) } else { show(trigger: trigger) }
    }

    /// Opens the panel. When a paired browser is open on a site, the site is resolved first (ADR 0006 §8:
    /// "when the Pocket opens"), so the panel appears already showing its section instead of jumping.
    func show(trigger: PocketTrigger) {
        guard model.phase == .unlocked, model.extensionBridge != nil else { return present(trigger: trigger) }
        guard !resolvingSite else { return }
        resolvingSite = true
        Task { [weak self] in
            guard let self else { return }
            await model.refreshCurrentSite()
            resolvingSite = false
            if !isOpen { present(trigger: trigger) }
        }
    }

    private func present(trigger: PocketTrigger) {
        generation += 1
        let animated = PocketMotion.animates(trigger, reduceMotion: reduceMotion)
        fit = PocketFit(kind: lastHome)  // every opening starts at the home height
        let screen = anchorScreen()
        let size = CGSize(width: KeyletTokens.Layout.panelWidth,
                          height: PocketLayout.height(
                            for: fit.kind, maxHeight: PocketLayout.maxHeight(visibleHeight: screen.visibleFrame.height)))
        panel.setFrame(PocketLayout.frame(size: size, anchorX: anchorX(on: screen), visibleFrame: screen.visibleFrame),
                       display: false)
        presentation.willShow()
        presentation.isShown = !animated
        panel.alphaValue = animated ? 0 : 1
        panel.makeKeyAndOrderFront(nil)
        installMonitors()
        guard animated else { return }
        NSAnimationContext.runAnimationGroup { context in
            context.duration = KeyletTokens.Motion.popDuration
            context.timingFunction = Self.easeOut
            panel.animator().alphaValue = 1
        }
        let c = KeyletTokens.Motion.easeOut
        withAnimation(.timingCurve(c[0], c[1], c[2], c[3], duration: KeyletTokens.Motion.popDuration)) { presentation.isShown = true }
    }

    func close(trigger: PocketTrigger) {
        guard isOpen else { return }
        removeMonitors()
        closesOnResignKey = true
        generation += 1
        let token = generation
        if PocketMotion.animates(trigger, reduceMotion: reduceMotion) {
            NSAnimationContext.runAnimationGroup({ context in
                context.duration = KeyletTokens.Motion.popFrostedDuration
                context.timingFunction = Self.easeOut
                panel.animator().alphaValue = 0
            }, completionHandler: { [weak self] in
                MainActor.assumeIsolated {
                    guard let self, self.generation == token else { return }
                    self.finishClose()
                }
            })
        } else {
            finishClose()
        }
    }

    private func finishClose() {
        panel.orderOut(nil)
        presentation.didHide()
        panel.alphaValue = 1
        presentation.isShown = true
    }

    func windowDidResignKey(_ notification: Notification) {
        if closesOnResignKey { close(trigger: .keyboard) }
    }

    /// Brings the running browser called `name` ("Yab", "Chrome") to the front. Unknown: does nothing.
    private static func activateBrowser(named name: String) {
        let wanted = name.lowercased()
        let app = NSWorkspace.shared.runningApplications.first {
            $0.activationPolicy == .regular && !($0.localizedName ?? "").isEmpty
                && ($0.localizedName!.lowercased() == wanted || $0.localizedName!.lowercased().hasSuffix(" \(wanted)"))
        }
        app?.activate()
    }

    // MARK: Click outside

    private func installMonitors() {
        removeMonitors()
        let mask: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        // Clicks in other apps.
        globalMonitor = NSEvent.addGlobalMonitorForEvents(matching: mask) { [weak self] _ in
            MainActor.assumeIsolated { self?.close(trigger: .pointer) }
        }
        // Clicks in this app outside the panel; the status item's own click toggles on mouse-up.
        localMonitor = NSEvent.addLocalMonitorForEvents(matching: mask) { [weak self] event in
            MainActor.assumeIsolated {
                guard let self else { return }
                if event.window !== self.panel, event.window !== self.statusItem.button?.window {
                    self.close(trigger: .pointer)
                }
            }
            return event
        }
    }

    private func removeMonitors() {
        if let globalMonitor { NSEvent.removeMonitor(globalMonitor) }
        if let localMonitor { NSEvent.removeMonitor(localMonitor) }
        globalMonitor = nil
        localMonitor = nil
    }

    // MARK: Fit height to content

    private func apply(_ newFit: PocketFit) {
        fit = newFit
        if case .home = newFit.kind { lastHome = newFit.kind }
        guard isOpen else { return }
        let screen = panel.screen ?? anchorScreen()
        let height = PocketLayout.height(
            for: newFit.kind, maxHeight: PocketLayout.maxHeight(visibleHeight: screen.visibleFrame.height))
        guard abs(panel.frame.height - height) >= 1 else { return }
        let target = PocketLayout.resized(panel.frame, toHeight: height)
        if PocketMotion.animates(newFit.trigger, reduceMotion: reduceMotion) {
            NSAnimationContext.runAnimationGroup { context in
                context.duration = KeyletTokens.Motion.heightFitDuration
                context.timingFunction = Self.easeDrawer
                panel.animator().setFrame(target, display: true)
            }
        } else {
            // Setting a frame directly also cancels a running animated resize.
            NSAnimationContext.runAnimationGroup { context in
                context.duration = 0
                context.allowsImplicitAnimation = false
                panel.animator().setFrame(target, display: true)
            }
        }
        panel.invalidateShadow()
    }

    // MARK: Geometry

    private var reduceMotion: Bool { NSWorkspace.shared.accessibilityDisplayShouldReduceMotion }

    private func anchorScreen() -> NSScreen {
        statusItem.button?.window?.screen ?? NSScreen.main ?? NSScreen.screens[0]
    }

    /// Horizontal centre of the status item's button. Its window can report an empty frame (for example while the
    /// item sits in the menu bar overflow), so fall back to the last click, then to the screen's trailing edge.
    private func anchorX(on screen: NSScreen) -> CGFloat {
        if let frame = statusItem.button?.window?.frame, frame.height > 0,
           NSScreen.screens.contains(where: { $0.frame.intersects(frame) }) {
            return frame.midX
        }
        if let clickX, screen.frame.minX...screen.frame.maxX ~= clickX { return clickX }
        return screen.visibleFrame.maxX - KeyletTokens.Layout.panelWidth / 2
    }

    private static let easeOut = timing(KeyletTokens.Motion.easeOut)
    private static let easeDrawer = timing(KeyletTokens.Motion.easeDrawer)

    private static func timing(_ c: [Double]) -> CAMediaTimingFunction {
        CAMediaTimingFunction(controlPoints: Float(c[0]), Float(c[1]), Float(c[2]), Float(c[3]))
    }
}
