#if os(macOS)
import AppKit

/// Applies the Stay-unlocked policy on system sleep and screen lock, and feeds in-app activity to the idle timer.
public final class SystemLockObserver {
    private var tokens: [(center: NotificationCenter, token: NSObjectProtocol)] = []
    private var monitor: Any?

    public init(model: AppModel) {
        let lock: @Sendable (Notification) -> Void = { _ in
            MainActor.assumeIsolated { model.systemDidLock() }
        }
        // Timers are suspended during sleep: check the policy's time limit the moment the Mac wakes.
        let workspace = NSWorkspace.shared.notificationCenter
        tokens.append((workspace, workspace.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { _ = model.lockIfIdle() }
        }))
        tokens.append((workspace, workspace.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: lock)))
        let distributed = DistributedNotificationCenter.default()
        tokens.append((distributed, distributed.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: lock)))
        tokens.append((distributed, distributed.addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"), object: nil, queue: .main
        ) { _ in
            Task { @MainActor in await model.macDidUnlock() }
        }))
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]) { event in
            MainActor.assumeIsolated { model.noteActivity() }
            return event
        }
    }

    isolated deinit {
        for (center, token) in tokens { center.removeObserver(token) }
        if let monitor { NSEvent.removeMonitor(monitor) }
    }
}
#endif
