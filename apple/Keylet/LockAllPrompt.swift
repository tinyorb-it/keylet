import AppKit
import KeyletUI

/// "Lock all devices" from the menu bar item and the Vault menu (ADR 0008 §2): a short alert with
/// "Lock this device too" ticked by default. No password. What happened shows in a second alert.
@MainActor
enum LockAllPrompt {
    static func run(model: AppModel) {
        guard model.phase == .unlocked else { return }
        NSApp.activate()
        let alert = NSAlert()
        alert.messageText = "Lock all your devices?"
        alert.informativeText = "Your other devices lock the next time they sync, within a minute when they're online. Unlocking them needs the master password or quick unlock as usual."
        alert.addButton(withTitle: "Lock All")
        alert.addButton(withTitle: "Cancel")
        alert.showsSuppressionButton = true
        alert.suppressionButton?.title = "Lock this device too"
        alert.suppressionButton?.state = .on
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let lockSelf = alert.suppressionButton?.state == .on
        Task {
            await model.lockAllDevices(includeSelf: lockSelf)
            // Locking this device shows its lock screen; otherwise say what was sent.
            guard model.phase == .unlocked, let message = model.lockAllMessage else { return }
            let done = NSAlert()
            done.messageText = "Lock all devices"
            done.informativeText = message
            done.runModal()
        }
    }
}
