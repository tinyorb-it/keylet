import AppKit
import KeyletKit
import KeyletUI

/// The Mac app's half of the browser bridge: the pairing dialog, the clipboard path and the unlock UI.
@MainActor
final class AppExtensionHost: ExtensionHost {
    private let model: AppModel
    private let showPocket: @MainActor () -> Void

    init(model: AppModel, showPocket: @escaping @MainActor () -> Void) {
        self.model = model
        self.showPocket = showPocket
    }

    func confirmPairing(name: String, code: String) async -> Bool {
        #if DEBUG
        if LaunchOptions.current.extAutoAllow {
            print("DEBUG ext auto-allow pairing: \(name) SAS \(code)")
            return true
        }
        #endif
        NSApp.activate()
        let alert = NSAlert()
        alert.messageText = "A browser wants to connect to Keylet"
        alert.informativeText = "Does \(name) show \(code)?"
        alert.addButton(withTitle: "Allow")
        alert.addButton(withTitle: "Don't Allow")
        return alert.runModal() == .alertFirstButtonReturn
    }

    func copy(_ field: ExtensionCopyField, itemID: String) async {
        switch field {
        case .username: await model.copy(.username, itemID: itemID, recordsUsage: false)
        case .password: await model.copy(.password, itemID: itemID, recordsUsage: false)
        case .totp: await model.copy(.code, itemID: itemID, recordsUsage: false)
        }
    }

    func showUnlock() async {
        NSApp.activate()
        showPocket()
    }
}
