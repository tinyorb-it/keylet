import CoreGraphics
import XCTest

struct InputRefused: Error, CustomStringConvertible {
    let description: String
}

/// Shared launch and input helpers for the Mac UI tests. Every test gets its own throwaway vault under /private/tmp.
///
/// INPUT SAFETY: XCUITest on macOS drives the owner's real mouse and keyboard, so every input goes through
/// `click` / `type` / `menu`. They refuse (XCTFail and throw) unless Keylet is the foreground app and the target is
/// hittable. Elements come only from `app`; no screen coordinates, no other apps, no screenshots, no Copy buttons.
@MainActor
class KeyletMacTestCase: XCTestCase {
    static let demoPassword = "correct horse battery staple"
    var vaultDir: URL!
    var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        // Connects the runner to the window server. Without it, a run whose first input is a key press aborts inside
        // XCTest (CGS_REQUIRE_INIT, in its display lookup).
        _ = CGMainDisplayID()
        vaultDir = URL(fileURLWithPath: "/private/tmp/keyletmacuit.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        app?.terminate()
        try? FileManager.default.removeItem(at: vaultDir)
    }

    func launch(seed: Bool, extra: [String] = []) {
        app = XCUIApplication()
        var args = ["--vault-path", vaultDir.appendingPathComponent("v.keyletdb").path]
        if seed { args.append("--seed-demo") }
        // Own settings domain, emptied at launch: tests never read or write the Debug app's real settings (sync server...).
        app.launchArguments = args + extra + ["--defaults-suite", "app.keylet.uitests", "-ApplePersistenceIgnoreState", "YES"]
        app.launch()
    }

    func exists(_ element: XCUIElement, _ timeout: TimeInterval = 20) -> Bool {
        element.waitForExistence(timeout: timeout)
    }

    func refuse(_ message: String) -> InputRefused {
        XCTFail(message)
        return InputRefused(description: message)
    }

    /// Throws unless Keylet is the foreground app (activating it once if needed).
    func requireForeground() throws {
        if app.state != .runningForeground {
            app.activate()
            _ = app.wait(for: .runningForeground, timeout: 5)
        }
        guard app.state == .runningForeground else { throw refuse("Keylet is not the foreground app; refusing to send input") }
    }

    /// Waits for the element to exist and be hittable, then returns; throws otherwise.
    func requireHittable(_ element: XCUIElement, _ what: String, _ timeout: TimeInterval = 20) throws {
        guard element.waitForExistence(timeout: timeout) else { throw refuse("\(what) does not exist") }
        let deadline = Date().addingTimeInterval(5)
        while !element.isHittable && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.1)) }
        guard element.isHittable else { throw refuse("\(what) is not hittable") }
    }

    func click(_ element: XCUIElement, _ what: String) throws {
        try requireForeground()
        try requireHittable(element, what)
        element.click()
    }

    func type(_ text: String, into element: XCUIElement, _ what: String) throws {
        try click(element, what)
        try requireForeground()
        element.typeText(text)
    }

    /// Replaces whatever a secure field holds (a failed unlock leaves the wrong guess in it).
    func retype(_ text: String, into element: XCUIElement, _ what: String) throws {
        try click(element, what)
        try requireForeground()
        element.typeKey("a", modifierFlags: .command)
        element.typeText(text)
    }

    /// The Settings window scrolls. Scrolls it down in small steps until the button is in view, then clicks it.
    func clickInSettings(_ identifier: String, _ what: String) throws {
        let button = app.buttons[identifier]
        guard exists(button) else { throw refuse("\(what) does not exist") }
        let page = app.windows.containing(.button, identifier: identifier).firstMatch.scrollViews.firstMatch
        for _ in 0..<20 where !button.isHittable {
            try requireForeground()
            page.scroll(byDeltaX: 0, deltaY: -120)
        }
        try click(button, what)
    }

    /// Clicks a menu item of Keylet's own menu bar, e.g. `menu("Vault", "Lock Keylet")`.
    func menu(_ bar: String, _ item: String) throws {
        let barItem = app.menuBars.menuBarItems[bar]
        try click(barItem, "menu \(bar)")
        let entry = barItem.menuItems[item].firstMatch
        guard entry.waitForExistence(timeout: 10) else { throw refuse("menu item \(bar) > \(item) missing") }
        try click(entry, "menu item \(item)")
    }

    var vaultWindow: XCUIElement { app.windows["vault"] }

    /// Keylet's own windows for failure messages. Never `app.debugDescription`: on macOS it includes the system
    /// Apple menu, whose Recent Items list the owner's apps and documents.
    var windowsTree: String {
        let windows = app.windows.allElementsBoundByIndex
        return "windows: \(windows.count)\n" + windows.map(\.debugDescription).joined(separator: "\n")
    }

    func unlock(with password: String) throws {
        try type(password, into: app.secureTextFields["Master password"], "Master password field")
        try click(app.buttons["Unlock"], "Unlock button")
    }

    /// Waits for the Unlock button to be enabled (a wrong guess may start a back-off), then clicks it.
    func clickUnlockWhenEnabled() throws {
        let unlockButton = app.buttons["Unlock"]
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: unlockButton)], timeout: 30)
        try click(unlockButton, "Unlock button")
    }

    /// The search bar over the list (a plain text field in a glass capsule, not a toolbar search field).
    var searchField: XCUIElement { vaultWindow.textFields["search.field"].firstMatch }

    func listRow(_ title: String) -> XCUIElement {
        vaultWindow.cells.containing(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", title, title)).firstMatch
    }

    /// The second line of a login's row (its username); on macOS the text lives in the static text's value.
    func rowSubtitle(_ row: XCUIElement) -> String {
        let text = row.staticTexts.element(boundBy: 1)
        guard text.exists else { return "" }
        return (text.value as? String) ?? text.label
    }

    /// A sidebar row by its section: "all", "codes", "trash"...
    func sidebarRow(_ section: String) -> XCUIElement {
        vaultWindow.cells.containing(.staticText, identifier: "sidebar.\(section)").firstMatch
    }

    /// A toolbar control by its action: "new", "edit", "moveToTrash"...
    func toolbarItem(_ action: String) -> XCUIElement {
        vaultWindow.descendants(matching: .any)["toolbar.\(action)"].firstMatch
    }

    /// What VoiceOver calls a toolbar control. AppKit names a menu button by its title and leaves the label empty.
    func toolbarName(_ action: String) -> String {
        let item = toolbarItem(action)
        return item.label.isEmpty ? item.title : item.label
    }

    /// On macOS many static texts carry their text in `value`, not `label`.
    func staticText(containing text: String) -> XCUIElement {
        app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", text, text)).firstMatch
    }

    func waitForVault() {
        XCTAssertTrue(exists(toolbarItem("new"), 30), "vault window toolbar\n\(windowsTree)")
    }
}
