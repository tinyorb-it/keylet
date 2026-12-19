import XCTest

/// Mac Export and passkey-row flows. The export file panel is replaced by the `--export-path` DEBUG flag.
final class KeyletMacTransferUITests: KeyletMacTestCase {
    func testMacExportCSV() throws {
        let out = vaultDir.appendingPathComponent("out.csv")
        launch(seed: true, extra: ["--export-path", out.path])
        waitForVault()
        try menu("Keylet", "Settings…")
        let export = app.buttons["settings.export"]
        // At larger text sizes the Settings window scrolls; bring the button into view first.
        if exists(export), !export.isHittable { app.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: -600) }
        try click(export, "Export…")
        // The sheet belongs to the vault window, not to the Settings window.
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "Export sheet on the vault window\n\(windowsTree)")
        try click(sheet.buttons["export.format.csv"], "CSV format")
        XCTAssertTrue(exists(sheet.descendants(matching: .any)["export.warning"].firstMatch, 10), "plaintext warning")
        let master = sheet.secureTextFields["export.masterPassword"]
        try type(Self.demoPassword, into: master, "master password")
        // Return is the default action; clicking would need the sheet's bottom-right corner free of other apps' windows.
        try requireForeground()
        master.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(exists(sheet.staticTexts["export.result"], 60), "export result\n\(windowsTree)")
        XCTAssertTrue(exists(sheet.staticTexts["export.deleteReminder"], 10), "delete reminder")
        let attrs = try FileManager.default.attributesOfItem(atPath: out.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600, "file permissions")
        try FileManager.default.removeItem(at: out)
    }

    func testMacPasskeyRow() throws {
        launch(seed: true)
        waitForVault()
        try type("WebAuthn", into: searchField, "search field")
        let row = listRow("WebAuthn.io")
        try click(row, "WebAuthn.io row")
        XCTAssertTrue(exists(vaultWindow.descendants(matching: .any)["detail.passkey"].firstMatch, 15), "passkey row\n\(windowsTree)")
    }

    /// A row picked from search results opens (#2), and stays open and selected when the search is cleared (#10).
    func testMacSearchResultOpensAndSurvivesClearing() throws {
        launch(seed: true)
        waitForVault()
        try type("WebAuthn", into: searchField, "search field")
        try click(listRow("WebAuthn.io"), "WebAuthn.io search result")
        let detail = vaultWindow.descendants(matching: .any)["detail.passkey"].firstMatch
        XCTAssertTrue(exists(detail, 15), "search result opens\n\(windowsTree)")
        try click(searchField, "search field")
        try requireForeground()
        searchField.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(exists(listRow("Birch Notes"), 15), "full list back after clearing")
        XCTAssertTrue(exists(detail, 5), "item still open after clearing the search")
        XCTAssertTrue(listRow("WebAuthn.io").isSelected, "row still selected")
    }

    /// Item and Vault menu commands. Never clicks a Copy item (it would touch the real clipboard).
    func testMacMenuCommands() throws {
        launch(seed: true)
        waitForVault()
        try type("WebAuthn", into: searchField, "search field")
        try click(listRow("WebAuthn.io"), "WebAuthn.io row")
        XCTAssertTrue(exists(vaultWindow.descendants(matching: .any)["detail.passkey"].firstMatch, 15), "detail pane")

        try requireForeground()
        try click(app.menuBars.menuBarItems["Item"], "Item menu")
        for title in ["Edit Login", "Copy Username", "Copy Password", "Copy One-Time Code", "Move to Trash"] {
            let entry = app.menuBars.menuItems[title]
            XCTAssertTrue(exists(entry, 10), "\(title) exists")
            XCTAssertTrue(entry.isEnabled, "\(title) enabled")
        }
        try click(app.menuBars.menuItems["Edit Login"], "Edit Login")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "editor sheet\n\(windowsTree)")
        try requireForeground()
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 10), "editor dismissed")

        try menu("Item", "Move to Trash")
        try click(vaultWindow.radioButtons["Trash"].firstMatch, "Trash segment")
        try click(listRow("WebAuthn.io"), "trashed row")

        try menu("Vault", "Empty Trash…")
        let dialog = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(dialog), "Empty Trash confirmation\n\(windowsTree)")
        XCTAssertTrue(exists(dialog.buttons["Empty Trash"], 10), "destructive button")
        try requireForeground()
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(dialog.waitForNonExistence(timeout: 10), "confirmation dismissed")
        XCTAssertTrue(exists(listRow("WebAuthn.io"), 10), "item still in Trash")
    }
    /// Codes section (⌘2) and the Password Generator sheet (⌥⌘G). Never clicks a Copy button (real clipboard).
    func testMacCodesAndGenerator() throws {
        launch(seed: true)
        waitForVault()
        try requireForeground()
        app.typeKey("2", modifierFlags: .command)
        XCTAssertTrue(vaultWindow.radioButtons["Codes"].firstMatch.waitForExistence(timeout: 10), "Codes segment")
        XCTAssertEqual(vaultWindow.radioButtons["Codes"].firstMatch.value as? Int, 1, "Codes segment selected")
        // "Acme Mail" is seeded with a one-time code.
        let row = listRow("Acme Mail")
        try click(row, "Acme Mail row")
        XCTAssertTrue(exists(vaultWindow.descendants(matching: .any)["detail.selectableRow"].firstMatch, 15), "detail pane")

        try requireForeground()
        app.typeKey("g", modifierFlags: [.command, .option])
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "generator sheet\n\(windowsTree)")
        XCTAssertTrue(exists(sheet.staticTexts["Password Generator"].firstMatch, 10), "sheet title")
        try requireForeground()
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 10), "generator dismissed")
    }
}
