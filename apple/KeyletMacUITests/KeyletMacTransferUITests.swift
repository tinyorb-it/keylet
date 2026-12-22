import XCTest

/// Mac Export and passkey-row flows. The export file panel is replaced by the `--export-path` DEBUG flag.
final class KeyletMacTransferUITests: KeyletMacTestCase {
    func testMacExportCSV() throws {
        let out = vaultDir.appendingPathComponent("out.csv")
        launch(seed: true, extra: ["--export-path", out.path])
        waitForVault()
        try menu("Keylet", "Settings…")
        try clickInSettings("settings.export", "Export…")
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
        // VoiceOver names of the detail's icon-only buttons.
        XCTAssertEqual(toolbarName("edit"), "Edit", "Edit button name")
        XCTAssertEqual(toolbarName("moveToTrash"), "Move to Trash", "Move to Trash button name")

        try requireForeground()
        let itemMenu = app.menuBars.menuBarItems["Item"]
        try click(itemMenu, "Item menu")
        for title in ["Edit", "Copy Username", "Copy Password", "Copy One-Time Code", "Move to Trash"] {
            let entry = itemMenu.menuItems[title].firstMatch
            XCTAssertTrue(exists(entry, 10), "\(title) exists")
            XCTAssertTrue(entry.isEnabled, "\(title) enabled")
        }
        try click(itemMenu.menuItems["Edit"].firstMatch, "Edit")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "editor sheet\n\(windowsTree)")
        try requireForeground()
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 10), "editor dismissed")

        try menu("Item", "Move to Trash")
        try click(sidebarRow("trash"), "Trash in the sidebar")
        try click(listRow("WebAuthn.io"), "trashed row")

        try menu("Vault", "Empty Trash…")
        let dialog = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(dialog), "Empty Trash confirmation\n\(windowsTree)")
        // Deleting for good asks for the master password; the button stays off until one is typed.
        let confirm = dialog.buttons["passwordConfirm.submit"]
        XCTAssertTrue(exists(confirm, 10), "destructive button")
        XCTAssertFalse(confirm.isEnabled, "Empty Trash is off without a password")
        XCTAssertTrue(exists(dialog.secureTextFields["passwordConfirm.password"], 10), "master password field")
        try requireForeground()
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(dialog.waitForNonExistence(timeout: 10), "confirmation dismissed")
        XCTAssertTrue(exists(listRow("WebAuthn.io"), 10), "item still in Trash")
    }

    /// Codes section (⌘3) and the Password Generator sheet (⌥⌘G). Never clicks a Copy button (real clipboard).
    func testMacCodesAndGenerator() throws {
        launch(seed: true)
        waitForVault()
        // A shortcut pressed before its menu command is enabled is dropped, so check the command first.
        let command = app.menuBars.menuBarItems["View"].menuItems["Codes"].firstMatch
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: command)], timeout: 5)
        try requireForeground()
        app.typeKey("3", modifierFlags: .command)
        let codes = sidebarRow("codes")
        XCTAssertTrue(exists(codes, 10), "Codes in the sidebar")
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isSelected == true"), object: codes)], timeout: 10)
        // "Acme Mail" is seeded with a one-time code.
        let row = listRow("Acme Mail")
        try click(row, "Acme Mail row")
        XCTAssertTrue(row.isSelected, "Acme Mail selected")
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
