import XCTest

/// Mac UI flows. Every test launches Keylet on its own throwaway vault; see `KeyletMacTestCase` for the input-safety rules.
final class KeyletMacUITests: KeyletMacTestCase {
    func testOnboardingCreatesVault() throws {
        launch(seed: false)
        try click(app.buttons["Get started"], "Get started")
        let password = "keylet-ui-test-passphrase-1"
        try type(password, into: app.secureTextFields["Master password"], "Master password")
        try click(app.buttons["Continue"], "Continue")
        try type(password, into: app.secureTextFields["Confirm master password"], "Confirm master password")
        try click(app.buttons["Create vault"], "Create vault")
        // Recovery Kit step. "Print or save as PDF" opens a print panel, so it is never touched: skip the kit instead.
        let later = app.buttons["I'll do this later"]
        XCTAssertTrue(exists(later, 60), "Recovery Kit step")
        XCTAssertTrue(app.buttons["Print or save as PDF"].exists)
        try click(later, "I'll do this later")
        try click(app.buttons["Skip for now"], "Skip for now")
        XCTAssertTrue(exists(staticText(containing: "No items yet"), 30), "empty vault state")
    }

    func testSeededVaultSelectItemShowsDetail() throws {
        launch(seed: true)
        waitForVault()
        // Each button in the glass cluster keeps its own name for VoiceOver.
        for (action, name) in [
            ("new", "New"), ("devices", "Devices and Recovery Kit"), ("generator", "Password Generator…"), ("lock", "Lock Keylet"),
        ] { XCTAssertEqual(toolbarName(action), name) }
        let row = listRow("Birch Notes")
        try click(row, "Birch Notes row")
        XCTAssertTrue(exists(vaultWindow.staticTexts["Birch Notes"].firstMatch, 10), "detail title")
        XCTAssertTrue(exists(vaultWindow.buttons["Show password"].firstMatch, 10), "detail password row")
        XCTAssertEqual(toolbarName("edit"), "Edit")
        XCTAssertEqual(toolbarName("moveToTrash"), "Move to Trash")
        let username = rowSubtitle(row)
        XCTAssertFalse(username.isEmpty, "row shows the username")
        // The detail pane exposes the username as one "Username" static text inside its scroll view (the list row is outside it).
        let field = vaultWindow.scrollViews.staticTexts["Username"].firstMatch
        XCTAssertTrue(exists(field, 10), "detail username field")
        XCTAssertTrue((field.value as? String ?? "").contains(username), "detail username value \(username): \(String(describing: field.value))")
    }

    func testSearchFiltersList() throws {
        launch(seed: true)
        waitForVault()
        XCTAssertTrue(exists(listRow("Birch Notes")))
        XCTAssertTrue(exists(listRow("Maple Shop")))
        try type("Maple", into: searchField, "search field")
        XCTAssertTrue(listRow("Birch Notes").waitForNonExistence(timeout: 15), "Birch Notes filtered out")
        XCTAssertTrue(exists(listRow("Maple Shop"), 10), "Maple Shop stays")
    }

    func testNewLoginAppearsInList() throws {
        launch(seed: true)
        waitForVault()
        try menu("File", "New Login")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "New Login sheet")
        try type("Zebra Zone", into: sheet.textFields["Title"], "Title")
        try type("zed@example.com", into: sheet.textFields["Username"], "Username")
        try type("Zebra-Pass-12345!", into: sheet.secureTextFields["Password"], "Password")
        // Return is Save's default action. Clicking would need the sheet's bottom-right corner free of other apps'
        // floating windows, which the test can't promise on a working Mac.
        XCTAssertTrue(sheet.buttons["Save"].isEnabled, "Save enabled")
        try requireForeground()
        sheet.secureTextFields["Password"].typeKey(.return, modifierFlags: [])
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 15), "sheet closed")
        XCTAssertTrue(exists(listRow("Zebra Zone"), 15), "new login listed")
    }

    func testLockWrongPasswordThenUnlock() throws {
        launch(seed: true)
        waitForVault()
        try menu("Vault", "Lock Keylet")
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"]), "unlock screen")
        try unlock(with: "definitely wrong password")
        let err = staticText(containing: "unlock this vault")
        XCTAssertTrue(exists(err, 15), "error text\n\(windowsTree)")
        try retype(Self.demoPassword, into: app.secureTextFields["Master password"], "Master password")
        try clickUnlockWhenEnabled()
        waitForVault()
    }

    func testChangePasswordSheetOnVaultWindow() throws {
        launch(seed: true)
        waitForVault()
        try menu("Keylet", "Settings…")
        try clickInSettings("settings.changePassword", "Change Password…")
        // The sheet belongs to the vault window, not to the Settings window.
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet), "Change Password sheet on the vault window")
        XCTAssertTrue(sheet.secureTextFields["changePassword.old"].exists, "sheet holds the fields")
        let settingsWindows = app.windows.allElementsBoundByIndex.filter { $0.buttons["settings.changePassword"].exists }
        XCTAssertFalse(settingsWindows.isEmpty)
        XCTAssertTrue(settingsWindows.allSatisfy { $0.sheets.count == 0 && !$0.secureTextFields["changePassword.old"].exists }, "no sheet on the Settings window")

        let newPassword = "a brand new keylet passphrase 42"
        try type(Self.demoPassword, into: sheet.secureTextFields["changePassword.old"], "old password")
        try type(newPassword, into: sheet.secureTextFields["changePassword.new"], "new password")
        try type(newPassword, into: sheet.secureTextFields["changePassword.confirm"], "confirm password")
        let submit = sheet.buttons["changePassword.submit"]
        XCTAssertTrue(submit.isEnabled)
        try click(submit, "Change Password submit")
        let summary = sheet.staticTexts["changePassword.summary"]
        XCTAssertTrue(exists(summary, 60), "summary")
        let summaryText = "\(summary.label) \(summary.value as? String ?? "")"
        XCTAssertTrue(summaryText.contains("Password changed."), summaryText)
        try click(sheet.buttons["Done"], "Done")
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 15), "sheet dismissed")

        try menu("Vault", "Lock Keylet")
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"]), "unlock screen")
        try unlock(with: Self.demoPassword)
        let rejected = staticText(containing: "unlock this vault")
        XCTAssertTrue(exists(rejected, 15), "old password rejected")
        try retype(newPassword, into: app.secureTextFields["Master password"], "Master password")
        try clickUnlockWhenEnabled()
        waitForVault()
    }

    func testPocketShowsHero() throws {
        launch(seed: true, extra: ["--pocket-open"])
        // Presence checks only: the Pocket is a panel, so nothing in it is clicked or typed into.
        XCTAssertTrue(exists(app.buttons["Copy code"].firstMatch, 30), "hero code button\n\(windowsTree)")
        XCTAssertTrue(app.descendants(matching: .any)["2-step"].firstMatch.exists, "2-step chip")
        XCTAssertTrue(app.searchFields["Search"].firstMatch.exists || app.textFields["Search"].firstMatch.exists, "Pocket search")
    }

    func testPocketDevicesListsDemoDevices() throws {
        launch(seed: true, extra: ["--pocket-open", "--seed-demo-devices"])
        XCTAssertTrue(exists(app.buttons["Copy code"].firstMatch, 30), "Pocket hero\n\(windowsTree)")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        XCTAssertTrue(exists(app.staticTexts["devices.summary"], 20), "devices screen\n\(windowsTree)")
        for name in ["Sam's iPad", "Work MacBook"] {
            let row = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", name)).firstMatch
            XCTAssertTrue(exists(row, 10), "\(name) row\n\(windowsTree)")
            XCTAssertTrue(String(describing: row.value ?? "").contains("Waiting to sync"), "\(name) value: \(String(describing: row.value))")
        }
        let map = app.descendants(matching: .any)["devices.constellation"].firstMatch
        XCTAssertTrue(exists(map, 10), "device map\n\(windowsTree)")
        let mapValue = String(describing: map.value ?? "")
        for words in ["Sam's iPad, waiting to sync", "Work MacBook, waiting to sync"] {
            XCTAssertTrue(mapValue.contains(words), "map value: \(mapValue)")
        }
    }

    /// Context menu > Remove… > master password: the sheet opens inside the Pocket and the device moves to Removed.
    func testPocketDevicesRemoveDevice() throws {
        launch(seed: true, extra: ["--pocket-open", "--seed-demo-devices"])
        XCTAssertTrue(exists(app.buttons["Copy code"].firstMatch, 30), "Pocket hero\n\(windowsTree)")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        XCTAssertTrue(exists(app.staticTexts["devices.summary"], 20), "devices screen\n\(windowsTree)")
        let byLabel = { (name: String) in
            self.app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", name)).firstMatch
        }
        let row = byLabel("Sam's iPad")
        try requireForeground()
        try requireHittable(row, "Sam's iPad row")
        row.rightClick()
        try click(app.menuItems["Remove…"].firstMatch, "Remove… menu item")
        let field = app.secureTextFields["removeDevice.password"]
        XCTAssertTrue(exists(field, 20), "remove sheet\n\(windowsTree)")
        try type(Self.demoPassword, into: field, "master password")
        try click(app.buttons["removeDevice.submit"], "Remove Device")
        XCTAssertTrue(exists(app.descendants(matching: .any)["devices.removed"].firstMatch, 60), "confirmation\n\(windowsTree)")
        let summary = app.staticTexts["devices.summary"]
        let summaryText = "\(summary.label) \(summary.value as? String ?? "")"
        XCTAssertTrue(summaryText.contains("1 of 2 up to date"), summaryText)
        XCTAssertTrue(byLabel("Work MacBook").exists, "Work MacBook stays")
        XCTAssertFalse(byLabel("Sam's iPad").exists, "Sam's iPad left Other devices (Removed is collapsed)")
    }

    /// Locking (the Vault > Lock Keylet shortcut) while the remove step is open closes it and clears the typed password.
    func testPocketLockClosesRemoveStep() throws {
        launch(seed: true, extra: ["--pocket-open", "--seed-demo-devices"])
        XCTAssertTrue(exists(app.buttons["Copy code"].firstMatch, 30), "Pocket hero\n\(windowsTree)")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        XCTAssertTrue(exists(app.staticTexts["devices.summary"], 20), "devices screen\n\(windowsTree)")
        let row = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", "Sam's iPad")).firstMatch
        try requireForeground()
        try requireHittable(row, "Sam's iPad row")
        row.rightClick()
        try click(app.menuItems["Remove…"].firstMatch, "Remove… menu item")
        let field = app.secureTextFields["removeDevice.password"]
        XCTAssertTrue(exists(field, 20), "remove step\n\(windowsTree)")
        try type("half typed", into: field, "half-typed password")
        XCTAssertTrue(app.buttons["removeDevice.submit"].isEnabled, "submit enabled once something is typed")
        // The keyboard shortcut keeps the Pocket key; clicking the menu bar would close the panel.
        try requireForeground()
        field.typeKey("l", modifierFlags: .command)
        XCTAssertTrue(field.waitForNonExistence(timeout: 15), "remove step closes on lock\n\(windowsTree)")
        let unlockField = app.dialogs.firstMatch.secureTextFields["Master password"]
        XCTAssertTrue(exists(unlockField, 20), "Pocket unlock screen\n\(windowsTree)")
        try type(Self.demoPassword, into: unlockField, "Master password field")
        try requireForeground()
        unlockField.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(exists(app.buttons["Copy code"].firstMatch, 60), "Pocket hero after unlock\n\(windowsTree)")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        XCTAssertTrue(exists(app.staticTexts["devices.summary"], 20), "devices screen again\n\(windowsTree)")
        XCTAssertFalse(field.exists, "remove step stays closed after unlock")
        try requireForeground()
        try requireHittable(row, "Sam's iPad row")
        row.rightClick()
        try click(app.menuItems["Remove…"].firstMatch, "Remove… menu item")
        XCTAssertTrue(exists(field, 20), "remove step reopens\n\(windowsTree)")
        XCTAssertFalse(app.buttons["removeDevice.submit"].isEnabled, "typed password was cleared")
    }
}
