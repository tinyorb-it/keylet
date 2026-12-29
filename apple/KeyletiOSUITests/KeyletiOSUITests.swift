import XCTest

/// iOS UI flows on the Simulator. Every test launches the app on its own throwaway vault under /private/tmp.
@MainActor
final class KeyletiOSUITests: XCTestCase {
    private static let demoPassword = "correct horse battery staple"
    private var vaultDir: URL!
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        vaultDir = URL(fileURLWithPath: "/private/tmp/keyletuit.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        app?.terminate()
        try? FileManager.default.removeItem(at: vaultDir)
    }

    private func launch(seed: Bool, extra: [String] = []) {
        app = XCUIApplication()
        var args = ["--vault-path", vaultDir.appendingPathComponent("v.keyletdb").path]
        if seed { args.append("--seed-demo") }
        app.launchArguments = args + extra
        app.launch()
    }

    private func exists(_ element: XCUIElement, _ timeout: TimeInterval = 20) -> Bool {
        element.waitForExistence(timeout: timeout)
    }

    private func openSettings() {
        let gear = app.buttons["Settings"].firstMatch
        XCTAssertTrue(exists(gear), "Settings button")
        gear.tap()
        XCTAssertTrue(exists(app.buttons["Lock now"]), "Settings sheet")
    }

    /// Settings > Lock now, then the unlock screen.
    private func lockViaSettings() {
        openSettings()
        app.buttons["Lock now"].tap()
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"]), "unlock screen")
    }

    private func typeIntoSecure(_ field: XCUIElement, _ text: String) {
        XCTAssertTrue(exists(field), "field \(field)")
        field.tap()
        field.typeText(text)
    }

    /// Replaces whatever a secure field already holds (a failed unlock leaves the wrong guess in it).
    private func retype(_ field: XCUIElement, _ text: String) {
        field.tap()
        if let held = field.value as? String, held.contains("\u{2022}") {
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: held.count))
        }
        field.typeText(text)
    }

    private func unlock(with password: String) {
        let field = app.secureTextFields["Master password"]
        typeIntoSecure(field, password)
        app.buttons["Unlock"].tap()
    }

    func testOnboardingCreatesVault() throws {
        launch(seed: false)
        let start = app.buttons["Get started"]
        XCTAssertTrue(exists(start))
        start.tap()
        typeIntoSecure(app.secureTextFields["Master password"], "keylet-ui-test-passphrase-1")
        let cont = app.buttons["Continue"]
        XCTAssertTrue(cont.isEnabled)
        cont.tap()
        typeIntoSecure(app.secureTextFields["Confirm master password"], "keylet-ui-test-passphrase-1")
        app.buttons["Create vault"].tap()
        // Recovery Kit step: read the groups off the card, then type back the one it asks for.
        let saved = app.buttons["I've saved it"]
        XCTAssertTrue(exists(saved, 60), "Recovery Kit step")
        let groupLabels = app.descendants(matching: .any)
            .matching(NSPredicate(format: "label MATCHES %@", #"Group \d+ of \d+: .*"#))
            .allElementsBoundByIndex.map { $0.label }
        XCTAssertFalse(groupLabels.isEmpty, "kit groups")
        saved.tap()
        let entry = app.textFields.matching(NSPredicate(format: "label MATCHES %@", #"Group \d+ of your Recovery Kit"#)).firstMatch
        XCTAssertTrue(exists(entry))
        let number = Int(entry.label.split(separator: " ")[1])!
        let wanted = groupLabels.first { $0.hasPrefix("Group \(number) of ") }!
        let chars = wanted.split(separator: ":", maxSplits: 1)[1].split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.joined()
        entry.tap()
        entry.typeText(chars)
        let done = app.buttons["Done"]
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: done)], timeout: 10)
        done.tap()
        XCTAssertTrue(exists(app.staticTexts["No logins yet"], 30), "empty vault state")
    }

    func testSeededVaultShowsHero() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        let code = app.buttons["Copy code"].firstMatch
        XCTAssertTrue(exists(code))
        // The 6-digit code is the hero's code label; read it from whichever element carries it.
        let pattern = #"\d{3} \d{3}"#
        let texts = app.staticTexts.allElementsBoundByIndex.map(\.label)
        let all = texts + [code.label, String(describing: code.value ?? "")]
        XCTAssertTrue(all.contains { $0.range(of: pattern, options: .regularExpression) != nil }
                      || app.descendants(matching: .any).matching(NSPredicate(format: "label MATCHES %@ OR value MATCHES %@", #"\d{3} \d{3}.*"#, #"\d \d \d \d \d \d.*"#)).count > 0,
                      "no 6-digit code found; UI:\n\(app.debugDescription)")
    }

    func testCopyPassword() throws {
        launch(seed: true)
        let copy = app.buttons["Copy password"].firstMatch
        XCTAssertTrue(exists(copy))
        // "Copied" shows for under two seconds, so check right after each tap and retry if it was missed.
        var sawCopied = false
        for _ in 0..<4 where !sawCopied {
            copy.tap()
            sawCopied = app.buttons["Copied"].exists
            if !sawCopied { _ = exists(copy, 5) }
        }
        XCTAssertTrue(sawCopied)
    }

    func testAddLoginAndSearch() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        app.buttons["New login"].firstMatch.tap()
        let title = app.textFields["Title"]
        XCTAssertTrue(exists(title))
        title.tap(); title.typeText("Zebra Zone")
        let user = app.textFields["Username"]
        user.tap(); user.typeText("zed@example.com")
        let pw = app.secureTextFields["Password"]
        pw.tap(); pw.typeText("Zebra-Pass-12345!")
        app.buttons["Save"].tap()
        XCTAssertTrue(app.buttons["Save"].waitForNonExistence(timeout: 15), "editor closed")
        let row = app.buttons.containing(NSPredicate(format: "label CONTAINS 'Zebra Zone'")).firstMatch
        let search = app.searchFields["Search"]
        XCTAssertTrue(exists(search))
        search.tap(); search.typeText("Zebra")
        // Searching narrows the list to the new login; another login drops out.
        XCTAssertTrue(app.buttons.containing(NSPredicate(format: "label CONTAINS 'Birch Notes'")).firstMatch.waitForNonExistence(timeout: 15), app.debugDescription)
        XCTAssertTrue(exists(row, 10), app.debugDescription)
    }

    func testOpenDetailAndBack() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        let row = app.buttons.containing(NSPredicate(format: "label CONTAINS 'Birch Notes'")).firstMatch
        XCTAssertTrue(exists(row))
        row.tap()
        XCTAssertTrue(exists(app.buttons["Show password"].firstMatch), "detail view")
        let back = app.navigationBars.buttons.firstMatch
        XCTAssertTrue(back.exists)
        back.tap()
        XCTAssertTrue(exists(app.navigationBars["Vault"]))
    }

    func testCodesAndGenerateTabs() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        app.tabBars.buttons["Codes"].tap()
        let acme = app.buttons.containing(NSPredicate(format: "label BEGINSWITH 'Acme Mail'")).firstMatch
        XCTAssertTrue(exists(acme), app.debugDescription)
        XCTAssertNotNil(String(describing: acme.value ?? "").range(of: #"^(\d ){5}\d, \d+ seconds left$"#, options: .regularExpression), String(describing: acme.value ?? ""))
        app.tabBars.buttons["Generate"].tap()
        let again = app.buttons["Generate another"]
        XCTAssertTrue(exists(again))
        // The generated password is the value of the "Generated password" element.
        let generated = String(describing: app.staticTexts["Generated password"].value ?? "")
        XCTAssertGreaterThanOrEqual(generated.count, 14, "no generated password; UI:\n\(app.debugDescription)")
    }

    func testLockThenUnlock() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        lockViaSettings()
        unlock(with: "definitely wrong password")
        XCTAssertTrue(app.staticTexts["Keylet is locked"].exists)
        let err = app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'unlock this vault'")).firstMatch
        XCTAssertTrue(exists(err, 15), "error text; UI:\n\(app.debugDescription)")
        // A wrong guess may start a back-off; the right password is accepted once it ends.
        retype(app.secureTextFields["Master password"], Self.demoPassword)
        let unlockButton = app.buttons["Unlock"]
        let enabled = NSPredicate(format: "isEnabled == true")
        wait(for: [XCTNSPredicateExpectation(predicate: enabled, object: unlockButton)], timeout: 30)
        unlockButton.tap()
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch, 30))
    }

    func testChangePassword() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        openSettings()
        let change = app.buttons["settings.changePassword"]
        if !change.exists { app.swipeUp() }
        XCTAssertTrue(exists(change))
        change.tap()
        let newPassword = "a brand new keylet passphrase 42"
        typeIntoSecure(app.secureTextFields["changePassword.old"], Self.demoPassword)
        typeIntoSecure(app.secureTextFields["changePassword.new"], newPassword)
        typeIntoSecure(app.secureTextFields["changePassword.confirm"], newPassword)
        let submit = app.buttons["changePassword.submit"]
        XCTAssertTrue(submit.isEnabled)
        submit.tap()
        let summary = app.staticTexts["changePassword.summary"]
        XCTAssertTrue(exists(summary, 60))
        XCTAssertTrue(summary.label.contains("Password changed."), summary.label)
        app.buttons["Done"].firstMatch.tap()
        // Back in Settings (the Change Password sheet closed); lock from there.
        XCTAssertTrue(exists(app.buttons["Lock now"]))
        app.buttons["Lock now"].tap()
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"]))
        unlock(with: Self.demoPassword)
        let wrongShown = app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'unlock this vault'")).firstMatch
        XCTAssertTrue(exists(wrongShown, 15), "old password rejected")
        retype(app.secureTextFields["Master password"], newPassword)
        let unlockButton = app.buttons["Unlock"]
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: unlockButton)], timeout: 30)
        unlockButton.tap()
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch, 30))
    }

    // MARK: Devices

    private func openDevices(extra: [String] = []) {
        launch(seed: true, extra: ["--seed-demo-devices"] + extra)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        app.tabBars.buttons["Devices"].tap()
        XCTAssertTrue(exists(app.staticTexts["devices.summary"]), "devices screen")
    }

    private func deviceRow(_ name: String) -> XCUIElement {
        app.otherElements.matching(NSPredicate(format: "label == %@", name)).firstMatch
    }

    func testDevicesListsDemoDevices() throws {
        openDevices()
        XCTAssertEqual(app.staticTexts["devices.summary"].label, "1 of 3 up to date")
        for name in ["Sam's iPad", "Work MacBook"] {
            let row = deviceRow(name)
            XCTAssertTrue(exists(row, 10), "\(name) row")
            XCTAssertTrue(String(describing: row.value ?? "").contains("Waiting to sync"), "\(name) value: \(String(describing: row.value))")
        }
        let map = app.descendants(matching: .any)["devices.constellation"].firstMatch
        XCTAssertTrue(exists(map, 10), "device map")
        let mapValue = String(describing: map.value ?? "")
        for words in ["Sam's iPad, waiting to sync", "Work MacBook, waiting to sync"] {
            XCTAssertTrue(mapValue.contains(words), "map value: \(mapValue)")
        }
        let first = app.otherElements.matching(NSPredicate(format: "value CONTAINS 'This device' OR value CONTAINS 'Waiting to sync'")).firstMatch
        XCTAssertTrue(String(describing: first.value ?? "").contains("This device"), "this device first: \(String(describing: first.value))")
        // Section headers are real headers, not plain cells.
        for title in ["This device", "Other devices"] {
            XCTAssertTrue(app.staticTexts[title].firstMatch.exists || app.otherElements[title].firstMatch.exists, "header \(title)")
        }
    }

    func testDevicesRemoveFlow() throws {
        openDevices()
        let row = deviceRow("Sam's iPad")
        XCTAssertTrue(exists(row))
        row.swipeLeft()
        let remove = app.buttons["Remove…"].firstMatch
        XCTAssertTrue(exists(remove), "swipe action")
        remove.tap()
        XCTAssertTrue(exists(app.staticTexts["Remove Sam's iPad?"].firstMatch), "remove sheet")
        app.buttons["Lost or stolen"].tap()
        let submit = app.buttons["removeDevice.submit"]
        typeIntoSecure(app.secureTextFields["removeDevice.password"], "not the password")
        submit.tap()
        // Match the error itself: the sheet's body text also mentions passwords.
        let error = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "That password")).firstMatch
        XCTAssertTrue(exists(error, 30), "wrong password error")
        let field = app.secureTextFields["removeDevice.password"]
        XCTAssertTrue(field.waitForHittable(30), "field enabled again")
        retype(field, Self.demoPassword)
        // Return submits: with the error line showing, the button can sit under the keyboard.
        field.typeText("\n")
        // A List row's text can surface as a cell's child of any type.
        if !exists(app.descendants(matching: .any)["devices.removed"].firstMatch, 60) {
            let shot = XCTAttachment(screenshot: app.screenshot())
            shot.lifetime = .keepAlways
            add(shot)
            XCTFail("confirmation line")
        }
        let removedHeader = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Removed ('")).firstMatch
        XCTAssertTrue(exists(removedHeader), "Removed section")
        removedHeader.tap()
        let gone = deviceRow("Sam's iPad")
        XCTAssertTrue(exists(gone), "device in Removed")
        XCTAssertTrue(String(describing: gone.value ?? "").contains("Lost"), "value: \(String(describing: gone.value))")
    }

    private func waitForValue(_ row: XCUIElement, _ words: String, _ what: String) {
        let p = NSPredicate(format: "value CONTAINS %@", words)
        let done = XCTWaiter().wait(for: [XCTNSPredicateExpectation(predicate: p, object: row)], timeout: 30)
        XCTAssertEqual(done, .completed, "\(what); value: \(row.exists ? String(describing: row.value) : "no row")")
    }

    /// ADR 0003 §9: a removal the vault couldn't save says so, survives a lock, and can be done again.
    func testRemovalThatCouldntBeSavedSaysSo() throws {
        openDevices(extra: ["--break-next-removal"])
        let row = deviceRow("Sam's iPad")
        func submitRemoval() {
            XCTAssertTrue(exists(row, 30), "row")
            row.swipeLeft()
            let remove = app.buttons["Remove…"].firstMatch
            XCTAssertTrue(exists(remove), "swipe action")
            remove.tap()
            typeIntoSecure(app.secureTextFields["removeDevice.password"], Self.demoPassword)
            app.buttons["removeDevice.submit"].tap()
        }
        submitRemoval()
        let notice = app.descendants(matching: .any)["devices.removalUnfinished"].firstMatch
        XCTAssertTrue(exists(notice, 60), "the sheet says it wasn't finished")
        keepShot("removal-notice")
        app.buttons["devices.removalUnfinished.close"].firstMatch.tap()
        XCTAssertFalse(app.descendants(matching: .any)["devices.removed"].firstMatch.exists, "not called removed")
        waitForValue(row, "Removing this device didn't finish", "marked before the lock")
        keepShot("removal-mark-before-lock")

        lockViaSettings()
        unlock(with: Self.demoPassword)
        app.tabBars.buttons["Devices"].tap()
        waitForValue(row, "Removing this device didn't finish", "marked after the lock")
        keepShot("removal-mark-after-lock")

        submitRemoval()
        XCTAssertTrue(exists(app.descendants(matching: .any)["devices.removed"].firstMatch, 60), "removed the second time")
    }

    /// ADR 0003 §9: a device that was let in but never got the vault is marked, also after a lock.
    func testUnfinishedJoinIsMarked() throws {
        openDevices(extra: ["--seed-unfinished-join"])
        let row = deviceRow("Kitchen iPad")
        XCTAssertTrue(exists(row, 30), "the device was added")
        waitForValue(row, "Didn't finish joining", "marked")
        keepShot("join-mark")
        lockViaSettings()
        unlock(with: Self.demoPassword)
        app.tabBars.buttons["Devices"].tap()
        waitForValue(row, "Didn't finish joining", "marked after the lock")
    }

    private func keepShot(_ name: String) {
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }

    /// Backgrounding locks (auto-lock 1 minute); the open remove sheet closes and the typed password is gone.
    func testLockClosesRemoveSheet() throws {
        openDevices(extra: ["-keylet.autoLockMinutes", "1"])
        deviceRow("Sam's iPad").swipeLeft()
        let remove = app.buttons["Remove…"].firstMatch
        XCTAssertTrue(exists(remove), "swipe action")
        remove.tap()
        let field = app.secureTextFields["removeDevice.password"]
        XCTAssertTrue(exists(field), "remove sheet")
        typeIntoSecure(field, "half typed")
        XCTAssertTrue(app.buttons["removeDevice.submit"].isEnabled, "submit enabled once something is typed")
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"].firstMatch, 30), "locked")
        XCTAssertTrue(field.waitForNonExistence(timeout: 10), "remove sheet closed by the lock")
        // Return submits: coming back from the background the keyboard animates in, and a tap on Unlock can land on its
        // Passwords bar instead (that opens the system password sheet over the app).
        typeIntoSecure(app.secureTextFields["Master password"], Self.demoPassword + "\n")
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch, 30), "unlocked")
        app.tabBars.buttons["Devices"].tap()
        XCTAssertTrue(exists(app.staticTexts["devices.summary"]), "devices screen")
        deviceRow("Sam's iPad").swipeLeft()
        let again = app.buttons["Remove…"].firstMatch
        XCTAssertTrue(exists(again), "swipe action again")
        again.tap()
        XCTAssertTrue(exists(app.secureTextFields["removeDevice.password"]), "remove sheet reopens")
        XCTAssertFalse(app.buttons["removeDevice.submit"].isEnabled, "typed password was cleared")
    }

    // MARK: Restore a previous vault (ADR 0014)

    private static let previousPassword = "old staple battery horse"

    private func openRestoreSheet() {
        let entry = app.buttons["devices.restorePrevious"]
        // The list is lazy: the footer may not exist until it is scrolled near.
        for _ in 0..<6 where !entry.exists || !entry.isHittable { app.swipeUp() }
        XCTAssertTrue(exists(entry), "restore entry")
        entry.tap()
        XCTAssertTrue(exists(app.staticTexts["restoreVault.title"]), "restore sheet")
    }

    private func restore(with password: String) {
        let field = app.secureTextFields["restoreVault.password"]
        typeIntoSecure(field, password + "\n")
    }

    /// Without a kept vault there is nothing to restore, so Devices doesn't offer it.
    func testRestoreIsHiddenWithoutAKeptVault() throws {
        openDevices()
        XCTAssertTrue(exists(app.buttons["devices.useOther"]), "footer")
        XCTAssertFalse(app.buttons["devices.restorePrevious"].exists)
    }

    /// Wrong password, then the right one, then a lock and an unlock with the restored vault's password, then back.
    func testRestorePreviousVaultAndSwitchBack() throws {
        openDevices(extra: ["--seed-previous-vault"])
        openRestoreSheet()
        XCTAssertTrue(app.staticTexts["restoreVault.warning"].label.contains("can permanently erase both vaults"))
        XCTAssertFalse(app.buttons["restoreVault.continue"].isEnabled, "needs a password")
        restore(with: "not the password")
        XCTAssertTrue(exists(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'unlock this vault'")).firstMatch, 30), "wrong password line")
        XCTAssertTrue(app.staticTexts["restoreVault.title"].exists, "sheet stays open")

        restore(with: Self.previousPassword)
        let done = app.alerts["Previous vault restored"]
        XCTAssertTrue(exists(done, 60), "done alert")
        done.buttons.firstMatch.tap()
        app.tabBars.buttons.element(boundBy: 0).tap()
        let old = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Old vault login'")).firstMatch
        XCTAssertTrue(exists(old, 30), "the restored vault's login")
        XCTAssertFalse(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Acme Mail'")).firstMatch.exists, "nothing left from the other vault")

        lockViaSettings()
        unlock(with: Self.previousPassword)
        XCTAssertTrue(exists(old, 60), "opens with its own password")

        app.tabBars.buttons["Devices"].tap()
        openRestoreSheet()
        restore(with: Self.demoPassword)
        XCTAssertTrue(exists(done, 60), "done alert, back")
        done.buttons.firstMatch.tap()
        app.tabBars.buttons.element(boundBy: 0).tap()
        XCTAssertTrue(exists(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Acme Mail'")).firstMatch, 30), "the first vault's logins are back")
        XCTAssertFalse(old.exists)
    }
}

private extension XCUIElement {
    func waitForHittable(_ timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while !(exists && isHittable && isEnabled) && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.2)) }
        return exists && isHittable && isEnabled
    }
}
