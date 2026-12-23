import XCTest

/// Import, Export and passkey-row flows on the Simulator. Every test uses its own throwaway vault and files under /private/tmp;
/// the app's file panels are replaced by the `--import-path` / `--export-path` DEBUG flags.
@MainActor
final class ImportExportUITests: XCTestCase {
    private static let demoPassword = "correct horse battery staple"
    private static let archivePassword = "velvet harbor quietly 71 lanterns"
    private var workDir: URL!
    private var app: XCUIApplication!

    private var vaultPath: String { workDir.appendingPathComponent("v.keyletdb").path }

    override func setUpWithError() throws {
        continueAfterFailure = false
        workDir = URL(fileURLWithPath: "/private/tmp/keyletuit.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        app?.terminate()
        try? FileManager.default.removeItem(at: workDir)
    }

    private func launch(seed: Bool, extra: [String] = []) {
        app = XCUIApplication()
        var args = ["--vault-path", vaultPath]
        if seed { args.append("--seed-demo") }
        app.launchArguments = args + extra
        app.launch()
    }

    private func exists(_ element: XCUIElement, _ timeout: TimeInterval = 20) -> Bool {
        element.waitForExistence(timeout: timeout)
    }

    private func typeIntoSecure(_ field: XCUIElement, _ text: String) {
        XCTAssertTrue(exists(field), "field \(field)")
        field.tap()
        field.typeText(text)
    }

    private func waitEnabled(_ element: XCUIElement, _ timeout: TimeInterval = 30) {
        wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "isEnabled == true"), object: element)], timeout: timeout)
    }

    /// Opens Settings, then the Import or Export sheet (the buttons can sit below the fold).
    private func openTransfer(_ id: String) {
        let gear = app.buttons["Settings"].firstMatch
        XCTAssertTrue(exists(gear), "Settings button")
        gear.tap()
        XCTAssertTrue(exists(app.buttons["Lock now"]), "Settings sheet")
        let button = app.buttons[id]
        if !button.exists || !button.isHittable { app.swipeUp() }
        XCTAssertTrue(exists(button), id)
        button.tap()
    }

    private func vaultRow(_ title: String) -> XCUIElement {
        app.buttons.containing(NSPredicate(format: "label CONTAINS %@", title)).firstMatch
    }

    private func search(_ text: String) {
        let field = app.searchFields["Search"]
        XCTAssertTrue(exists(field), "search field")
        field.tap()
        field.typeText(text)
    }

    private func permissions(_ url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        return (attrs[.posixPermissions] as? NSNumber)?.intValue ?? -1
    }

    private func text(containing needle: String) -> XCUIElement {
        app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", needle)).firstMatch
    }

    // MARK: Tests

    func testImportChromeCSV() throws {
        let csv = workDir.appendingPathComponent("chrome.csv")
        let body = """
        name,url,username,password,note
        Quartz Ledger,https://quartz.example.com,quinn@example.com,Quartz-Pass-9911!,
        Juniper Post,https://juniper.example.com,jo@example.com,Juniper-Pass-4422!,
        """
        try body.write(to: csv, atomically: true, encoding: .utf8)
        launch(seed: true, extra: ["--import-path", csv.path])
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        openTransfer("settings.import")
        let choose = app.buttons["import.choose"]
        XCTAssertTrue(exists(choose), "choose step")
        choose.tap()
        let summary = app.staticTexts["import.summary"]
        XCTAssertTrue(exists(summary, 30), "summary")
        XCTAssertTrue(summary.label.contains("2 logins"), summary.label)
        app.buttons["import.confirm"].tap()
        let result = app.staticTexts["import.result"]
        XCTAssertTrue(exists(result, 30), "result")
        XCTAssertTrue(result.label.contains("Added 2 logins."), result.label)
        XCTAssertTrue(exists(app.staticTexts["import.deleteReminder"]), "delete reminder")
        app.buttons["import.done"].tap()
        XCTAssertTrue(app.buttons["import.done"].waitForNonExistence(timeout: 15), "import sheet closed")
        // Settings is still open underneath; close it to reach the vault.
        let settingsDone = app.buttons["Done"].firstMatch
        if settingsDone.exists { settingsDone.tap() }
        search("Quartz")
        XCTAssertTrue(exists(vaultRow("Quartz Ledger"), 20), "imported login listed")
    }

    func testExportCSVNeedsMasterPassword() throws {
        let out = workDir.appendingPathComponent("out.csv")
        launch(seed: true, extra: ["--export-path", out.path])
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        openTransfer("settings.export")
        let csv = app.buttons["export.format.csv"]
        XCTAssertTrue(exists(csv), "format rows")
        csv.tap()
        XCTAssertTrue(exists(app.descendants(matching: .any)["export.warning"].firstMatch), "plaintext warning")
        let master = app.secureTextFields["export.masterPassword"]
        typeIntoSecure(master, "definitely wrong password\n")
        let error = text(containing: "unlock this vault")
        XCTAssertTrue(exists(error, 30), "wrong password error")
        XCTAssertFalse(FileManager.default.fileExists(atPath: out.path), "nothing written on a wrong password")
        // A wrong guess may start a back-off; submit once the button is enabled again.
        typeIntoSecure(master, Self.demoPassword)
        waitEnabled(app.buttons["export.confirm"])
        master.typeText("\n")
        XCTAssertTrue(exists(app.staticTexts["export.result"], 60), "export result")
        XCTAssertTrue(exists(app.staticTexts["export.deleteReminder"]), "delete reminder")
        XCTAssertEqual(try permissions(out), 0o600, "file permissions")
        let contents = try String(contentsOf: out, encoding: .utf8)
        XCTAssertTrue(contents.contains("Acme Mail"), "demo login in the CSV")
        try FileManager.default.removeItem(at: out)
    }

    func testKeyletArchiveRoundTripWithPasskey() throws {
        let out = workDir.appendingPathComponent("vault.keylet")
        launch(seed: true, extra: ["--export-path", out.path])
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        openTransfer("settings.export")
        typeIntoSecure(app.secureTextFields["export.password"], Self.archivePassword)
        typeIntoSecure(app.secureTextFields["export.confirmPassword"], Self.archivePassword)
        let master = app.secureTextFields["export.masterPassword"]
        typeIntoSecure(master, Self.demoPassword)
        waitEnabled(app.buttons["export.confirm"])
        master.typeText("\n")
        let result = app.staticTexts["export.result"]
        XCTAssertTrue(exists(result, 60), "export result")
        XCTAssertTrue(result.label.contains("(1 with a passkey)"), result.label)
        XCTAssertEqual(try permissions(out), 0o600, "file permissions")
        app.terminate()

        // Same vault, now through the unlock screen, importing the archive back.
        launch(seed: false, extra: ["--import-path", out.path])
        let unlockField = app.secureTextFields["Master password"]
        if exists(unlockField, 20) { typeIntoSecure(unlockField, Self.demoPassword + "\n") }
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch, 30), "unlocked")
        openTransfer("settings.import")
        let choose = app.buttons["import.choose"]
        XCTAssertTrue(exists(choose), "choose step")
        choose.tap()
        let password = app.secureTextFields["import.archivePassword"]
        XCTAssertTrue(exists(password, 20), "archive password step")
        typeIntoSecure(password, "not the export password\n")
        XCTAssertTrue(exists(text(containing: "doesn't open this file"), 30), "wrong archive password error")
        // A wrong password keeps the password step (with the error) for another try.
        let retry = app.secureTextFields["import.archivePassword"]
        XCTAssertTrue(exists(retry, 20), "still on the archive password step")
        retry.tap()
        retry.typeText(Self.archivePassword + "\n")
        let summary = app.staticTexts["import.summary"]
        XCTAssertTrue(exists(summary, 60), "summary")
        XCTAssertTrue(summary.label.contains("(1 with a passkey)"), summary.label)
        app.buttons["import.confirm"].tap()
        XCTAssertTrue(exists(app.staticTexts["import.result"], 60), "import result")
        XCTAssertTrue(exists(text(containing: "already in your vault"), 10), "passkey already present note")
    }

    func testPasskeyRowIsReadOnly() throws {
        launch(seed: true)
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        search("WebAuthn")
        let row = vaultRow("WebAuthn.io")
        XCTAssertTrue(exists(row), "WebAuthn.io row")
        row.tap()
        let passkey = app.descendants(matching: .any)["detail.passkey"].firstMatch
        XCTAssertTrue(exists(passkey), "passkey row")
        // The identifier sits on the row container; its spoken child carries "Passkey" and the value.
        let inner = passkey.descendants(matching: .any).matching(NSPredicate(format: "label == 'Passkey'")).firstMatch
        XCTAssertTrue(exists(inner, 10), "spoken passkey element")
        let spoken = "\(inner.label) \(String(describing: inner.value ?? ""))"
        XCTAssertTrue(spoken.contains("webauthn.io"), spoken)
        XCTAssertTrue(spoken.contains("alex@example.com"), spoken)
        XCTAssertEqual(passkey.buttons.count, 0, "no button inside the passkey row")
    }
}
