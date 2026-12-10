import XCTest

/// Checks the accessibility tree VoiceOver reads: single elements, labels and values. Each test launches on its own throwaway vault.
@MainActor
final class VoiceOverTests: XCTestCase {
    private var vaultDir: URL!
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = true
        vaultDir = URL(fileURLWithPath: "/private/tmp/keyletuit.\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)
        app = XCUIApplication()
        app.launchArguments = ["--vault-path", vaultDir.appendingPathComponent("v.keyletdb").path, "--seed-demo"]
        app.launch()
    }

    override func tearDownWithError() throws {
        app?.terminate()
        try? FileManager.default.removeItem(at: vaultDir)
    }

    private func exists(_ element: XCUIElement, _ timeout: TimeInterval = 20) -> Bool {
        element.waitForExistence(timeout: timeout)
    }

    private func value(_ element: XCUIElement) -> String { String(describing: element.value ?? "") }

    func testHeroTwoStepChipIsOneElement() throws {
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        // XCUITest still lists the ignored text and symbol as children, so assert the single labelled element VoiceOver reads.
        XCTAssertTrue(exists(app.otherElements["2-step"]), "2-step chip is one element")
        XCTAssertEqual(app.otherElements.matching(NSPredicate(format: "label == '2-step'")).count, 1)
    }

    func testDetailPasswordReadsHiddenThenRevealed() throws {
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        let row = app.buttons.containing(NSPredicate(format: "label CONTAINS 'Birch Notes'")).firstMatch
        XCTAssertTrue(exists(row))
        row.tap()
        let show = app.buttons["Show password"].firstMatch
        XCTAssertTrue(exists(show), "detail view")
        let password = app.descendants(matching: .any).matching(NSPredicate(format: "label == 'Password'")).firstMatch
        XCTAssertTrue(exists(password))
        XCTAssertEqual(value(password), "Hidden")
        show.tap()
        XCTAssertTrue(app.buttons["Hide password"].firstMatch.waitForExistence(timeout: 10))
        XCTAssertNotEqual(value(password), "Hidden")
        XCTAssertFalse(value(password).isEmpty)
    }

    func testCodesRowIsOneButton() throws {
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        app.tabBars.buttons["Codes"].tap()
        let row = app.buttons.containing(NSPredicate(format: "label BEGINSWITH 'Acme Mail'")).firstMatch
        XCTAssertTrue(exists(row))
        XCTAssertNotNil(value(row).range(of: #"^(\d ){5}\d, \d+ seconds left$"#, options: .regularExpression), value(row))
        XCTAssertFalse(app.descendants(matching: .any)["Acme Mail code"].exists, "no separate code element")
    }

    func testGenerateSliderHasNoSeparateCaption() throws {
        XCTAssertTrue(exists(app.buttons["Copy password"].firstMatch))
        app.tabBars.buttons["Generate"].tap()
        // Caption, slider and number are one adjustable element: "Length, 20".
        let length = app.descendants(matching: .any).matching(NSPredicate(format: "label == 'Length' AND value == '20'")).firstMatch
        XCTAssertTrue(exists(length), "one Length element carrying the value")
        XCTAssertTrue(app.switches["Uppercase letters"].exists)
    }

    func testSettingsPickerIsOneElement() throws {
        let gear = app.buttons["Settings"].firstMatch
        XCTAssertTrue(exists(gear))
        gear.tap()
        XCTAssertTrue(exists(app.buttons["Lock now"]))
        let picker = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH 'Auto-lock after'")).firstMatch
        XCTAssertTrue(exists(picker))
        // VoiceOver reads label then value: the title and the current choice must each be spoken once.
        let spoken = picker.label + ", " + value(picker)
        XCTAssertEqual(spoken.components(separatedBy: "Auto-lock after").count, 2, spoken)
        XCTAssertEqual(spoken.components(separatedBy: "15 min").count, 2, spoken)
    }
}
