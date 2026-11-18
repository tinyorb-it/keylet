import XCTest

/// Runs Apple's accessibility audit over each main Mac screen. Input safety rules: see `TuckMacTestCase`.
final class MacAccessibilityAuditTests: TuckMacTestCase {
    /// Audits `scope` with every audit type. Contrast runs in its own pass: in a combined run the later checks re-render
    /// the views and contrast issues lose their element, so they could not be attributed or filtered.
    private func audit(_ screen: String, in scope: XCUIElement) {
        audit(screen, scope, .contrast)
        audit(screen, scope, XCUIAccessibilityAuditType.all.subtracting(.contrast))
    }

    private func audit(_ screen: String, _ scope: XCUIElement, _ types: XCUIAccessibilityAuditType) {
        do {
            let scopeFrame = scope.frame
            try app.performAccessibilityAudit(for: types) { issue in
                let type = issue.auditType
                let element = issue.element
                let label = element?.label ?? ""
                let kind = element?.elementType
                // The audit covers the whole app; judge only the screen under test (other windows or the window behind a sheet).
                if let element, !element.frame.isEmpty, !scopeFrame.insetBy(dx: -1, dy: -1).contains(element.frame) { return true }
                // No filters yet: every finding is reported.
                _ = (type, label, kind)
                XCTFail("[\(screen)] \(issue.detailedDescription) | type=\(type.rawValue) element=\(kind?.rawValue ?? 0) label='\(label)' id='\(element?.identifier ?? "")'")
                return true
            }
        } catch {
            XCTFail("[\(screen)] audit threw \(error)")
        }
    }

    override func setUpWithError() throws {
        try super.setUpWithError()
        continueAfterFailure = true
    }

    func testAuditOnboarding() throws {
        launch(seed: false)
        XCTAssertTrue(exists(app.buttons["Get started"]))
        audit("onboarding", in: vaultWindow)
    }

    func testAuditUnlock() throws {
        launch(seed: true)
        waitForVault()
        try menu("Vault", "Lock Tuck")
        XCTAssertTrue(exists(app.staticTexts["Tuck is locked"]), "unlock screen")
        audit("unlock", in: vaultWindow)
    }

    func testAuditVault() throws {
        launch(seed: true)
        waitForVault()
        try click(listRow("Birch Notes"), "Birch Notes row")
        XCTAssertTrue(exists(vaultWindow.buttons["Show password"].firstMatch, 10), "detail view")
        audit("vault", in: vaultWindow)
    }

    func testAuditEditor() throws {
        launch(seed: true)
        waitForVault()
        try menu("File", "New Login")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet.textFields["Title"]), "editor sheet")
        audit("editor", in: sheet)
    }

    func testAuditSettings() throws {
        launch(seed: true)
        waitForVault()
        try menu("Tuck", "Settings…")
        let change = app.buttons["settings.changePassword"]
        XCTAssertTrue(exists(change), "settings window")
        let window = app.windows.containing(.button, identifier: "settings.changePassword").firstMatch
        audit("settings", in: window)
    }

    func testAuditChangePassword() throws {
        launch(seed: true)
        waitForVault()
        try menu("Tuck", "Settings…")
        try click(app.buttons["settings.changePassword"], "Change Password…")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet.secureTextFields["changePassword.old"]), "change password sheet")
        audit("changePassword", in: sheet)
    }

    func testAuditPocket() throws {
        launch(seed: true, extra: ["--pocket-open"])
        let code = app.buttons["Copy one-time code"].firstMatch
        XCTAssertTrue(exists(code, 30), "Pocket hero")
        let panel = app.windows.containing(.button, identifier: "Copy one-time code").firstMatch
        audit("pocket", in: panel)
    }
}
