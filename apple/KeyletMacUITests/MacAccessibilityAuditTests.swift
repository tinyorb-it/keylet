import XCTest

/// Runs Apple's accessibility audit over each main Mac screen. Input safety rules: see `KeyletMacTestCase`.
final class MacAccessibilityAuditTests: KeyletMacTestCase {
    /// Audits `scope` with every audit type. Contrast runs in its own pass: in a combined run the later checks re-render
    /// the views and contrast issues lose their element, so they could not be attributed or filtered.
    private static func key(_ type: XCUIElement.ElementType, _ frame: CGRect, _ label: String, _ value: String?) -> String {
        "\(type.rawValue)|\(Int(frame.minX)),\(Int(frame.minY)),\(Int(frame.width)),\(Int(frame.height))|\(label)|\(value ?? "")"
    }

    private func audit(_ screen: String, in scope: XCUIElement) {
        audit(screen, scope, .contrast)
        audit(screen, scope, XCUIAccessibilityAuditType.all.subtracting(.contrast))
    }

    private func audit(_ screen: String, _ scope: XCUIElement, _ types: XCUIAccessibilityAuditType) {
        do {
            let scopeFrame = scope.frame
            // The audit covers the whole app and a sheet or window sits over the vault window, so also require the element to
            // be part of the scope's own tree (matched by type, frame and text).
            var inScope = Set<String>()
            func collect(_ node: XCUIElementSnapshot) {
                inScope.insert(Self.key(node.elementType, node.frame, node.label, node.value as? String))
                node.children.forEach(collect)
            }
            if let snapshot = try? scope.snapshot() { collect(snapshot) }
            // Hidden AppKit text views: one serves each focused text field (any window) and one backs each selectable value.
            let inputTypes = [XCUIElement.ElementType.textField, .secureTextField, .searchField, .textView].map(\.rawValue)
            let focusedInputs = app.descendants(matching: .any)
                .matching(NSPredicate(format: "hasKeyboardFocus == true AND elementType IN %@", inputTypes)).count
            let selectableRows = scope.descendants(matching: .any).matching(identifier: "detail.selectableRow").count
            var hiddenTextViews = 0
            try app.performAccessibilityAudit(for: types) { issue in
                let type = issue.auditType
                let element = issue.element
                let label = element?.label ?? ""
                let kind = element?.elementType
                // The audit covers the whole app; judge only the screen under test (other windows or the window behind a sheet).
                if let element, !element.frame.isEmpty, !scopeFrame.insetBy(dx: -1, dy: -1).contains(element.frame) { return true }
                if let element, !inScope.contains(Self.key(element.elementType, element.frame, element.label, element.value as? String)) { return true }
                // Hidden AppKit text views name their host as parent but are not among its accessibility children, so `.parentChild`
                // reports each as an element-less "This element is not an accessibility child of the parent element." One serves
                // each focused text field (the field editor) and one backs each selectable value (`.textSelection(.enabled)`).
                // Probed with that check alone: 0 on onboarding and an empty vault; 1 with the unlock password, the search field
                // (⌘F), the editor title, the sync server field or the current password focused; 3 with Birch Notes or Acme Mail
                // open (3 selectable values each). Keylet's own tree is consistent both ways (walked with the AX API). Exactly that
                // many are allowed: focused text fields plus `detail.selectableRow` rows on screen.
                if type == .parentChild, element == nil, hiddenTextViews < focusedInputs + selectableRows { hiddenTextViews += 1; return true }
                // ink-2 text on the Fill capsule: the audit cannot see through the Fill's translucency. tools/check-contrast.mjs checks
                // ink-2 on Fill layered over the glass, worst backdrop (6.74:1 light, 5.63:1 dark); on the opaque window it is higher.
                if type == .contrast, kind == .staticText, element?.value as? String == "2-step" { return true }
                // Structural SwiftUI/AppKit containers (window content, split view sidebar, search host) with no label or identifier:
                // they hold no content of their own; every control inside them is audited separately.
                if type == .sufficientElementDescription, kind == .group, label.isEmpty, element?.identifier.isEmpty == true { return true }
                // The detail header's host line (ink-2 on the detail background). Measured on Keylet's own active window: darkest glyph
                // pixel #38404F on #FFFEFF (10.35:1) light, #CFD5DF on #232322 (10.63:1) dark. On a 1x display the audit's estimate
                // of this thin 13-pt text comes out low ("not high enough unless font size is larger"), varying run to run.
                if type == .contrast, kind == .staticText, screen == "vault", element?.value as? String == "notes.birch.example.com" { return true }
                // The window title in the title bar is system-drawn; the audit samples the translucent title bar.
                if type == .contrast, kind == .staticText, element?.value as? String == "Keylet" { return true }
                // Sidebar rows sit on the translucent sidebar material, which the audit samples from whatever is behind the window
                // (the owner's desktop), so its verdict varies run to run. The material is system-drawn, so no token models it; measured
                // behind the rows of Keylet's active vault window it is #F0F0F0 light / #313132 dark (ink-2 10.3:1 / 8.6:1), inside the
                // worst backgrounds tools/check-contrast.mjs uses for in-glass text (#D2D2D2 / #3D3D40, where ink-2 still gets 7.71:1 / 7.18:1).
                if type == .contrast, kind == .staticText, element?.frame.minX ?? 0 < scopeFrame.minX + 300, (element?.value as? String ?? "").contains(", ") { return true }
                // Pocket text sits on system glass that the window server composites: the panel's own pixels are transparent,
                // so the audit samples the desktop behind the panel and its verdict varies run to run. tools/check-contrast.mjs
                // verifies every in-glass text colour against a worst-case backdrop (ink-2: 7.71:1 light, 7.18:1 dark), and ink,
                // ink-2 and warn on the Fill rows layered over it (lowest: ink-2 on Fill-2, 4.83:1 dark).
                if type == .contrast, kind == .staticText, screen.hasPrefix("pocket") { return true }
                XCTFail("[\(screen)] \(issue.detailedDescription) | type=\(type.rawValue) element=\(kind?.rawValue ?? 0) label='\(label)' id='\(element?.identifier ?? "")' value='\((element?.value as? String) ?? "")' frame=\(element?.frame.debugDescription ?? "none") window=\(scopeFrame)")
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
        try menu("Vault", "Lock Keylet")
        XCTAssertTrue(exists(app.staticTexts["Keylet is locked"]), "unlock screen")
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
        try menu("Keylet", "Settings…")
        let change = app.buttons["settings.changePassword"]
        XCTAssertTrue(exists(change), "settings window")
        let window = app.windows.containing(.button, identifier: "settings.changePassword").firstMatch
        audit("settings", in: window)
    }

    func testAuditChangePassword() throws {
        launch(seed: true)
        waitForVault()
        try menu("Keylet", "Settings…")
        try click(app.buttons["settings.changePassword"], "Change Password…")
        let sheet = vaultWindow.sheets.firstMatch
        XCTAssertTrue(exists(sheet.secureTextFields["changePassword.old"]), "change password sheet")
        audit("changePassword", in: sheet)
    }

    func testAuditPocket() throws {
        launch(seed: true, extra: ["--pocket-open"])
        let code = app.buttons["Copy one-time code"].firstMatch
        XCTAssertTrue(exists(code, 30), "Pocket hero")
        let panel = app.dialogs.firstMatch
        audit("pocket", in: panel)
    }

    func testAuditPocketDevices() throws {
        launch(seed: true, extra: ["--pocket-open", "--seed-demo-devices"])
        XCTAssertTrue(exists(app.buttons["Copy one-time code"].firstMatch, 30), "Pocket hero")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        XCTAssertTrue(exists(app.staticTexts["devices.summary"], 20), "devices screen")
        audit("pocketDevices", in: app.dialogs.firstMatch)
    }

    func testAuditPocketRemoveDevice() throws {
        launch(seed: true, extra: ["--pocket-open", "--seed-demo-devices"])
        XCTAssertTrue(exists(app.buttons["Copy one-time code"].firstMatch, 30), "Pocket hero")
        try click(app.buttons["Devices"].firstMatch, "Devices footer button")
        let row = app.descendants(matching: .any).matching(NSPredicate(format: "label == %@", "Sam's iPad")).firstMatch
        try requireForeground()
        try requireHittable(row, "Sam's iPad row")
        row.rightClick()
        try click(app.menuItems["Remove…"].firstMatch, "Remove… menu item")
        XCTAssertTrue(exists(app.secureTextFields["removeDevice.password"], 20), "remove step")
        audit("pocketRemoveDevice", in: app.dialogs.firstMatch)
    }
}
