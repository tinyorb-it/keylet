#if os(macOS)
import AppKit
import KeyletKit
import SwiftUI
import Testing
@testable import KeyletUI

/// The real vault window, off screen: typing in the search field must never take the keyboard away from it.
@MainActor @Suite struct VaultSearchFocusTests {
    @Test func theSearchFieldKeepsTheKeyboardWhileResultsComeAndGo() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-searchfocus-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: dir) }
        let defaults = TestDefaults.make("keyletui-searchfocus")
        let model = AppModel(
            service: try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained),
            settings: KeyletSettings(defaults: defaults), clipboard: InMemoryClipboard(),
            syncSettings: SyncSettings(defaults: defaults))
        await model.start()
        await model.createVault(password: "correct horse battery staple")
        try #require(model.phase == .unlocked)
        for title in ["GitHub", "Maple Bank"] {
            _ = await model.save(
                LoginInput(title: title, username: "sam", password: "x", urls: [], notes: "", totp: nil, favorite: false),
                id: nil)
        }

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1040, height: 600), styleMask: [.titled, .resizable],
            backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = NSHostingController(rootView: VaultWindowView(model: model))
        window.setContentSize(NSSize(width: 1040, height: 600))
        defer { window.close() }

        func field() -> NSTextView? { window.firstResponder as? NSTextView }
        for _ in 0..<40 where field() == nil {
            model.requestFind()
            try await Task.sleep(for: .milliseconds(50))
        }
        try #require(field() != nil, "Find puts the keyboard in the search field")

        // "git" finds GitHub, "gitz" finds nothing, deleting the z finds it again.
        for step in ["g", "i", "t", "z", nil, nil, nil, nil] {
            if let step { field()?.insertText(step, replacementRange: NSRange(location: NSNotFound, length: 0)) }
            else { field()?.deleteBackward(nil) }
            try await Task.sleep(for: .milliseconds(200))
            try #require(field() != nil, "lost the keyboard after \(step ?? "delete")")
        }
        #expect(field()?.string == "")
    }
}
#endif
