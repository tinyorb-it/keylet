import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

// The History view's model calls (#35) and the generator history hooks (#26), next to the other haptics tests in
// `CopyFeedbackTests`. Each test binds its own task-local `HapticRecorder`, so parallel tests can't mix events.
extension CopyFeedbackTests {
    private func makeHistoryModel() throws -> (AppModel, InMemoryClipboard, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-history-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-history")
        let clipboard = InMemoryClipboard()
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults),
            clipboard: clipboard, syncSettings: SyncSettings(defaults: defaults))
        return (model, clipboard, dir)
    }

    private func historyLogin(_ password: String, username: String = "me") -> LoginInput {
        LoginInput(title: "Site", username: username, password: password, urls: ["https://site.example.com"],
                   notes: "", totp: nil, favorite: false)
    }

    private func unlockedForHistory() async throws -> (AppModel, InMemoryClipboard, URL) {
        let (model, clipboard, dir) = try makeHistoryModel()
        await model.start()
        await model.createVault(password: "correct horse battery staple")
        return (model, clipboard, dir)
    }

    // MARK: Account history

    @Test func historyComesBackAsSectionsAndRestoreIsANormalEdit() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let id = try #require(await model.save(historyLogin("pw0"), id: nil))
        #expect(await model.itemHistory(id: id).isEmpty)
        _ = await model.save(historyLogin("pw1"), id: id)
        _ = await model.save(historyLogin("pw2", username: "me2"), id: id)

        let sections = await model.itemHistory(id: id)
        #expect(sections.map(\.field) == [.username, .password])
        let oldest = try #require(sections.last?.entries.last)
        #expect(oldest.value == "pw0")

        let before = try #require(model.items.first { $0.id == id }).modifiedMs
        try await Task.sleep(for: .milliseconds(5))
        #expect(await model.restoreHistoryValue(itemID: id, field: oldest.field, value: oldest.value))
        #expect(try #require(await model.login(id: id)).password == "pw0")
        // The list was refreshed, so the detail pane reloads (it is keyed on the modified time).
        #expect(try #require(model.items.first { $0.id == id }).modifiedMs > before)
        let after = await model.itemHistory(id: id)
        #expect(after.first { $0.field == .password }?.entries.map(\.value) == ["pw2", "pw1", "pw0"])
    }

    @Test func saveAccountHistorySwitchStopsNewHistory() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(model.accountHistoryOn)
        let id = try #require(await model.save(historyLogin("pw0"), id: nil))
        _ = await model.save(historyLogin("pw1"), id: id)
        #expect(await model.setAccountHistory(false))
        #expect(!model.accountHistoryOn)
        _ = await model.save(historyLogin("pw2"), id: id)
        _ = await model.save(historyLogin("pw3"), id: id)
        // "pw2" was written with history off, so it is not kept; what was there before stays.
        let pw = await model.itemHistory(id: id).first { $0.field == .password }?.entries.map(\.value)
        #expect(pw == ["pw1", "pw0"])
        // A new login made while off has no history at all (the detail shows "History is off").
        let fresh = try #require(await model.save(historyLogin("a"), id: nil))
        _ = await model.save(historyLogin("b"), id: fresh)
        #expect(await model.itemHistory(id: fresh).isEmpty)
        #expect(await model.setAccountHistory(true))
        #expect(model.accountHistoryOn)
    }

    @Test func restoringOnAnUnknownItemFails() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let ok = await model.restoreHistoryValue(itemID: String(repeating: "0", count: 32), field: .password, value: "x")
        #expect(!ok)
    }

    // MARK: Generator history

    @Test func copyingAGeneratedValueCopiesAndRemembersIt() async throws {
        let (model, clipboard, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(await model.generatorHistory().isEmpty)
        await model.copyGenerated("Zq7-first", kind: .password)
        await model.copyGenerated("alpha-beta-gamma", kind: .passphrase)
        #expect(clipboard.contents == "alpha-beta-gamma")
        let h = await model.generatorHistory()
        #expect(h.map(\.value) == ["alpha-beta-gamma", "Zq7-first"])
        #expect(h.map(\.kind) == [.passphrase, .password])
        // It is not a login.
        #expect(model.items.isEmpty)
    }

    @Test func slidersAndRegeneratingNeverTouchTheHistory() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let gen = GeneratorModel()
        for n in 8...30 { gen.length = Double(n) }
        gen.regenerate()
        gen.mode = .passphrase
        #expect(await model.generatorHistory().isEmpty)
    }

    @Test func aPasswordThePersonUsedInALoginIsRemembered() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        // Generated in the editor, then saved as is: used.
        _ = await model.save(historyLogin("Gen-used-1"), id: nil, generated: "Gen-used-1")
        // Generated, then typed over: not used.
        _ = await model.save(historyLogin("typed-by-hand"), id: nil, generated: "Gen-unused-2")
        // Nothing generated.
        _ = await model.save(historyLogin("plain"), id: nil)
        #expect(await model.generatorHistory().map(\.value) == ["Gen-used-1"])
    }

    @Test func clearingForgetsEverything() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.copyGenerated("one", kind: .password)
        await model.clearGeneratorHistory()
        #expect(await model.generatorHistory().isEmpty)
    }

    @Test func aLockedVaultHasNoHistoryToShow() async throws {
        let (model, _, dir) = try await unlockedForHistory()
        defer { try? FileManager.default.removeItem(at: dir) }
        await model.copyGenerated("one", kind: .password)
        model.lock()
        try await Task.sleep(for: .milliseconds(100))
        #expect(await model.generatorHistory().isEmpty)
    }
}
