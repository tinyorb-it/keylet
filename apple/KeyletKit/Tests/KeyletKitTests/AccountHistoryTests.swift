import Foundation
import Testing
@testable import KeyletKit

/// Account history (#35) and the generator history (#26), on throwaway vaults.
@Suite struct AccountHistoryTests {
    private func makeService() throws -> (VaultService, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-history-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        return (service, dir)
    }

    private func input(password: String = "pw0", username: String = "me", notes: String = "",
                       urls: [String] = ["https://example.com"]) -> LoginInput {
        LoginInput(title: "Example", username: username, password: password, urls: urls,
                   notes: notes, totp: nil, favorite: false)
    }

    // MARK: Account history

    @Test func sectionsGroupByFieldInReadingOrderNewestFirst() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        let id = try await service.add(input())
        try await service.update(id: id, input(password: "pw1"))
        try await service.update(id: id, input(password: "pw2", username: "me2"))

        let sections = AccountHistory.sections(from: try await service.itemHistory(id: id))
        #expect(sections.map(\.field) == [.username, .password])
        let password = try #require(sections.last)
        #expect(password.entries.map(\.value) == ["pw1", "pw0"])
        #expect(password.isSecret)
        #expect(sections.first?.isSecret == false)
        #expect(password.entries.allSatisfy { $0.thisDevice && $0.deviceID.count == 32 })
        #expect(password.entries[0].date >= password.entries[1].date)
        #expect(AccountHistory.count(in: sections) == 3)
    }

    @Test func anItemWithoutEditsHasNoSections() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        let id = try await service.add(input())
        #expect(AccountHistory.sections(from: try await service.itemHistory(id: id)).isEmpty)
    }

    @Test func restoringWritesTheOldValueAsANewCurrentOne() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        let id = try await service.add(input(notes: "keep"))
        try await service.update(id: id, input(password: "pw1", notes: "keep"))
        try await service.update(id: id, input(password: "pw2", notes: "keep"))

        try await service.restoreHistoryValue(id: id, field: .password, value: "pw0")

        let now = try await service.login(id: id)
        #expect(now.password == "pw0")
        // Nothing else changed.
        #expect(now.username == "me" && now.notes == "keep" && now.urls == ["https://example.com"])
        // It is a normal edit: the value it replaced is now history, and the old one is still listed.
        let sections = AccountHistory.sections(from: try await service.itemHistory(id: id))
        #expect(sections.first { $0.field == .password }?.entries.map(\.value) == ["pw2", "pw1", "pw0"])
    }

    @Test func restoringAddressesSplitsLinesAndAClearedValueClearsTheField() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        let id = try await service.add(input(notes: "", urls: ["https://a.test", "https://b.test"]))
        try await service.update(id: id, input(notes: "x", urls: ["https://c.test"]))
        try await service.restoreHistoryValue(id: id, field: .urls, value: "https://a.test\nhttps://b.test")
        #expect(try await service.login(id: id).urls == ["https://a.test", "https://b.test"])
        try await service.restoreHistoryValue(id: id, field: .notes, value: "")
        #expect(try await service.login(id: id).notes == "")
    }

    @Test func restoreInputReplacesOnlyTheOneField() {
        let record = LoginRecord(
            id: "x", title: "T", username: "u", password: "p", urls: ["https://u.test"], notes: "n",
            totp: "JBSWY3DPEHPK3PXP", favorite: true, createdMs: 1, modifiedMs: 2, trashedMs: nil, passkey: nil)
        let a = AccountHistory.restoreInput(from: record, field: .username, value: "old")
        #expect(a.username == "old" && a.password == "p" && a.title == "T" && a.favorite)
        #expect(a.totp == "JBSWY3DPEHPK3PXP" && a.urls == ["https://u.test"] && a.notes == "n")
        let b = AccountHistory.restoreInput(from: record, field: .totp, value: "")
        #expect(b.totp == nil)
        let c = AccountHistory.restoreInput(from: record, field: .urls, value: "https://a.test\n\nhttps://b.test")
        #expect(c.urls == ["https://a.test", "https://b.test"])
    }

    @Test func historyOfAnUnknownItemIsNotFound() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        await #expect(throws: VaultError.notFound) {
            try await service.itemHistory(id: String(repeating: "0", count: 32))
        }
    }

    // MARK: Generator history

    @Test func generatorHistoryKeepsThe50NewestAndClears() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        #expect(try await service.generatorHistory().isEmpty)
        for i in 1...60 { try await service.recordGenerated("gen-\(i)", kind: .password) }
        let h = try await service.generatorHistory()
        #expect(h.count == GeneratorHistory.limit && GeneratorHistory.limit == 50)
        #expect(h.first?.value == "gen-60" && h.last?.value == "gen-11")
        try await service.clearGeneratorHistory()
        #expect(try await service.generatorHistory().isEmpty)
    }

    @Test func generatorHistoryIsNotAnItemAndSurvivesALock() async throws {
        let (service, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await service.create(password: "correct horse")
        try await service.recordGenerated("kept-secret", kind: .passphrase)
        #expect(try await service.items().isEmpty)  // never an item, so never synced
        await service.lock()
        try await service.unlock(password: "correct horse")
        let h = try await service.generatorHistory()
        #expect(h.map(\.value) == ["kept-secret"])
        #expect(h.first?.kind == .passphrase)
        // Locked, there is nothing to read.
        await service.lock()
        await #expect(throws: VaultError.locked) { try await service.generatorHistory() }
    }
}
