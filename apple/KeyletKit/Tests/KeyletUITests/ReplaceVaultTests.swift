import Foundation
import Testing
@testable import KeyletKit
@testable import KeyletUI

private func login(_ title: String) -> LoginInput {
    LoginInput(title: title, username: "me", password: "pw-\(title)", urls: [], notes: "", totp: nil, favorite: false)
}

/// A device with its own vault moves to another device's vault, without a network: the real core on both sides.
@MainActor
@Suite struct ReplaceVaultTests {
    private let oldPassword = "old phone password", newPassword = "the mac's password"

    private struct Pair {
        let phone: VaultService, mac: VaultService, phoneDir: URL, macDir: URL
        func clean() { for d in [phoneDir, macDir] { try? FileManager.default.removeItem(at: d) } }
    }

    private func make() async throws -> Pair {
        func dir() -> URL { FileManager.default.temporaryDirectory.appending(path: "keylet-replace-\(UUID().uuidString)", directoryHint: .isDirectory) }
        let (p, m) = (dir(), dir())
        let phone = try VaultService(pqKeys: .memory(), url: p.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        let mac = try VaultService(pqKeys: .memory(), url: m.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        _ = try await phone.create(password: oldPassword)
        _ = try await phone.add(login("Phone only"))
        _ = try await phone.add(NoteInput(title: "Phone note", body: "hello", favorite: false))
        _ = try await mac.create(password: newPassword)
        _ = try await mac.add(login("Mac only"))
        return Pair(phone: phone, mac: mac, phoneDir: p, macDir: m)
    }

    private func model(_ p: Pair) async -> AppModel {
        let suite = TestDefaults.make("replace-vault")
        let m = AppModel(
            service: p.phone, settings: KeyletSettings(defaults: suite), clipboard: InMemoryClipboard(),
            syncSettings: SyncSettings(defaults: suite))
        await m.start()
        // The service is already unlocked from `create`; go through the real unlock all the same.
        await m.unlock(password: oldPassword)
        return m
    }

    private func bundle(_ p: Pair, _ r: JoinRequest) async throws -> (welcome: Data, export: Data) {
        try await p.mac.sponsor(password: newPassword, joinerRecord: r.record)
    }

    private func archive(_ p: Pair) async throws -> URL {
        let url = p.phoneDir.appending(path: "items.keylet")
        _ = try await p.phone.export(toPath: url.path, format: .keyletArchive, masterPassword: oldPassword, exportPassword: "a long archive password 123")
        return url
    }

    private func titles(_ s: VaultService) async throws -> [String] { try await s.items().map(\.title).sorted() }

    private func previous(_ p: Pair) -> [String] {
        let root = VaultLocation.previousVaultsDirectory(in: p.phoneDir)
        return (FileManager.default.subpaths(atPath: root.path) ?? []).filter { $0.hasSuffix("vault.keyletdb") }
    }

    @Test func itemsMoveIntoTheJoinedVaultAndTheOldFileIsKept() async throws {
        let p = try await make(); defer { p.clean() }
        let request = try VaultService.makeJoinRequest(pqKeys: p.phone.pqKeys, kdfClass: .constrained)
        let b = try await bundle(p, request)
        let result = try await p.phone.replaceByJoining(
            request, welcome: b.welcome, password: newPassword, export: b.export,
            archive: try await archive(p), archivePassword: "a long archive password 123")
        #expect(result?.added == 1 && result?.otherItemsAdded == 1)
        #expect(try await titles(p.phone) == ["Mac only", "Phone note", "Phone only"])
        #expect(try await p.phone.vaultID() == p.mac.vaultID())
        #expect(try await p.phone.devices().count == 2)
        #expect(await p.phone.canEdit)

        // The new vault opens with the new password after a restart, and the old file with the old one.
        let again = try VaultService(pqKeys: p.phone.pqKeys, url: p.phoneDir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        try await again.unlock(password: newPassword)
        #expect(try await titles(again).count == 3)
        let kept = try #require(previous(p).first)
        let old = try KeyletVault.open(path: VaultLocation.previousVaultsDirectory(in: p.phoneDir).appending(path: kept).path)
        try old.unlock(password: oldPassword, deviceKeys: try generateDeviceKeys())
        #expect(try old.list().map(\.title).sorted() == ["Phone note", "Phone only"])
    }

    @Test func aWrongPasswordChangesNothing() async throws {
        let p = try await make(); defer { p.clean() }
        let request = try VaultService.makeJoinRequest(pqKeys: p.phone.pqKeys, kdfClass: .constrained)
        let b = try await bundle(p, request)
        let file = try await archive(p)
        await #expect(throws: VaultError.wrongPassword) {
            _ = try await p.phone.replaceByJoining(
                request, welcome: b.welcome, password: "nope", export: b.export,
                archive: file, archivePassword: "a long archive password 123")
        }
        #expect(await p.phone.isUnlocked)
        #expect(try await titles(p.phone) == ["Phone note", "Phone only"])
        #expect(previous(p).isEmpty)
    }

    @Test func aFailedJoinPutsTheOldVaultBack() async throws {
        let p = try await make(); defer { p.clean() }
        let request = try VaultService.makeJoinRequest(pqKeys: p.phone.pqKeys, kdfClass: .constrained)
        let b = try await bundle(p, request)
        let file = try await archive(p)
        await #expect(throws: (any Error).self) {
            _ = try await p.phone.replaceByJoining(
                request, welcome: b.welcome, password: newPassword, export: Data([1, 2, 3]),
                archive: file, archivePassword: "a long archive password 123")
        }
        #expect(await !p.phone.isUnlocked)
        try await p.phone.unlock(password: oldPassword)
        #expect(try await titles(p.phone) == ["Phone note", "Phone only"])
        #expect(await p.phone.canEdit)
        #expect(previous(p).isEmpty)
    }

    @Test func theSameVaultIsRefused() async throws {
        let p = try await make(); defer { p.clean() }
        let request = try VaultService.makeJoinRequest(pqKeys: p.phone.pqKeys, kdfClass: .constrained)
        let own = try await p.phone.sponsor(password: oldPassword, joinerRecord: request.record)
        let file = try await archive(p)
        await #expect(throws: VaultError.pairing("This device already uses that vault.")) {
            _ = try await p.phone.replaceByJoining(
                request, welcome: own.welcome, password: oldPassword, export: own.export,
                archive: file, archivePassword: "a long archive password 123")
        }
        #expect(await p.phone.isUnlocked)
    }

    @Test func theAppEndsUpUnlockedInTheOtherVault() async throws {
        let p = try await make(); defer { p.clean() }
        let m = await model(p)
        #expect(m.phase == .unlocked)
        #expect(await ReplaceVaultHost.prepare(model: m, password: "nope") == nil)
        #expect(m.errorMessage != nil)
        let host = try #require(await ReplaceVaultHost.prepare(model: m, password: oldPassword))
        let request = try VaultService.makeJoinRequest(pqKeys: p.phone.pqKeys, kdfClass: .constrained)
        host.useForTests(request)
        let b = try await bundle(p, request)
        try await host.join(welcome: b.welcome, password: newPassword, export: b.export)
        await host.vaultJoined()
        #expect(m.phase == .unlocked)
        #expect(m.items.map(\.title).sorted() == ["Mac only", "Phone note", "Phone only"])
        #expect(m.devices.count == 2)
        #expect(m.vaultMoveMessage?.contains("Added 1 login and 1 secure note") == true)
        #expect(m.vaultMoveMessage?.contains(ReplaceVaultCopy.syncOffNote) == true)
    }
}
