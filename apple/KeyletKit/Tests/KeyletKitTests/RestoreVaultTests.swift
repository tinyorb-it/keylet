import Foundation
import Synchronization
import Testing
@testable import KeyletKit

private let oldPassword = "old phone password", newPassword = "the mac's password"
private let exportPassword = "a long archive password 123"
private let server = URL(string: "http://sync.test/")!
private var fm: FileManager { .default }

private func login(_ title: String) -> LoginInput {
    LoginInput(title: title, username: "me", password: "pw-\(title)", urls: [], notes: "", totp: nil, favorite: false)
}

private func tempDir() -> URL {
    fm.temporaryDirectory.appending(path: "keylet-restore-\(UUID().uuidString)", directoryHint: .isDirectory)
}

private func titles(_ s: VaultService) async throws -> [String] { try await s.items().map(\.title).sorted() }

/// A device-key store whose deletes can be made to fail.
private final class SometimesStuck: DeviceKeyStore {
    let base: FileDeviceKeyStore
    let stuck = Mutex(false)
    init(_ dir: URL) { base = FileDeviceKeyStore(directory: dir) }
    func load(vaultID: String) throws -> Data? { try base.load(vaultID: vaultID) }
    func save(_ keys: Data, vaultID: String) throws { try base.save(keys, vaultID: vaultID) }
    func delete(vaultID: String) throws {
        if stuck.withLock({ $0 }) { throw CocoaError(.fileWriteNoPermission) }
        try base.delete(vaultID: vaultID)
    }
}

/// The phone had its own vault (shared with an office Mac through a mailbox), then joined another
/// Mac's vault: its first vault is now the kept one.
private struct RestoreRig {
    let phone: VaultService, office: VaultService, mac: VaultService
    let pq: PqKeyStores
    let keys: SometimesStuck
    let dirs: [URL]
    let mailbox = MemoryMailbox()
    var dir: URL { dirs[0] }
    var url: URL { dir.appending(path: "vault.keyletdb") }
    var keptID: String = ""
    var currentID: String = ""

    static let keptItems = ["Phone note", "Phone only"]
    static let currentItems = ["Mac only", "Phone note", "Phone only"]

    static func make() async throws -> RestoreRig {
        let dirs = [tempDir(), tempDir(), tempDir()]
        let pq = PqKeyStores.memory()
        try VaultLocation.prepareDirectory(dirs[0])
        let keys = SometimesStuck(dirs[0])
        let phone = try VaultService(
            pqKeys: pq, url: dirs[0].appending(path: "vault.keyletdb"), kdfClass: .constrained, deviceKeys: keys)
        let office = try VaultService(pqKeys: .memory(), url: dirs[1].appending(path: "vault.keyletdb"), kdfClass: .constrained)
        let mac = try VaultService(pqKeys: .memory(), url: dirs[2].appending(path: "vault.keyletdb"), kdfClass: .constrained)
        var rig = RestoreRig(phone: phone, office: office, mac: mac, pq: pq, keys: keys, dirs: dirs)

        _ = try await office.create(password: oldPassword)
        let first = try VaultService.makeJoinRequest(pqKeys: pq, kdfClass: .constrained)
        let b = try await office.sponsor(password: oldPassword, joinerRecord: first.record)
        try await phone.join(first, welcome: b.welcome, password: oldPassword, export: b.export)
        _ = try await phone.add(login("Phone only"))
        _ = try await phone.add(NoteInput(title: "Phone note", body: "hello", favorite: false))
        for _ in 0..<3 {
            _ = try await office.sync(server: server, transport: rig.mailbox)
            _ = try await phone.sync(server: server, transport: rig.mailbox)
        }
        rig.keptID = try await phone.vaultID()

        _ = try await mac.create(password: newPassword)
        _ = try await mac.add(login("Mac only"))
        let second = try VaultService.makeJoinRequest(pqKeys: pq, kdfClass: .constrained)
        let c = try await mac.sponsor(password: newPassword, joinerRecord: second.record)
        _ = try await phone.replaceByJoining(
            second, welcome: c.welcome, password: newPassword, export: c.export,
            archive: try await rig.archive(oldPassword), archivePassword: exportPassword)
        rig.currentID = try await phone.vaultID()
        return rig
    }

    func archive(_ password: String) async throws -> URL {
        let file = dir.appending(path: "items-\(UUID().uuidString).keylet")
        _ = try await phone.export(toPath: file.path, format: .keyletArchive, masterPassword: password, exportPassword: exportPassword)
        return file
    }

    func clean() { for d in dirs { try? fm.removeItem(at: d) } }

    func kept() async throws -> PreviousVault { try #require(await phone.previousVaults().first) }

    func folder(_ v: PreviousVault) throws -> URL {
        try #require(try VaultLocation.keptVaults(in: dir).first { $0.folder.lastPathComponent == v.id.uuidString }).folder
    }

    func file(_ v: PreviousVault) throws -> URL { try folder(v).appending(path: "vault.keyletdb") }

    /// The current vault survived a failed restore as it was, and the kept one is still listed.
    func expectUnharmed(_ kept: PreviousVault, items: [String] = currentItems) async throws {
        await phone.lock()
        try await phone.unlock(password: newPassword)
        #expect(try await titles(phone) == items)
        #expect(try await phone.vaultID() == currentID)
        #expect(await phone.canEdit)
        #expect(await !phone.isWiped)
        #expect(await phone.previousVaults().map(\.id) == [kept.id])
    }

    /// Stores a wipe order for the phone in its kept vault without carrying it out: the office Mac
    /// removes the phone, and the kept file is synced with a handle that has no wipe executor.
    func deliverWipeOrder(to file: URL) async throws {
        let target = try #require(try await office.devices().first { !$0.isThisDevice && $0.status != .removed })
        try await office.wipeDevices(ids: [target.id], password: oldPassword)
        _ = try await office.sync(server: server, transport: mailbox)

        let v = try KeyletVault.open(path: file.path)
        try v.setKeyStore(keyStore: try pq.store(vaultID: keptID))
        try v.unlock(password: oldPassword, deviceKeys: try #require(try keys.load(vaultID: keptID)))
        let session = try v.beginSync(serverUrl: server.absoluteString)
        while let request = try session.nextRequest() {
            try session.handleResponse(response: try await mailbox.send(request))
        }
        let report = SyncReport(try session.report())
        #expect(report.wipeOrdered && !report.wipedSelf)
        try v.lock()
    }

    /// A second handle on the vault in use that writes and stays open, so its log can't be folded.
    func holdOpen(password: String, vaultID: String) throws -> KeyletVault {
        let v = try KeyletVault.open(path: url.path)
        try v.setKeyStore(keyStore: try pq.store(vaultID: vaultID))
        try v.unlock(password: password, deviceKeys: try #require(try keys.load(vaultID: vaultID)))
        _ = try v.add(input: login("Held open"))
        return v
    }

    func seeds(_ id: String) throws -> [Data?] {
        let store = try pq.store(vaultID: id)
        return try [PqKeySlot.mlDsaSeed, .xWingSeed].map { try store.load(slot: $0) }
    }
}

private final class Held: Sendable {
    let vault = Mutex<KeyletVault?>(nil)
    func release() { vault.withLock { try? $0?.lock(); $0 = nil } }
}

@Suite struct RestoreVaultTests {
    @Test func restoreAndBackAgain() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let first = try await rig.kept()
        try await rig.phone.restorePrevious(first.id, password: oldPassword)
        #expect(await rig.phone.isUnlocked)
        #expect(await rig.phone.canEdit)
        #expect(try await rig.phone.vaultID() == rig.keptID)
        #expect(try await titles(rig.phone) == RestoreRig.keptItems)
        _ = try await rig.phone.add(login("After restore"))

        // After a restart it is still the restored vault.
        let again = try VaultService(pqKeys: rig.pq, url: rig.url, kdfClass: .constrained)
        try await again.unlock(password: oldPassword)
        #expect(try await titles(again) == ["After restore"] + RestoreRig.keptItems)
        #expect(await again.canEdit)
        await again.lock()

        let second = try await rig.kept()
        #expect(second.id == first.id)  // The other vault took the slot,
        #expect(second.date > first.date)  // from now on.
        try await rig.phone.restorePrevious(second.id, password: newPassword)
        #expect(try await rig.phone.vaultID() == rig.currentID)
        #expect(try await titles(rig.phone) == RestoreRig.currentItems)
        #expect(await rig.phone.canEdit)
        try await rig.phone.restorePrevious(second.id, password: oldPassword)
        #expect(try await titles(rig.phone) == ["After restore"] + RestoreRig.keptItems)
    }

    @Test func wrongPasswordDamagedFileAndUnknownIdChangeNothing() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        await #expect(throws: VaultError.wrongPassword) {
            try await rig.phone.restorePrevious(kept.id, password: newPassword)
        }
        #expect(await rig.phone.isUnlocked)
        try await rig.expectUnharmed(kept)
        await #expect(throws: VaultError.previousVaultNotFound) {
            try await rig.phone.restorePrevious(UUID(), password: oldPassword)
        }
        try await rig.expectUnharmed(kept)
        try Data("not a vault".utf8).write(to: try rig.file(kept))
        await #expect(throws: VaultError.self) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await rig.phone.isUnlocked)
        try await rig.expectUnharmed(kept)
    }

    @Test func aCopyOfTheCurrentVaultIsRefused() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let copy = UUID()
        let folder = VaultLocation.previousVaultsDirectory(in: rig.dir).appending(path: copy.uuidString)
        try VaultLocation.prepareDirectory(folder)
        await rig.phone.lock()  // Closes the file, so the copy is complete.
        try fm.copyItem(at: rig.url, to: folder.appending(path: "vault.keyletdb"))
        try await rig.phone.unlock(password: newPassword)
        await #expect(throws: VaultError.previousVaultInUse) {
            try await rig.phone.restorePrevious(copy, password: newPassword)
        }
        #expect(try await titles(rig.phone) == RestoreRig.currentItems)
    }

    @Test func theCurrentVaultMustBeUnlocked() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        await rig.phone.lock()
        await #expect(throws: VaultError.locked) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        try await rig.expectUnharmed(kept)
    }

    @Test(arguments: [false, true])
    func aWipeOrderInTheKeptVaultErasesOnlyThatVault(executorFails: Bool) async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let slot = try rig.folder(kept)
        try await rig.deliverWipeOrder(to: try rig.file(kept))

        let icons = LocalWipeExecutor.siteIconDirectory(in: rig.dir)
        try VaultLocation.prepareDirectory(icons)
        try Data([1]).write(to: icons.appending(path: "a.icon"))
        let other = VaultLocation.previousVaultsDirectory(in: rig.dir).appending(path: UUID().uuidString)
        try VaultLocation.prepareDirectory(other)
        try Data("other".utf8).write(to: other.appending(path: "vault.keyletdb"))
        let currentKeys = try #require(try rig.keys.load(vaultID: rig.currentID))
        let currentSeeds = try rig.seeds(rig.currentID)
        rig.keys.stuck.withLock { $0 = executorFails }

        await #expect(throws: VaultError.previousVaultErased) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await !rig.phone.isWiped)
        #expect(await rig.phone.isUnlocked)
        #expect(!fm.fileExists(atPath: slot.path))
        #expect((try rig.keys.load(vaultID: rig.keptID) == nil) == !executorFails)
        if !executorFails { #expect(try rig.seeds(rig.keptID) == [nil, nil]) }
        #expect(try rig.keys.load(vaultID: rig.currentID) == currentKeys)
        #expect(try rig.seeds(rig.currentID) == currentSeeds)
        #expect(fm.fileExists(atPath: icons.appending(path: "a.icon").path))
        #expect(fm.fileExists(atPath: other.appending(path: "vault.keyletdb").path))
        await rig.phone.lock()
        try await rig.phone.unlock(password: newPassword)
        #expect(try await titles(rig.phone) == RestoreRig.currentItems)
    }

    /// The order can also be found only at the second unlock, after the swap.
    @Test func aWipeOrderFoundAfterTheSwapPutsTheCurrentVaultBack() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let file = try rig.file(kept)
        let clean = rig.dir.appending(path: "clean.db"), ordered = rig.dir.appending(path: "ordered.db")
        try fm.copyItem(at: file, to: clean)
        try await rig.deliverWipeOrder(to: file)
        try fm.moveItem(at: file, to: ordered)
        try fm.moveItem(at: clean, to: file)
        let live = rig.url
        await rig.phone.setRestoreHooks(RestoreHooks(afterSwap: {
            try FileManager.default.removeItem(at: live)
            try FileManager.default.copyItem(at: ordered, to: live)
        }))

        await #expect(throws: VaultError.previousVaultErased) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await !rig.phone.isWiped)
        #expect(await rig.phone.previousVaults().isEmpty)
        #expect(try rig.keys.load(vaultID: rig.keptID) == nil)
        try await rig.phone.unlock(password: newPassword)
        #expect(try await titles(rig.phone) == RestoreRig.currentItems)
        #expect(await rig.phone.canEdit)
    }

    @Test func aLogThatCannotBeFoldedMovesNothing() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let held = try rig.holdOpen(password: newPassword, vaultID: rig.currentID)
        await #expect(throws: VaultError.restoreFailed) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await !rig.phone.isUnlocked)
        try held.lock()
        try await rig.expectUnharmed(kept, items: ["Held open"] + RestoreRig.currentItems)
    }

    @Test func aFailedSwapMovesNothing() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        await rig.phone.setRestoreHooks(RestoreHooks(swap: { _, _ in -1 }))
        await #expect(throws: VaultError.restoreFailed) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        try await rig.expectUnharmed(kept)
    }

    @Test func aFailedUnlockAfterTheSwapSwapsBack() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        await rig.phone.setRestoreHooks(RestoreHooks(afterSwap: { throw VaultError.internalFailure("boom") }))
        await #expect(throws: VaultError.internalFailure("boom")) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await !rig.phone.isUnlocked)
        try await rig.expectUnharmed(kept)
        #expect(try await rig.kept().date == kept.date)
        await rig.phone.setRestoreHooks(RestoreHooks())
        try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        #expect(try await titles(rig.phone) == RestoreRig.keptItems)
    }

    @Test func aLogLeftAfterTheSwapLeavesTheRestoredVaultInPlace() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let held = Held()
        await rig.phone.setRestoreHooks(RestoreHooks(afterSwap: {
            let v = try rig.holdOpen(password: oldPassword, vaultID: rig.keptID)
            held.vault.withLock { $0 = v }
            throw VaultError.internalFailure("boom")
        }))
        await #expect(throws: VaultError.restoreLeftInPlace) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await !rig.phone.isUnlocked)
        held.release()
        try await rig.expectRestoredInPlace(kept, items: ["Held open"] + RestoreRig.keptItems)
    }

    @Test func aFailedSwapBackLeavesTheRestoredVaultInPlace() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let counter = Counter()
        await rig.phone.setRestoreHooks(RestoreHooks(
            swap: { a, b in counter.next() == 1 ? renamex_np(a, b, UInt32(RENAME_SWAP)) : -1 },
            afterSwap: { throw VaultError.internalFailure("boom") }))
        await #expect(throws: VaultError.restoreLeftInPlace) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        try await rig.expectRestoredInPlace(kept, items: RestoreRig.keptItems)
    }

    @Test func withoutItsDeviceKeysTheRestoredVaultIsReadOnly() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        try rig.keys.delete(vaultID: rig.keptID)
        try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        #expect(try await titles(rig.phone) == RestoreRig.keptItems)
        #expect(await !rig.phone.canEdit)
    }

    @Test func aFailedRejoinKeepsTheKeptVaultsKeys() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let keys = try #require(try rig.keys.load(vaultID: rig.keptID))
        let seeds = try rig.seeds(rig.keptID)
        #expect(seeds != [nil, nil])
        let request = try VaultService.makeJoinRequest(pqKeys: rig.pq, kdfClass: .constrained)
        let b = try await rig.office.sponsor(password: oldPassword, joinerRecord: request.record)
        let archive = try await rig.archive(newPassword)
        await #expect(throws: (any Error).self) {
            _ = try await rig.phone.replaceByJoining(
                request, welcome: b.welcome, password: oldPassword, export: Data([1, 2, 3]),
                archive: archive, archivePassword: exportPassword)
        }
        #expect(try rig.keys.load(vaultID: rig.keptID) == keys)
        #expect(try rig.seeds(rig.keptID) == seeds)
        try await rig.expectUnharmed(kept)
        try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        #expect(try await titles(rig.phone) == RestoreRig.keptItems)
        #expect(await rig.phone.canEdit)
    }

    @Test func aFullWipeDeletesTheKeptVaultsKeys() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let root = VaultLocation.previousVaultsDirectory(in: rig.dir)
        let damaged = root.appending(path: UUID().uuidString)
        try VaultLocation.prepareDirectory(damaged)
        try Data("not a vault".utf8).write(to: damaged.appending(path: "vault.keyletdb"))
        #expect(try rig.keys.load(vaultID: rig.keptID) != nil)
        #expect(try rig.seeds(rig.keptID) != [nil, nil])
        await rig.phone.lock()

        // The files go at once, even when keys can't be deleted; a retry still knows whose keys are left.
        let exec = rig.phone.wipeExecutor
        rig.keys.stuck.withLock { $0 = true }
        #expect(throws: KeyletError.self) { try exec.wipe(vaultId: rig.currentID, vaultPath: rig.url.path) }
        #expect(!fm.fileExists(atPath: root.path))
        #expect(try rig.keys.load(vaultID: rig.keptID) != nil)
        rig.keys.stuck.withLock { $0 = false }
        try exec.wipe(vaultId: rig.currentID, vaultPath: rig.url.path)
        #expect(try rig.keys.load(vaultID: rig.keptID) == nil)
        #expect(try rig.seeds(rig.keptID) == [nil, nil])
        #expect(!fm.fileExists(atPath: root.path))
    }

    /// After a restore the real executor is back: an order that arrives by sync erases everything.
    @Test func aWipeOrderAfterARestoreErasesTheDevice() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        let target = try #require(try await rig.office.devices().first { !$0.isThisDevice && $0.status != .removed })
        try await rig.office.wipeDevices(ids: [target.id], password: oldPassword)
        _ = try await rig.office.sync(server: server, transport: rig.mailbox)
        _ = try? await rig.phone.sync(server: server, transport: rig.mailbox)

        #expect(await rig.phone.isWiped)
        #expect(!fm.fileExists(atPath: rig.url.path))
        #expect(!fm.fileExists(atPath: VaultLocation.previousVaultsDirectory(in: rig.dir).path))
        for id in [rig.keptID, rig.currentID] {
            #expect(try rig.keys.load(vaultID: id) == nil)
            #expect(try rig.seeds(id) == [nil, nil])
        }
    }

    @Test func ifTheCurrentVaultCannotMoveBackItIsWholeAndTheErrorSaysSo() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let file = try rig.file(kept), folder = try rig.folder(kept)
        let clean = rig.dir.appending(path: "clean.db"), ordered = rig.dir.appending(path: "ordered.db")
        try fm.copyItem(at: file, to: clean)
        try await rig.deliverWipeOrder(to: file)
        try fm.moveItem(at: file, to: ordered)
        try fm.moveItem(at: clean, to: file)
        let live = rig.url
        await rig.phone.setRestoreHooks(RestoreHooks(afterSwap: {
            try FileManager.default.removeItem(at: live)
            try FileManager.default.copyItem(at: ordered, to: live)
            try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
        }))
        defer { try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path) }
        await #expect(throws: VaultError.previousVaultErasedOtherKept) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        #expect(!fm.fileExists(atPath: live.path))

        // The way back the message describes: reopen, create a vault, restore.
        #expect(VaultError.previousVaultErasedOtherKept.errorDescription?.contains("create a new vault") == true)
        let again = try VaultService(pqKeys: rig.pq, url: live, kdfClass: .constrained, deviceKeys: rig.keys)
        _ = try await again.create(password: "a brand new password 42")
        let back = try #require(await again.previousVaults().first { $0.id == kept.id })
        try await again.restorePrevious(back.id, password: newPassword)
        #expect(try await titles(again) == RestoreRig.currentItems)
    }

    @Test func keysStayWhileAnotherKeptVaultHasTheSameId() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let twin = VaultLocation.previousVaultsDirectory(in: rig.dir).appending(path: UUID().uuidString)
        try VaultLocation.prepareDirectory(twin)
        try fm.copyItem(at: try rig.file(kept), to: twin.appending(path: "vault.keyletdb"))
        let keys = try #require(try rig.keys.load(vaultID: rig.keptID)), seeds = try rig.seeds(rig.keptID)
        try await rig.deliverWipeOrder(to: try rig.file(kept))
        await #expect(throws: VaultError.previousVaultErased) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        #expect(await rig.phone.previousVaults().map(\.id.uuidString) == [twin.lastPathComponent])
        #expect(try rig.keys.load(vaultID: rig.keptID) == keys)
        #expect(try rig.seeds(rig.keptID) == seeds)
    }

    /// Joining the kept vault's own vault again gives its id new keys: the older copy is refused while
    /// that vault is in use, and read-only afterwards.
    @Test func afterARejoinTheOlderCopyIsReadOnly() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let old = try await rig.kept()
        let request = try VaultService.makeJoinRequest(pqKeys: rig.pq, kdfClass: .constrained)
        let b = try await rig.office.sponsor(password: oldPassword, joinerRecord: request.record)
        _ = try await rig.phone.replaceByJoining(
            request, welcome: b.welcome, password: oldPassword, export: b.export,
            archive: try await rig.archive(newPassword), archivePassword: exportPassword)
        #expect(try await rig.phone.vaultID() == rig.keptID)
        #expect(await rig.phone.canEdit)
        await #expect(throws: VaultError.previousVaultInUse) {
            try await rig.phone.restorePrevious(old.id, password: oldPassword)
        }
        let mac = try #require(await rig.phone.previousVaults().first { $0.id != old.id })
        try await rig.phone.restorePrevious(mac.id, password: newPassword)
        try await rig.phone.restorePrevious(old.id, password: oldPassword)
        #expect(try await titles(rig.phone) == RestoreRig.keptItems)
        #expect(await !rig.phone.canEdit)
    }

    /// A log on the kept side that something else holds open stops the restore as well.
    @Test func aLogOnTheKeptSideMovesNothing() async throws {
        let rig = try await RestoreRig.make(); defer { rig.clean() }
        let kept = try await rig.kept()
        let held = try KeyletVault.open(path: try rig.file(kept).path)
        try held.setKeyStore(keyStore: try rig.pq.store(vaultID: rig.keptID))
        try held.unlock(password: oldPassword, deviceKeys: try #require(try rig.keys.load(vaultID: rig.keptID)))
        _ = try held.add(input: login("Held open"))
        await #expect(throws: VaultError.restoreFailed) {
            try await rig.phone.restorePrevious(kept.id, password: oldPassword)
        }
        try held.lock()
        try await rig.expectUnharmed(kept)
    }

    @Test func theListIsNewestFirstAndSkipsJunk() async throws {
        let dir = tempDir(), outside = tempDir()
        defer { try? fm.removeItem(at: dir); try? fm.removeItem(at: outside) }
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained)
        #expect(await service.previousVaults().isEmpty)
        let root = VaultLocation.previousVaultsDirectory(in: dir)
        func slot(_ name: String, at base: URL, file: Bool = true, age: TimeInterval = 0) throws -> URL {
            let folder = base.appending(path: name)
            try VaultLocation.prepareDirectory(folder)
            if file { try Data([1]).write(to: folder.appending(path: "vault.keyletdb")) }
            try fm.setAttributes([.creationDate: Date(timeIntervalSinceNow: -age)], ofItemAtPath: folder.path)
            return folder
        }
        let old = UUID(), new = UUID()
        _ = try slot(old.uuidString, at: root, age: 1000)
        _ = try slot(new.uuidString, at: root, age: 10)
        _ = try slot("not-a-uuid", at: root)
        _ = try slot(UUID().uuidString, at: root, file: false)
        let target = try slot("target", at: outside)
        try fm.createSymbolicLink(at: root.appending(path: UUID().uuidString), withDestinationURL: target)
        let linkedFile = try slot(UUID().uuidString, at: root, file: false)
        try fm.createSymbolicLink(
            at: linkedFile.appending(path: "vault.keyletdb"),
            withDestinationURL: target.appending(path: "vault.keyletdb"))
        #expect(await service.previousVaults().map(\.id) == [new, old])
    }
}

private final class Counter: Sendable {
    private let count = Mutex(0)
    func next() -> Int { count.withLock { $0 += 1; return $0 } }
}

extension RestoreRig {
    /// The restored vault is in use (locked), and the one that was in use is kept and restorable.
    fileprivate func expectRestoredInPlace(_ kept: PreviousVault, items: [String]) async throws {
        await phone.setRestoreHooks(RestoreHooks())
        try await phone.unlock(password: oldPassword)
        #expect(try await titles(phone) == items)
        #expect(await phone.canEdit)
        #expect(await phone.previousVaults().map(\.id) == [kept.id])
        try await phone.restorePrevious(kept.id, password: newPassword)
        #expect(try await titles(phone) == Self.currentItems)
    }
}
