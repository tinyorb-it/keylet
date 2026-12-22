import Foundation
import Synchronization
import Testing
@testable import KeyletKit
@testable import KeyletUI

private let currentPassword = "correct horse battery staple"
private let oldPassword = "old staple battery horse"
private let otherPassword = "another kept vault password"

private func login(_ title: String) -> LoginInput {
    LoginInput(title: title, username: "me", password: "pw", urls: [], notes: "", totp: nil, favorite: false)
}

@MainActor private final class Clock {
    var now = Date(timeIntervalSince1970: 1_800_000_000)
}

/// Holds the first request until opened, and ignores cancellation like a request already on the wire.
private final class GatedTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private var isOpen = false

    var calls: Int { lock.withLock { count } }

    func open() {
        let all = lock.withLock {
            isOpen = true
            defer { waiting = [] }
            return waiting
        }
        all.forEach { $0.resume() }
    }

    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        lock.withLock { count += 1 }
        await withCheckedContinuation { c in
            let resume = lock.withLock {
                if isOpen { return true }
                waiting.append(c)
                return false
            }
            if resume { c.resume() }
        }
        return HttpResponseRecord(status: 500, headers: [], body: Data())
    }
}

/// A live vault (with a live name unlike the slots') and one kept vault per password, newest last.
@MainActor private struct Rig {
    let dir: URL
    let service: VaultService
    let model: AppModel
    let clock: Clock
    let transport: GatedTransport

    static func make(kept: [String] = [oldPassword]) async throws -> Rig {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-restore-ui-\(UUID().uuidString)", directoryHint: .isDirectory)
        try VaultLocation.prepareDirectory(dir)
        let pq = PqKeyStores.memory()
        let keys = FileDeviceKeyStore(directory: dir)
        for (index, password) in kept.enumerated() {
            let slot = VaultLocation.previousVaultsDirectory(in: dir).appending(path: UUID().uuidString)
            try VaultLocation.prepareDirectory(slot)
            let old = try VaultService(
                pqKeys: pq, url: slot.appending(path: "vault.keyletdb"), kdfClass: .constrained, deviceKeys: keys)
            _ = try await old.create(password: password)
            _ = try await old.add(login("Old \(index)"))
            await old.lock()
            try await Task.sleep(for: .milliseconds(20))
        }
        let service = try VaultService(
            pqKeys: pq, url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained, deviceKeys: keys)
        _ = try await service.create(password: currentPassword)
        _ = try await service.add(login("Current"))
        await service.lock()
        let clock = Clock(), transport = GatedTransport()
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: TestDefaults.make("restore")),
            clipboard: InMemoryClipboard(), now: { clock.now }, syncTransport: transport,
            syncSettings: SyncSettings(defaults: TestDefaults.make("restore-sync")))
        await model.start()
        await model.unlock(password: currentPassword)
        await model.refreshPreviousVaults()
        return Rig(dir: dir, service: service, model: model, clock: clock, transport: transport)
    }

    /// The kept vaults, oldest first.
    var kept: [UUID] { model.previousVaults.reversed().map(\.id) }
    var titles: [String] { model.items.map(\.title).sorted() }

    func clean() { try? FileManager.default.removeItem(at: dir) }

    func guessWrong(_ id: UUID, times: Int) async {
        for _ in 0..<times {
            #expect(await !model.restorePrevious(id, password: "not the password"))
        }
    }
}

@MainActor
private func wait(_ condition: () -> Bool) async throws {
    for _ in 0..<500 where !condition() { try await Task.sleep(for: .milliseconds(10)) }
    try #require(condition())
}

@MainActor
@Suite struct RestoreVaultModelTests {
    @Test func restoreOpensTheKeptVaultAndBack() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        #expect(rig.titles == ["Current"])
        let session = rig.model.sessionID

        #expect(await rig.model.restorePrevious(rig.kept[0], password: oldPassword))
        #expect(rig.model.phase == .unlocked)
        #expect(await rig.service.isUnlocked)
        #expect(rig.titles == ["Old 0"])
        #expect(rig.model.sessionID != session)
        #expect(rig.model.vaultMoveTitle == RestoreVaultCopy.doneTitle)
        #expect(rig.model.vaultMoveMessage?.contains("kept") == true)
        #expect(rig.model.previousVaults.count == 1)

        #expect(await rig.model.restorePrevious(rig.kept[0], password: currentPassword))
        #expect(rig.model.phase == .unlocked)
        #expect(await rig.service.isUnlocked)
        #expect(rig.titles == ["Current"])
    }

    @Test func wrongPasswordLeavesTheCurrentVaultOpen() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        let session = rig.model.sessionID
        await rig.guessWrong(rig.kept[0], times: 1)
        #expect(rig.model.phase == .unlocked)
        #expect(await rig.service.isUnlocked)
        #expect(rig.titles == ["Current"])
        #expect(rig.model.sessionID == session)
        #expect(rig.model.errorMessage == VaultError.wrongPassword.errorDescription)
    }

    @Test func theFifthGuessStartsADelayThatRefusesEvenTheRightPassword() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        let id = rig.kept[0]
        await rig.guessWrong(id, times: 4)
        #expect(rig.model.remainingLockout(forPrevious: id) == 0)
        await rig.guessWrong(id, times: 1)
        #expect(rig.model.remainingLockout(forPrevious: id) == 5)
        #expect(await !rig.model.restorePrevious(id, password: oldPassword))
        #expect(rig.titles == ["Current"])
        #expect(rig.model.lockedOutUntil == nil)
        #expect(rig.model.remainingLockout() == 0)

        rig.clock.now += 6
        #expect(await rig.model.restorePrevious(id, password: oldPassword))
        #expect(rig.titles == ["Old 0"])
    }

    @Test func theCounterSurvivesLockUnlockAndAnotherVaultsRestore() async throws {
        let rig = try await Rig.make(kept: [oldPassword, otherPassword])
        defer { rig.clean() }
        let guarded = rig.kept[0], other = rig.kept[1]
        await rig.guessWrong(guarded, times: 5)

        rig.model.lock()
        await rig.model.unlock(password: currentPassword)
        await rig.model.refreshPreviousVaults()
        #expect(rig.model.remainingLockout(forPrevious: guarded) == 5)
        #expect(await !rig.model.restorePrevious(guarded, password: oldPassword))

        #expect(await rig.model.restorePrevious(other, password: otherPassword))
        #expect(rig.model.remainingLockout(forPrevious: guarded) == 5)
        #expect(await !rig.model.restorePrevious(guarded, password: oldPassword))
        #expect(rig.titles == ["Old 1"])
    }

    @Test func aLeftoverOrdinaryBackOffDoesNotBlockSuccess() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        for _ in 0..<5 { _ = await rig.model.changePassword(old: "nope", new: "a brand new password 42") }
        #expect(rig.model.remainingLockout() > 0)

        #expect(await rig.model.restorePrevious(rig.kept[0], password: oldPassword))
        #expect(rig.model.phase == .unlocked)
        #expect(rig.titles == ["Old 0"])
        #expect(rig.model.lockedOutUntil == nil)
        #expect(rig.model.remainingLockout() == 0)
    }

    @Test(arguments: [VaultError.restoreFailed, .previousVaultErased])
    func aFailureAfterTheSwapGoesToTheLockScreen(_ failure: VaultError) async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        await rig.service.setRestoreHooks(RestoreHooks(afterSwap: { throw failure }))

        #expect(await !rig.model.restorePrevious(rig.kept[0], password: oldPassword))
        // In particular never `.removed`: the current vault survives.
        #expect(rig.model.phase == .locked)
        #expect(await !rig.service.isUnlocked)
        #expect(rig.model.errorMessage != nil)
        #expect(rig.model.items.isEmpty)
    }

    @Test func aSyncRoundInFlightFinishesBeforeTheRestore() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        let model = rig.model
        model.syncServerOverride = URL(string: "http://localhost:8787")!
        let round = Task { await model.syncNow() }
        try await wait { rig.transport.calls > 0 }

        var finished = false
        let restore = Task {
            let done = await model.restorePrevious(rig.kept[0], password: oldPassword)
            finished = true
            return done
        }
        try await Task.sleep(for: .seconds(1))
        #expect(!finished)
        #expect(rig.titles == ["Current"])

        rig.transport.open()
        #expect(await restore.value)
        await round.value
        #expect(rig.titles == ["Old 0"])
    }

    @Test func lockWhileWaitingForSyncCancelsTheRestore() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        let model = rig.model
        model.syncServerOverride = URL(string: "http://localhost:8787")!
        let round = Task { await model.syncNow() }
        try await wait { rig.transport.calls > 0 }
        let restore = Task { await model.restorePrevious(rig.kept[0], password: oldPassword) }
        try await wait { model.isWorking }

        model.lock()
        rig.transport.open()
        #expect(await !restore.value)
        await round.value
        #expect(model.phase == .locked)
        #expect(await !rig.service.isUnlocked)
    }

    @Test func lockDuringTheSwapLeavesTheRestoredVaultLocked() async throws {
        let rig = try await Rig.make()
        defer { rig.clean() }
        let model = rig.model
        let release = DispatchSemaphore(value: 0)
        let box = Flag()
        await rig.service.setRestoreHooks(RestoreHooks(afterSwap: {
            box.set()
            release.wait()
        }))
        let restore = Task { await model.restorePrevious(rig.kept[0], password: oldPassword) }
        try await wait { box.value }

        model.lock()
        release.signal()
        #expect(await restore.value)
        #expect(model.phase == .locked)
        #expect(await !rig.service.isUnlocked)
        #expect(model.items.isEmpty)

        await model.unlock(password: oldPassword)
        #expect(rig.titles == ["Old 0"])
    }

    /// Found while checking the restore: a lock just as a join finishes left onboarding on screen until a relaunch.
    @Test func aLockWhileAJoinFinishesShowsTheLockScreen() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-join-lock-\(UUID().uuidString)", directoryHint: .isDirectory)
        try VaultLocation.prepareDirectory(dir)
        defer { try? FileManager.default.removeItem(at: dir) }
        let service = try VaultService(
            pqKeys: PqKeyStores.memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained,
            deviceKeys: FileDeviceKeyStore(directory: dir))
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: TestDefaults.make("join-lock")),
            clipboard: InMemoryClipboard(), syncTransport: GatedTransport(),
            syncSettings: SyncSettings(defaults: TestDefaults.make("join-lock-sync")))
        await model.start()
        try #require(model.phase == .noVault)
        _ = try await service.create(password: currentPassword)

        // Both are queued on the main actor, so the lock lands in the join's first await.
        let joined = Task { @MainActor in await model.vaultJoined() }
        let locked = Task { @MainActor in model.lock() }
        await locked.value
        await joined.value
        #expect(model.phase == .locked)
        await model.unlock(password: currentPassword)
        #expect(model.phase == .unlocked)
    }

    @Test func copy() {
        let text = [
            RestoreVaultCopy.entry, RestoreVaultCopy.title, RestoreVaultCopy.explanation,
            RestoreVaultCopy.choose, RestoreVaultCopy.password, RestoreVaultCopy.warning,
            RestoreVaultCopy.proceed, RestoreVaultCopy.working, RestoreVaultCopy.doneTitle,
            RestoreVaultCopy.doneMessage(Date()), RestoreVaultCopy.doneMessage(nil),
        ]
        #expect(text.allSatisfy { !$0.isEmpty && !$0.contains("—") })
        #expect(RestoreVaultCopy.warning.localizedCaseInsensitiveContains("erase"))
        #expect(RestoreVaultCopy.warning.localizedCaseInsensitiveContains("sync"))
        #expect(RestoreVaultCopy.doneMessage(nil).contains("your previous vault"))
    }
}

private final class Flag: Sendable {
    private let state = Mutex(false)
    init() {}
    var value: Bool { state.withLock { $0 } }
    func set() { state.withLock { $0 = true } }
}
