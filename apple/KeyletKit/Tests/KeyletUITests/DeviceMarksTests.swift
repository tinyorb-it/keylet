import Foundation
import SQLite3
import Testing
import KeyletKit
@testable import KeyletUI

/// Holds the vault file's write lock from a second connection, so the core's next save really fails.
private final class WriteLock {
    private var db: OpaquePointer?

    init(_ url: URL) throws {
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK,
            sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK
        else { throw VaultError.storage("busy") }
    }

    func release() {
        guard db != nil else { return }
        sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
        sqlite3_close(db)
        db = nil
    }

    deinit { release() }
}

/// ADR 0003 §9 on a real vault: a join or removal that broke off says so in Devices.
@MainActor
@Suite struct DeviceMarksTests {
    private let password = "correct horse battery staple"

    private struct Vault {
        let model: AppModel
        let url: URL
        func remove() { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
    }

    private func make() async throws -> Vault {
        let url = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-marks-\(UUID().uuidString)", directoryHint: .isDirectory)
            .appending(path: "v.keyletdb")
        let service = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-marks")
        let model = AppModel(service: service, settings: KeyletSettings(defaults: defaults),
                             clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
        await model.start()
        await model.createVault(password: password)
        return Vault(model: model, url: url)
    }

    private func record(_ name: String) throws -> Data {
        try VaultService.makeJoinRequest(
            pqKeys: .memory(), meta: DeviceMeta(name: name, platform: "iPadOS", model: "iPad14,1")).record
    }

    private func add(_ model: AppModel, _ name: String) async throws -> Data {
        guard case .admitted(let a) = await model.admit(joinerRecord: try record(name), password: password, mayAdmit: { true })
        else { throw VaultError.storage("busy") }
        await model.refreshDevices()
        return try #require(a.ids.first)
    }

    private func relock(_ model: AppModel) async throws {
        model.lock()
        try await Task.sleep(for: .milliseconds(200))
        await model.unlock(password: password)
        #expect(model.phase == .unlocked)
    }

    private func mark(_ model: AppModel, _ id: Data) throws -> String? {
        let d = try #require(model.devices.first { $0.id == id })
        return DeviceCopy.mark(d, unfinishedJoin: model.unfinishedJoins.contains(id),
                               unfinishedRemoval: model.unfinishedRemovals.contains(id))
    }

    @Test func aDeviceIsMarkedUntilItFinishesJoining() async throws {
        let v = try await make()
        defer { v.remove() }
        let id = try await add(v.model, "Sam's iPad")
        #expect(try mark(v.model, id) == DeviceCopy.unfinishedJoin)
        try await relock(v.model)
        #expect(try mark(v.model, id) == DeviceCopy.unfinishedJoin, "a lock doesn't forget it")
        v.model.finishedJoining([id])
        #expect(try mark(v.model, id) == nil)
    }

    @Test func removingAnUnfinishedDeviceClearsItsMark() async throws {
        let v = try await make()
        defer { v.remove() }
        let id = try await add(v.model, "Sam's iPad")
        #expect(await v.model.removeDevice(id: id, password: password, lost: false) == .removed)
        #expect(v.model.unfinishedJoins.isEmpty)
        #expect(try mark(v.model, id) == nil)
    }

    /// Cancel pressed while the password was being checked, before the core was asked.
    @Test func aStoppedJoinAddsNobody() async throws {
        let v = try await make()
        defer { v.remove() }
        let outcome = await v.model.admit(joinerRecord: try record("Late"), password: password, mayAdmit: { false })
        guard case .stopped = outcome else { Issue.record("got \(outcome)"); return }
        await v.model.refreshDevices()
        #expect(v.model.devices.count == 1)
        #expect(v.model.unfinishedJoins.isEmpty && !v.model.deviceMayHaveBeenAdded)
        try await relock(v.model)
        #expect(v.model.devices.count == 1)
    }

    /// The bug the roadmap item names: the save fails, the core's list has already changed.
    @Test(arguments: [false, true])
    func aRemovalThatCouldntBeSavedSaysSo(wipe: Bool) async throws {
        let v = try await make()
        defer { v.remove() }
        let model = v.model
        let id = try await add(model, "Sam's iPad")
        model.finishedJoining([id])
        let lock = try WriteLock(v.url)
        let result = wipe
            ? await model.wipeDevices(ids: [id], password: password)
            : await model.removeDevice(id: id, password: password, lost: false)
        lock.release()
        #expect(result == .unfinished)
        #expect(!model.passwordChangeSuggested, "not called done")
        #expect(model.unfinishedRemovals == [id])
        #expect(try mark(model, id) != nil)

        // The vault on disk still has it: after a lock it is active again and says so.
        try await relock(model)
        #expect(model.devices.first { $0.id == id }?.status == .active)
        #expect(try mark(model, id) == DeviceCopy.unfinishedRemovalActive)
        #expect(await model.removeDevice(id: id, password: password, lost: false) == .removed)
        #expect(model.unfinishedRemovals.isEmpty)
        try await relock(model)
        #expect(model.devices.first { $0.id == id }?.status == .removed)
    }

    /// Trying again without locking first must not say "removed" about a removal that isn't saved, nor lose the mark.
    @Test func removingAgainBeforeALockNeverForgetsAnUnsavedRemoval() async throws {
        let v = try await make()
        defer { v.remove() }
        let model = v.model
        let id = try await add(model, "Sam's iPad")
        let lock = try WriteLock(v.url)
        #expect(await model.removeDevice(id: id, password: password, lost: false) == .unfinished)
        lock.release()
        let again = await model.removeDevice(id: id, password: password, lost: false)
        try await relock(model)
        let active = model.devices.first { $0.id == id }?.status == .active
        if again == .removed { #expect(!active) } else { #expect(!active || model.unfinishedRemovals == [id]) }
    }

    /// Before the upgrade one device was removed; after it another was added. Both stay in Devices, with true words.
    @Test func anUpgradedVaultListsDevicesFromBeforeAndAfter() async throws {
        let v = try await make()
        defer { v.remove() }
        let model = v.model
        let early = try await add(model, "Old iPad")
        model.finishedJoining([early])
        #expect(await model.removeDevice(id: early, password: password, lost: true) == .removed)
        #expect(await model.startProtection(reset: false, password: password, confirmed: []) == nil)
        await model.refreshDevices()
        #expect(model.devices.first { $0.id == early }?.status == .lost)

        let late = try await add(model, "New iPad")
        let row = try #require(model.devices.first { $0.id == late })
        #expect(row.name == "New iPad")
        #expect(row.status == .active)
        #expect(DeviceCopy.notes(row, syncOn: true) == [])
        #expect(DeviceCopy.status(row) == "Sync status unknown")
        #expect(DeviceCopy.summary(model.devices) == "2 devices")
        #expect(model.devices.first?.isThisDevice == true)
        #expect(Set(model.devices.map(\.id)).count == 3)
        #expect(try mark(model, late) == DeviceCopy.unfinishedJoin)

        // A removal that can't be saved is marked here too, and goes through the second time.
        let lock = try WriteLock(v.url)
        #expect(await model.removeDevice(id: late, password: password, lost: false) != .removed)
        lock.release()
        #expect(model.unfinishedRemovals == [late])
        #expect(try mark(model, late) == DeviceCopy.unfinishedRemovalGone)
        try await relock(model)
        #expect(try mark(model, late) == DeviceCopy.unfinishedRemovalActive)
        #expect(await model.removeDevice(id: late, password: password, lost: false) == .removed)
        #expect(try mark(model, late) == nil)
        #expect(model.devices.first { $0.id == late }?.status == .removed)
        #expect(model.devices.first { $0.id == early }?.status == .lost)
    }

    /// The vault is locked while the core is still adding or removing: the mark is kept, nothing shows on the lock screen.
    @Test(arguments: [false, true])
    func aLockDuringAChangeKeepsTheMarkAndShowsNothing(removing: Bool) async throws {
        let v = try await make()
        defer { v.remove() }
        let model = v.model
        let word = password
        let joined = try await add(model, "Sam's iPad")
        model.finishedJoining([joined])
        let joiner = try record("Second iPad")
        let hold = try WriteLock(v.url)  // the save fails after the core's wait, so the lock comes first
        let work = Task { () -> Bool in  // whether the change broke off after it began
            if removing {
                return await model.removeDevice(id: joined, password: word, lost: false) == .unfinished
            }
            if case .maybeAdded = await model.admit(joinerRecord: joiner, password: word, mayAdmit: { true }) {
                return true
            }
            return false
        }
        try await Task.sleep(for: .milliseconds(20))
        model.lock()
        let brokeOff = await work.value
        hold.release()
        // Either the lock won and nothing was asked of the core, or the change began and is remembered.
        let marked = removing
            ? model.unfinishedRemovals == [joined]
            : !model.unfinishedJoins.isEmpty || model.deviceMayHaveBeenAdded
        #expect(marked == brokeOff)
        #expect(model.phase == .locked)
        #expect(model.errorMessage == nil)
        #expect(model.devices.isEmpty)
        await model.unlock(password: password)
        #expect(model.phase == .unlocked)
        await model.refreshDevices()
        #expect(model.devices.first { $0.id == joined }?.status == .active)
        #expect(model.unfinishedRemovals == (removing && brokeOff ? [joined] : []), "kept through the lock")
        #expect(!model.unfinishedJoins.contains(joined))
    }

    @Test func aWrongPasswordLeavesNoMark() async throws {
        let v = try await make()
        defer { v.remove() }
        let id = try await add(v.model, "Sam's iPad")
        v.model.finishedJoining([id])
        #expect(await v.model.removeDevice(id: id, password: "nope", lost: false) == .refused)
        #expect(v.model.errorMessage == VaultError.wrongPassword.errorDescription, "kept through the refresh")
        #expect(try mark(v.model, id) == nil)
    }

    @Test func aJoinThatCouldntBeSavedIsMarkedOrSaysMaybe() async throws {
        let v = try await make()
        defer { v.remove() }
        let model = v.model
        let lock = try WriteLock(v.url)
        let outcome = await model.admit(joinerRecord: try record("Sam's iPad"), password: password, mayAdmit: { true })
        lock.release()
        guard case .maybeAdded(let marked) = outcome else { Issue.record("got \(outcome)"); return }
        #expect(marked ? !model.unfinishedJoins.isEmpty : model.deviceMayHaveBeenAdded)
        // Unlocking shows what was saved; a mark never points at a device that isn't there.
        try await relock(model)
        let active = Set(model.devices.filter { $0.status == .active }.map(\.id))
        #expect(model.unfinishedJoins.isSubset(of: active))
    }

    @Test func theRowSaysTheMarkFirstAndOnlyWhereItIsTrue() {
        func d(_ s: DeviceStatus) -> DeviceSummary {
            DeviceSummary(id: Data([1]), isThisDevice: false, status: s, name: "A", platform: "iOS", clockDrift: false, upToDate: true)
        }
        #expect(DeviceCopy.mark(d(.active), unfinishedJoin: false, unfinishedRemoval: false) == nil)
        #expect(DeviceCopy.mark(d(.removed), unfinishedJoin: true, unfinishedRemoval: false) == nil)
        #expect(DeviceCopy.mark(d(.active), unfinishedJoin: true, unfinishedRemoval: true) == DeviceCopy.unfinishedRemovalActive)
        #expect(DeviceCopy.mark(d(.lost), unfinishedJoin: true, unfinishedRemoval: true) == DeviceCopy.unfinishedRemovalGone)
        #expect(DeviceCopy.accessibilityValue(d(.active), mark: DeviceCopy.unfinishedJoin).contains(DeviceCopy.unfinishedJoin))
    }
}
