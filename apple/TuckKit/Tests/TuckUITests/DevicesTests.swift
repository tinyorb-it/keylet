import Foundation
import Testing
import TuckKit
@testable import TuckUI

@MainActor
@Suite struct DevicesTests {
    private let password = "correct horse battery staple"

    private func makeModel(url: URL, keys: (any DeviceKeyStore)? = nil) throws -> AppModel {
        let service = try keys.map { try VaultService(url: url, kdfClass: .constrained, deviceKeys: $0) }
            ?? VaultService(url: url, kdfClass: .constrained)
        let defaults = TestDefaults.make("tuckui-devices")
        return AppModel(service: service, settings: TuckSettings(defaults: defaults),
                        clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
    }

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "tuckui-devices-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    /// Sponsors a device that never joins.
    @discardableResult
    private func addDevice(_ model: AppModel, name: String) async throws -> Data {
        let request = try VaultService.makeJoinRequest(
            meta: DeviceMeta(name: name, platform: "iPadOS", model: "iPad14,1"))
        _ = try await model.service.sponsor(password: password, joinerRecord: request.record)
        await model.refreshDevices()
        return try #require(model.devices.first { !$0.isThisDevice && $0.name == name }).id
    }

    @Test func devicesFillAfterUnlockAndClearOnLock() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.tuckdb"))
        await model.start()
        await model.createVault(password: password)
        #expect(model.devices.count == 1)
        #expect(model.devices.first?.isThisDevice == true)
        try await addDevice(model, name: "Sam's iPad")
        #expect(model.devices.count == 2)
        model.lock()
        #expect(model.devices.isEmpty)
        try await Task.sleep(for: .milliseconds(200))
        await model.unlock(password: password)
        #expect(model.devices.count == 2)
    }

    @Test func wrongPasswordFailsAndCountsTowardBackoff() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.tuckdb"))
        await model.start()
        await model.createVault(password: password)
        let id = try await addDevice(model, name: "Sam's iPad")
        let ok = await model.removeDevice(id: id, password: "not the password", lost: false)
        #expect(!ok)
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        #expect(model.devices.first { $0.id == id }?.status == .active)
        for _ in 0..<4 { _ = await model.removeDevice(id: id, password: "still wrong", lost: false) }
        #expect(model.lockedOutUntil != nil)
        // While locked out the right password is refused too.
        #expect(await model.removeDevice(id: id, password: password, lost: false) == false)
    }

    @Test(arguments: [false, true])
    func rightPasswordRemovesOrMarksLost(lost: Bool) async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.tuckdb"))
        await model.start()
        await model.createVault(password: password)
        let id = try await addDevice(model, name: "Work MacBook")
        let ok = await model.removeDevice(id: id, password: password, lost: lost)
        #expect(ok)
        #expect(model.errorMessage == nil)
        #expect(model.devices.first { $0.id == id }?.status == (lost ? .lost : .removed))
        #expect(DeviceCopy.summary(model.devices) == "Only this device")
    }

    @Test func readOnlyDeviceCannotRemove() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "v.tuckdb")
        let keys = InMemoryDeviceKeyStore()
        let first = try makeModel(url: url, keys: keys)
        await first.start()
        await first.createVault(password: password)
        let id = try await addDevice(first, name: "Sam's iPad")
        first.lock()
        try await Task.sleep(for: .milliseconds(200))
        keys.removeAll()

        let second = try makeModel(url: url, keys: keys)
        await second.start()
        await second.unlock(password: password)
        #expect(!second.canEdit)
        #expect(await second.removeDevice(id: id, password: password, lost: false) == false)
        #expect(second.devices.first { $0.id == id }?.status == .active)
    }

    @Test func summaryAndWordsForTheList() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.tuckdb"))
        await model.start()
        await model.createVault(password: password)
        #expect(DeviceCopy.summary(model.devices) == "Only this device")
        try await addDevice(model, name: "Sam's iPad")
        // A fresh device has nothing to catch up on until the vault changes.
        #expect(DeviceCopy.summary(model.devices) == "2 of 2 up to date")
        await model.save(LoginInput(title: "A", username: "", password: "x", urls: [], notes: "", totp: nil, favorite: false), id: nil)
        await model.refreshDevices()
        #expect(DeviceCopy.summary(model.devices) == "1 of 2 up to date")
        let other = try #require(model.devices.first { !$0.isThisDevice })
        #expect(DeviceCopy.status(other) == "Waiting to sync")
        #expect(DeviceCopy.accessibilityValue(other) == "iPadOS, Waiting to sync")
        #expect(DeviceCopy.symbol(platform: "iPadOS") == "ipad")
        #expect(DeviceCopy.symbol(platform: "Linux") == "desktopcomputer")
    }
}
