import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct DevicesTests {
    private let password = "correct horse battery staple"

    private func makeModel(url: URL, keys: (any DeviceKeyStore)? = nil) throws -> AppModel {
        let service = try keys.map { try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained, deviceKeys: $0) }
            ?? VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-devices")
        return AppModel(service: service, settings: KeyletSettings(defaults: defaults),
                        clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
    }

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keyletui-devices-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    /// Sponsors a device that never joins.
    @discardableResult
    private func addDevice(_ model: AppModel, name: String) async throws -> Data {
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(),
            meta: DeviceMeta(name: name, platform: "iPadOS", model: "iPad14,1"))
        _ = try await model.service.sponsor(password: password, joinerRecord: request.record)
        await model.refreshDevices()
        return try #require(model.devices.first { !$0.isThisDevice && $0.name == name }).id
    }

    @Test func devicesFillAfterUnlockAndClearOnLock() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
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

    /// The "Add a device" button's action is `model.beginAddDevice`: it must switch the step on, and a lock must clear it.
    @Test func addDeviceActionShowsItsStepAndLockClearsIt() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
        await model.start()
        model.beginAddDevice()
        #expect(!model.addDeviceRequested, "nothing to add to before a vault is unlocked")
        await model.createVault(password: password)
        #expect(!model.addDeviceRequested)
        model.beginAddDevice()
        #expect(model.addDeviceRequested)
        model.endAddDevice()
        #expect(!model.addDeviceRequested)
        model.beginAddDevice()
        model.lock()
        #expect(!model.addDeviceRequested)
        #expect(!DeviceCopy.addDeviceBody.isEmpty && !DeviceCopy.addDeviceSteps.isEmpty)
    }

    @Test func wrongPasswordFailsAndCountsTowardBackoff() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
        await model.start()
        await model.createVault(password: password)
        let id = try await addDevice(model, name: "Sam's iPad")
        let ok = await model.removeDevice(id: id, password: "not the password", lost: false)
        #expect(ok == .refused)
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        #expect(model.devices.first { $0.id == id }?.status == .active)
        for _ in 0..<4 { _ = await model.removeDevice(id: id, password: "still wrong", lost: false) }
        #expect(model.lockedOutUntil != nil)
        // While locked out the right password is refused too.
        #expect(await model.removeDevice(id: id, password: password, lost: false) == .refused)
    }

    @Test(arguments: [false, true])
    func rightPasswordRemovesOrMarksLost(lost: Bool) async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
        await model.start()
        await model.createVault(password: password)
        let id = try await addDevice(model, name: "Work MacBook")
        let ok = await model.removeDevice(id: id, password: password, lost: lost)
        #expect(ok == .removed)
        #expect(model.errorMessage == nil)
        #expect(model.devices.first { $0.id == id }?.status == (lost ? .lost : .removed))
        #expect(DeviceCopy.summary(model.devices) == "Only this device")
    }

    @Test func readOnlyDeviceCannotRemove() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "v.keyletdb")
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
        #expect(await second.removeDevice(id: id, password: password, lost: false) == .refused)
        #expect(second.devices.first { $0.id == id }?.status == .active)
    }

    @Test func summaryAndWordsForTheList() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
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

@MainActor
@Suite struct ConstellationTests {
    private func dev(_ b: UInt8, name: String, this: Bool = false, synced: Bool = false,
                     drift: Bool = false, status: DeviceStatus = .active) -> DeviceSummary {
        DeviceSummary(id: Data(repeating: b, count: 16), isThisDevice: this, status: status, name: name,
                      platform: "iOS", clockDrift: drift, upToDate: synced)
    }

    @Test func states() {
        #expect(DeviceCopy.state(dev(1, name: "A", this: true)) == .upToDate)
        #expect(DeviceCopy.state(dev(2, name: "B", synced: true)) == .upToDate)
        #expect(DeviceCopy.state(dev(3, name: "C")) == .waiting)
        #expect(DeviceCopy.state(dev(4, name: "D", synced: true, drift: true)) == .warning)
        #expect(DeviceCopy.stateWords(dev(2, name: "B", synced: true)) == "up to date")
        #expect(DeviceCopy.stateWords(dev(3, name: "C")) == "waiting to sync")
        #expect(DeviceCopy.stateWords(dev(4, name: "D", drift: true)) == "needs attention: its clock looks wrong")
        #expect((0..<6).contains(DeviceCopy.hueIndex(dev(9, name: "E"))))
    }

    @Test func huesAreDistinctUntilTheyRunOut() {
        let eight = (1...6).map { dev(UInt8($0), name: "D\($0)") }
        let hues = DeviceCopy.hueIndices(eight)
        #expect(Set(hues.values).count == 6)
        // Removed devices take no hue; order of the input doesn't matter.
        let mixed = [dev(20, name: "Gone", status: .removed)] + eight.reversed()
        #expect(DeviceCopy.hueIndices(mixed) == hues)
        let seven = eight + [dev(9, name: "D9")]
        let sevenHues = DeviceCopy.hueIndices(seven)
        #expect(sevenHues.count == 7 && Set(sevenHues.values).count == 6)
    }

    @Test func valueWords() {
        let me = dev(1, name: "Me", this: true)
        #expect(DeviceCopy.constellationValue(this: me, others: []) == "Me, this device. No other devices yet.")
        let two = [dev(2, name: "Sam's iPad"), dev(3, name: "Work", synced: true)]
        #expect(DeviceCopy.constellationValue(this: me, others: two)
            == "Me, this device, in the middle. Around it: Sam's iPad, waiting to sync; Work, up to date.")
        let warn = [dev(4, name: "Odd", drift: true)]
        #expect(DeviceCopy.constellationValue(this: me, others: warn).contains("Odd, needs attention: its clock looks wrong"))
        let eight = (0..<8).map { dev(UInt8(10 + $0), name: "D\($0)") }
        let v = DeviceCopy.constellationValue(this: me, others: eight)
        #expect(v.hasSuffix("D4, waiting to sync; and 3 more."))
        #expect(!v.contains("D5"))
    }

    @Test func pickKeepsWarningsVisible() {
        let nine: [DeviceSummary] = (0..<9).map { (i: Int) -> DeviceSummary in
            dev(UInt8(30 + i), name: "P\(i)", synced: i % 2 == 0, drift: i == 7)
        }
        let (shown, hidden) = ConstellationLayout.pick(nine)
        #expect(shown.count == 5 && hidden.count == 4)
        #expect(shown.contains { $0.name == "P7" })
        let names: [String] = shown.map { $0.name ?? "" }
        #expect(names == names.sorted())
        let few = Array(nine.prefix(6))
        #expect(ConstellationLayout.pick(few).shown == few && ConstellationLayout.pick(few).hidden.isEmpty)
        // Hidden warning is counted in the spoken overflow.
        let ids = (0..<9).map { dev(UInt8(50 + $0), name: "Q\($0)", synced: true, drift: false) }
        let v = DeviceCopy.constellationValue(this: dev(1, name: "Me", this: true), others: ids)
        #expect(v.hasSuffix("and 4 more."))
        let w = DeviceCopy.constellationValue(this: dev(1, name: "Me", this: true), others: nine)
        #expect(w.contains("P7, needs attention") && w.hasSuffix("and 4 more."))
        let manyWarn = (0..<9).map { dev(UInt8(70 + $0), name: "W\($0)", drift: true) }
        #expect(DeviceCopy.constellationValue(this: dev(1, name: "Me", this: true), others: manyWarn)
            .hasSuffix("and 4 more, 4 needing attention."))
    }

    @Test func slotsAndAngles() {
        #expect(ConstellationLayout.slots(for: 0) == (0, 0))
        #expect(ConstellationLayout.slots(for: 6) == (6, 0))
        #expect(ConstellationLayout.slots(for: 8) == (5, 3))
        #expect(ConstellationLayout.angles(count: 0).isEmpty)
        #expect(ConstellationLayout.angles(count: 1) == [0])
        #expect(ConstellationLayout.angles(count: 2) == [0, .pi])
        let three = ConstellationLayout.angles(count: 3)
        #expect(three.count == 3 && abs(three[0] + .pi / 2) < 1e-9 && abs(three[1] - .pi / 6) < 1e-9)
        #expect(ConstellationLayout.angles(count: 6).count == 6)
    }

    @Test func pointMirrorsInRTL() {
        let size = CGSize(width: 300, height: 200)
        let l = ConstellationLayout.point(angle: 0, in: size, rx: 100, ry: 50, rtl: false)
        let r = ConstellationLayout.point(angle: 0, in: size, rx: 100, ry: 50, rtl: true)
        #expect(abs(l.x - 250) < 1e-6 && abs(r.x - 50) < 1e-6 && abs(l.y - 100) < 1e-6 && l.y == r.y)
    }
}
