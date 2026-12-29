import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

/// The main window's Devices page and the model side of "Add a device": the master-password check that
/// admits a device, the list afterwards, "last seen", and the Recovery Kit words. No network is opened.
@MainActor
@Suite struct DevicesPageTests {
    private let password = "correct horse battery staple"

    private func makeModel(url: URL, defaults: UserDefaults = TestDefaults.make("keyletui-devpage")) throws -> AppModel {
        let service = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained)
        return AppModel(service: service, settings: KeyletSettings(defaults: defaults),
                        clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
    }

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keyletui-devpage-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    private func newModel() async throws -> (AppModel, URL) {
        let dir = tempDir()
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
        await model.start()
        await model.createVault(password: password)
        return (model, dir)
    }

    // MARK: Admitting a device

    private func refused(_ outcome: AdmitOutcome) -> Bool {
        if case .refused = outcome { true } else { false }
    }

    @Test func aWrongPasswordAdmitsNobodyAndCountsTowardTheBackoff() async throws {
        let (model, dir) = try await newModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(), meta: DeviceMeta(name: "New iPad", platform: "iPadOS", model: "iPad14,1"))
        #expect(refused(await model.admit(joinerRecord: request.record, password: "not it", mayAdmit: { true })))
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        #expect(model.devices.count == 1)
        for _ in 0..<4 { _ = await model.admit(joinerRecord: request.record, password: "still not", mayAdmit: { true }) }
        #expect(model.lockedOutUntil != nil)
        // While locked out the right password is refused too.
        #expect(refused(await model.admit(joinerRecord: request.record, password: password, mayAdmit: { true })))
    }

    @Test func theRightPasswordAdmitsTheDeviceAndThePairedRefreshShowsIt() async throws {
        let (model, dir) = try await newModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(), meta: DeviceMeta(name: "New iPad", platform: "iPadOS", model: "iPad14,1"))
        guard case .admitted(let bundle) = await model.admit(
            joinerRecord: request.record, password: password, mayAdmit: { true })
        else { Issue.record("not admitted"); return }
        #expect(!bundle.welcome.isEmpty && !bundle.export.isEmpty)
        #expect(model.errorMessage == nil)
        await model.didPair()
        #expect(model.devices.count == 2)
        #expect(model.devices.contains { $0.name == "New iPad" && $0.status == .active })
    }

    @Test func addDeviceFlowOpensOnlyWhenUnlockedAndLockClosesIt() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = try makeModel(url: dir.appending(path: "v.keyletdb"))
        await model.start()
        model.beginAddDevice()
        #expect(model.addDevice == nil)
        await model.createVault(password: password)
        model.beginAddDevice()
        let flow = try #require(model.addDevice)
        model.beginAddDevice()
        #expect(model.addDevice === flow, "pressing it twice keeps the same flow")
        #expect(model.addDeviceRequested)
        model.endAddDevice()
        #expect(model.addDevice == nil && flow.step == .cancelled)
        model.beginAddDevice()
        model.devicesPageRequested = true
        model.lock()
        #expect(model.addDevice == nil && !model.devicesPageRequested)
    }

    @Test func aStartedFlowOnARealVaultFailsCleanlyWhenTheVaultIsLocked() async throws {
        let (model, dir) = try await newModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        model.lock()
        try await Task.sleep(for: .milliseconds(100))
        await #expect(throws: VaultError.locked) { _ = try await model.startSponsorPairing() }
    }

    // MARK: Last seen

    @Test func lastSeenWords() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let me = DeviceSummary(id: Data(repeating: 1, count: 16), isThisDevice: true, name: "Me")
        let other = DeviceSummary(id: Data(repeating: 2, count: 16), name: "iPad", upToDate: true)
        let gone = DeviceSummary(id: Data(repeating: 3, count: 16), status: .removed, name: "Old")
        let us = Locale(identifier: "en_US")
        #expect(DeviceCopy.lastSeen(me, seen: now, now: now, locale: us) == nil)
        #expect(DeviceCopy.lastSeen(gone, seen: now, now: now, locale: us) == nil)
        #expect(DeviceCopy.lastSeen(other, seen: nil, now: now, locale: us) == "Not seen yet")
        let unknown = DeviceSummary(id: Data(repeating: 4, count: 16), name: "iPad", syncKnown: false)
        #expect(DeviceCopy.lastSeen(unknown, seen: nil, now: now, locale: us) == nil)
        #expect(DeviceCopy.lastSeen(other, seen: now.addingTimeInterval(-20), now: now, locale: us) == "Last seen just now")
        #expect(DeviceCopy.lastSeen(other, seen: now.addingTimeInterval(-300), now: now, locale: us) == "Last seen 5 minutes ago")
        #expect(DeviceCopy.lastSeen(other, seen: now.addingTimeInterval(-7200), now: now, locale: us) == "Last seen 2 hours ago")
        #expect(DeviceCopy.accessibilityValue(other, seen: "Last seen 5 minutes ago") == "Device, Up to date, Last seen 5 minutes ago")
    }

    @Test func aDeviceSeenUpToDateKeepsItsTimeWhileItFallsBehind() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let defaults = TestDefaults.make("keyletui-devseen")
        var clock = Date(timeIntervalSince1970: 1_800_000_000)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults), clipboard: InMemoryClipboard(),
            now: { clock }, syncSettings: SyncSettings(defaults: defaults))
        await model.start()
        await model.createVault(password: password)
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(), meta: DeviceMeta(name: "iPad", platform: "iPadOS", model: "iPad14,1"))
        _ = try await service.sponsor(password: password, joinerRecord: request.record)
        await model.refreshDevices()
        let other = try #require(model.devices.first { !$0.isThisDevice })
        // A fresh device has nothing to catch up on, so it counts as up to date and is seen now.
        #expect(other.upToDate)
        #expect(model.devicesLastSeen[other.id] == clock)
        #expect(model.settings.deviceLastSeen[other.id] == clock, "kept across launches")

        // The vault changes; the device hasn't acknowledged it, so its time stays where it was.
        clock = clock.addingTimeInterval(600)
        await model.save(LoginInput(title: "A", username: "", password: "x", urls: [], notes: "", totp: nil, favorite: false), id: nil)
        await model.refreshDevices()
        let behind = try #require(model.devices.first { !$0.isThisDevice })
        #expect(!behind.upToDate)
        #expect(model.devicesLastSeen[behind.id] == Date(timeIntervalSince1970: 1_800_000_000))
        model.lock()
        #expect(model.devicesLastSeen.isEmpty)
    }

    // MARK: Recovery Kit panel

    @Test func recoveryKitWordsSayWhatRotatingDoesAndWhyThereIsNoShowAgain() {
        #expect(RecoveryKitCopy.rotates == "Making a new Recovery Kit gives you a new set of codes, and the old kit stops working.")
        #expect(RecoveryKitCopy.noCopy.contains("never keeps a copy"))
    }

    @Test func addDeviceWordsSpeakTheCodeOneWordAtATime() {
        #expect(AddDeviceCopy.spoken("acid acorn acre acts afar affix") == "acid, acorn, acre, acts, afar, affix")
        #expect(AddDeviceCopy.peerLine(nil) == "A new device wants to join")
        #expect(AddDeviceCopy.peerLine("Windows") == "A new Windows device wants to join")
    }
}
