import Foundation
import Testing
@testable import KeyletKit

private let vaultX = String(repeating: "ab", count: 16)
private let vaultY = String(repeating: "cd", count: 16)

private func seed(_ b: UInt8) -> Data { Data(repeating: b, count: 32) }

private func tempDir() -> URL {
    FileManager.default.temporaryDirectory
        .appending(path: "keylet-pq-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
}

@Suite struct KeychainPqKeyStoreTests {
    @Test func roundTripsBothSlotsAndCountsAsReal() throws {
        let store = try PqKeyStores.memory().store(vaultID: vaultX)
        #expect(store.isRealKeystore())
        #expect(try store.load(slot: .mlDsaSeed) == nil)
        try store.store(slot: .mlDsaSeed, secret: seed(1))
        try store.store(slot: .xWingSeed, secret: seed(2))
        #expect(try store.load(slot: .mlDsaSeed) == seed(1))
        #expect(try store.load(slot: .xWingSeed) == seed(2))
    }

    @Test func neverOverwritesAndRejectsBadLengths() throws {
        let store = try PqKeyStores.memory().store(vaultID: vaultX)
        try store.store(slot: .xWingSeed, secret: seed(1))
        #expect(throws: KeyletError.self) { try store.store(slot: .xWingSeed, secret: seed(9)) }
        #expect(try store.load(slot: .xWingSeed) == seed(1))
        #expect(throws: KeyletError.self) { try store.store(slot: .mlDsaSeed, secret: Data(repeating: 1, count: 31)) }
    }

    @Test func aDamagedSlotIsAnError() throws {
        let keychain = InMemorySeedKeychain()
        try keychain.add(
            service: KeychainPqKeyStore.service,
            account: KeychainPqKeyStore.account(.mlDsaSeed, namespace: vaultX), data: Data([1, 2, 3]))
        let store = KeychainPqKeyStore(namespace: vaultX, keychain: keychain)
        #expect(throws: KeyletError.self) { try store.load(slot: .mlDsaSeed) }
    }

    @Test func vaultsAreSeparateAndDeleteRemovesOnlyOne() throws {
        let stores = PqKeyStores.memory()
        let x = try stores.store(vaultID: vaultX), y = try stores.store(vaultID: vaultY)
        try x.store(slot: .mlDsaSeed, secret: seed(1))
        try y.store(slot: .mlDsaSeed, secret: seed(2))
        try stores.delete(vaultID: vaultX)
        #expect(try x.load(slot: .mlDsaSeed) == nil)
        #expect(try y.load(slot: .mlDsaSeed) == seed(2))
        #expect(throws: DeviceKeyStoreError.invalidVaultID) { try stores.store(vaultID: "nope") }
    }

    @Test func wipeExecutorDeletesBothSeeds() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let stores = PqKeyStores.memory()
        let keys = InMemoryDeviceKeyStore()
        try keys.save(Data(repeating: 1, count: 96), vaultID: vaultX)
        let x = try stores.store(vaultID: vaultX)
        try x.store(slot: .mlDsaSeed, secret: seed(1))
        try x.store(slot: .xWingSeed, secret: seed(2))
        try stores.store(vaultID: vaultY).store(slot: .mlDsaSeed, secret: seed(3))
        try LocalWipeExecutor(deviceKeys: keys, pqKeys: stores, directory: dir).wipe(vaultId: vaultX, vaultPath: "")
        #expect(try x.load(slot: .mlDsaSeed) == nil)
        #expect(try x.load(slot: .xWingSeed) == nil)
        #expect(try stores.store(vaultID: vaultY).load(slot: .mlDsaSeed) == seed(3))
    }

    @Test func adoptMovesPendingSeedsUnderTheVaultID() throws {
        let keychain = InMemorySeedKeychain()
        let stores = PqKeyStores(keychain: keychain)
        let pending = stores.pendingJoinStore()
        try pending.store(slot: .mlDsaSeed, secret: seed(1))
        try pending.store(slot: .xWingSeed, secret: seed(2))
        let target = try stores.adopt(pending, vaultID: vaultX)
        #expect(try target.load(slot: .mlDsaSeed) == seed(1))
        #expect(try target.load(slot: .xWingSeed) == seed(2))
        #expect(try pending.load(slot: .mlDsaSeed) == nil)
        #expect(keychain.count == 2)
    }

    /// Joining and upgrading look for a seed before they make one. Without the keychain entitlement
    /// that read says "not found", which must not settle on a keychain that refuses writes.
    @Test func systemKeychainKeepsASeedAfterReadingFirst() throws {
        let namespace = "test-" + UUID().uuidString.lowercased()
        let store = KeychainPqKeyStore(namespace: namespace, keychain: SystemSeedKeychain())
        defer { try? store.deleteAll() }
        #expect(try store.load(slot: .mlDsaSeed) == nil)
        try store.store(slot: .mlDsaSeed, secret: seed(7))
        #expect(try store.load(slot: .mlDsaSeed) == seed(7))
        // A fresh launch, whose first call is a read, finds the seed.
        let relaunched = KeychainPqKeyStore(namespace: namespace, keychain: SystemSeedKeychain())
        #expect(try relaunched.load(slot: .mlDsaSeed) == seed(7))
    }

    /// The real Keychain (the login keychain under `swift test`, which has no keychain entitlement).
    @Test func systemKeychainRoundTripAndDelete() throws {
        let store = KeychainPqKeyStore(namespace: "test-" + UUID().uuidString.lowercased())
        defer { try? store.deleteAll() }
        try store.store(slot: .mlDsaSeed, secret: seed(7))
        try store.store(slot: .xWingSeed, secret: seed(8))
        #expect(try store.load(slot: .mlDsaSeed) == seed(7))
        #expect(throws: KeyletError.self) { try store.store(slot: .mlDsaSeed, secret: seed(9)) }
        try store.deleteAll()
        #expect(try store.load(slot: .mlDsaSeed) == nil)
        #expect(try store.load(slot: .xWingSeed) == nil)
    }
}

/// The upgrade through `VaultService`, with seeds in memory.
@Suite(.serialized) struct VaultProtectionServiceTests {
    @Test func upgradeMakesSeedsAndAChainKit() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let keychain = InMemorySeedKeychain()
        let service = try VaultService(
            pqKeys: PqKeyStores(keychain: keychain), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await service.create(password: "pw-one")
        let before = try await service.protectionStatus()
        #expect(before.phase == .notStarted)
        #expect(before.upgradeAvailable)
        #expect(before.hasDeviceKeys)
        #expect(keychain.count == 2)

        let preview = try await service.protectionPreview(reset: false)
        #expect(preview.blocked == nil)
        #expect(preview.invitees.isEmpty)
        try await service.startProtection(reset: false, password: "pw-one", confirmed: preview.invitees)

        let after = try await service.protectionStatus()
        #expect(after.phase == .upgraded)
        #expect(after.needsNewRecoveryKit)
        #expect(try await service.protectionPreview(reset: false).blocked == .alreadyUpgraded)
        #expect(try await service.chainDevices().contains { $0.isThisDevice && $0.joined })

        let kit = try await service.beginChainRecoveryKit()
        #expect(!kit.isEmpty)
        try await service.commitChainRecoveryKit(password: "pw-one")
        #expect(try await service.protectionStatus().needsNewRecoveryKit == false)
    }

    @Test func aStaleListIsRefusedWithASentence() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await service.create(password: "pw-one")
        await #expect(throws: VaultError.refused("The device list changed. Review it again before upgrading.")) {
            try await service.startProtection(reset: false, password: "pw-one", confirmed: [Data(repeating: 7, count: 16)])
        }
    }

    @Test func aJoinerOnAnUpgradedVaultKeepsItsSeedsUnderTheVaultID() async throws {
        let dirA = tempDir(), dirB = tempDir()
        defer { for d in [dirA, dirB] { try? FileManager.default.removeItem(at: d) } }
        let a = try VaultService(pqKeys: .memory(), url: dirA.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await a.create(password: "pw-one")
        try await a.startProtection(reset: false, password: "pw-one", confirmed: [])

        let keychainB = InMemorySeedKeychain()
        let storesB = PqKeyStores(keychain: keychainB)
        let b = try VaultService(pqKeys: storesB, url: dirB.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let req = try VaultService.makeJoinRequest(
            pqKeys: storesB, kdfClass: .constrained, meta: DeviceMeta(name: "iPad", platform: "iPadOS", model: "iPad"))
        #expect(keychainB.count == 2)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)

        let id = try await b.vaultID()
        #expect(try storesB.store(vaultID: id).load(slot: .xWingSeed) != nil)
        #expect(keychainB.count == 2)
        #expect(try await b.protectionStatus().phase == .upgraded)
        #expect(try await a.chainDevices().contains { $0.name == "iPad" })

        // Relock and reopen from disk: the seeds under the vault id open it.
        await b.lock()
        try await b.unlock(password: "pw-one")
        #expect(try await b.protectionStatus().hasDeviceKeys)
    }

    /// ADR 0013 build note 1.6d: "Reset vault keys" makes a new list without names; the device
    /// list still shows the name the earlier list held.
    @Test func aDeviceKeepsItsNameAfterAKeyReset() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let a = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await a.create(password: "pw-one")
        try await a.startProtection(reset: false, password: "pw-one", confirmed: [])
        let req = try VaultService.makeJoinRequest(
            pqKeys: .memory(), kdfClass: .constrained, meta: DeviceMeta(name: "iPad", platform: "iPadOS", model: "iPad"))
        _ = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        let iPad = try #require(try await a.chainDevices().first { $0.name == "iPad" })

        let preview = try await a.protectionPreview(reset: true)
        #expect(preview.blocked == nil)
        try await a.startProtection(reset: true, password: "pw-one", confirmed: preview.invitees)

        let after = try #require(try await a.chainDevices().first { $0.id == iPad.id })
        #expect(!after.joined) // invited to the new list, so this is not the old one
        #expect(after.name == "iPad")
    }

    /// ADR 0013 build note 3e-4: the seeds move under the vault id before the join, replacing
    /// leftovers of an earlier membership, so the joined vault signs with the keys its record named.
    @Test func aJoinerMovesItsSeedsBeforeJoiningAndReplacesLeftovers() async throws {
        let dirA = tempDir(), dirB = tempDir()
        defer { for d in [dirA, dirB] { try? FileManager.default.removeItem(at: d) } }
        let a = try VaultService(pqKeys: .memory(), url: dirA.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await a.create(password: "pw-one")
        try await a.startProtection(reset: false, password: "pw-one", confirmed: [])
        let id = try await a.vaultID()

        let keychainB = InMemorySeedKeychain()
        let storesB = PqKeyStores(keychain: keychainB)
        // Leftover seeds of an earlier membership under this vault id.
        let stale = try storesB.store(vaultID: id)
        try stale.store(slot: .mlDsaSeed, secret: Data(repeating: 9, count: 32))
        try stale.store(slot: .xWingSeed, secret: Data(repeating: 8, count: 32))
        let b = try VaultService(pqKeys: storesB, url: dirB.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let req = try VaultService.makeJoinRequest(
            pqKeys: storesB, kdfClass: .constrained, meta: DeviceMeta(name: "iPad", platform: "iPadOS", model: "iPad"))
        let fresh = try req.pqStore.load(slot: .mlDsaSeed)
        let bundle = try await a.sponsor(password: "pw-one", joinerRecord: req.record)
        try await b.join(req, welcome: bundle.welcome, password: "pw-one", export: bundle.export)
        #expect(try storesB.store(vaultID: id).load(slot: .mlDsaSeed) == fresh)
        #expect(keychainB.count == 2, "no pending seeds are left")
        #expect(try await b.protectionStatus().phase == .upgraded)
        await b.lock()
        try await b.unlock(password: "pw-one")
        #expect(try await b.protectionStatus().hasDeviceKeys)
    }
}
