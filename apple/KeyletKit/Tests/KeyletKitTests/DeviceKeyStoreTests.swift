import Foundation
import Testing
@testable import KeyletKit

@Suite struct DeviceKeyStoreTests {
    private let vaultID = String(repeating: "ab12", count: 8)

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keylet-keys-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    private func input() -> LoginInput {
        LoginInput(
            title: "Example", username: "me", password: "s3cret-s3cret", urls: [], notes: "",
            totp: nil, favorite: false)
    }

    @Test func fileStoreRoundTripWithOwnerOnlyPermissions() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = FileDeviceKeyStore(directory: dir)
        let keys = try Data(generateDeviceKeys())
        try store.save(keys, vaultID: vaultID)
        #expect(try store.load(vaultID: vaultID) == keys)
        let file = dir.appending(path: ".keylet-device-\(vaultID).keys")
        let perms = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        #expect(perms == 0o600)
        // Overwrite keeps the permissions.
        let other = try Data(generateDeviceKeys())
        try store.save(other, vaultID: vaultID)
        #expect(try store.load(vaultID: vaultID) == other)
        let perms2 = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        #expect(perms2 == 0o600)
        try store.delete(vaultID: vaultID)
        #expect(try store.load(vaultID: vaultID) == nil)
    }

    @Test func fileStoreReturnsNilWhenMissing() throws {
        let dir = tempDir()
        #expect(try FileDeviceKeyStore(directory: dir).load(vaultID: vaultID) == nil)
    }

    @Test func fileStoreRejectsBadVaultIDs() throws {
        let store = FileDeviceKeyStore(directory: tempDir())
        for bad in ["", "abc", "../../etc/passwd", String(repeating: "A", count: 32),
                    String(repeating: "g", count: 32), String(repeating: "a", count: 31),
                    String(repeating: "a", count: 33)] {
            #expect(throws: DeviceKeyStoreError.invalidVaultID) { try store.load(vaultID: bad) }
            #expect(throws: DeviceKeyStoreError.invalidVaultID) {
                try store.save(Data(count: 96), vaultID: bad)
            }
            #expect(throws: DeviceKeyStoreError.invalidVaultID) { try store.delete(vaultID: bad) }
        }
    }

    @Test func fileStoreRejectsWrongSizedFile() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data(count: 95).write(to: dir.appending(path: ".keylet-device-\(vaultID).keys"))
        let store = FileDeviceKeyStore(directory: dir)
        #expect(throws: DeviceKeyStoreError.invalidKeyData) { try store.load(vaultID: vaultID) }
        #expect(throws: DeviceKeyStoreError.invalidKeyData) {
            try store.save(Data(count: 10), vaultID: vaultID)
        }
    }

    @Test func serviceCreateSavesKeysNextToVaultAndSecondServiceCanEdit() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "vault.keyletdb")
        let first = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained)
        _ = try await first.create(password: "correct horse")
        #expect(await first.canEdit)
        let keyFiles = try FileManager.default.contentsOfDirectory(atPath: dir.path)
            .filter { $0.hasPrefix(".keylet-device-") && $0.hasSuffix(".keys") }
        #expect(keyFiles.count == 1)

        let second = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained)
        try await second.unlock(password: "correct horse")
        #expect(await second.canEdit)
        _ = try await second.add(input())
    }

    @Test func createStoresKeysUnderTheVaultsOwnId() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "vault.keyletdb")
        let store = InMemoryDeviceKeyStore()
        let service = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained, deviceKeys: store)
        _ = try await service.create(password: "correct horse")
        let id = try KeyletVault.open(path: url.path).vaultId()
        #expect(try store.load(vaultID: id)?.count == 96)
        #expect(await service.canEdit)
    }

    @Test func lostKeysOpenReadOnly() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "vault.keyletdb")
        let store = InMemoryDeviceKeyStore()
        let first = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained, deviceKeys: store)
        _ = try await first.create(password: "correct horse")
        try await first.add(input())
        store.removeAll()

        let second = try VaultService(pqKeys: .memory(), url: url, kdfClass: .constrained, deviceKeys: store)
        try await second.unlock(password: "correct horse")
        #expect(await !second.canEdit)
        #expect(try await second.items().count == 1)
        await #expect(throws: VaultError.readOnly) { try await second.add(input()) }
    }

    private struct FailingStore: DeviceKeyStore {
        struct Failure: Error {}
        func load(vaultID: String) throws -> Data? { nil }
        func save(_ keys: Data, vaultID: String) throws { throw Failure() }
        func delete(vaultID: String) throws {}
    }

    @Test func createLeavesNoVaultWhenKeysCannotBeSaved() async throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let service = try VaultService(pqKeys: .memory(),
            url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained,
            deviceKeys: FailingStore())
        await #expect(throws: VaultError.self) { try await service.create(password: "correct horse") }
        #expect(await !service.vaultExists)
        #expect(await !service.isUnlocked)
        let left = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        #expect(left.filter { $0.hasPrefix("vault.keyletdb") }.isEmpty)
    }
}
