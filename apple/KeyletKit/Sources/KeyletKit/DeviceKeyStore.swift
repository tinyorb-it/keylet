import Foundation

/// Where a device keeps its 96-byte device-key secret, one entry per vault.
///
/// The keys are made by the core (`generateDeviceKeys()`) and handed back on every create, unlock
/// and recover. They must outlive the vault file's password: see ADR 0003 §1 for why they live in
/// the platform's secure store and what happens (read-only vault, §10) when they are missing.
public protocol DeviceKeyStore: Sendable {
    /// The stored keys for `vaultID` (32 lowercase hex characters), or `nil` if there are none.
    func load(vaultID: String) throws -> Data?
    func save(_ keys: Data, vaultID: String) throws
    func delete(vaultID: String) throws
}

public enum DeviceKeyStoreError: Error, Equatable, Sendable {
    /// The vault id is not 32 lowercase hex characters.
    case invalidVaultID
    /// The stored data is not a 96-byte key blob.
    case invalidKeyData
}

enum DeviceKeys {
    static let byteCount = 96

    static func validate(vaultID: String) throws {
        guard vaultID.utf8.count == 32,
            vaultID.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) })
        else { throw DeviceKeyStoreError.invalidVaultID }
    }
}

/// DEVELOPMENT STOPGAP. Keeps device keys in a plain file, `<directory>/.keylet-device-<vaultID>.keys`,
/// readable only by the owner (0600).
///
/// Why not the keychain yet: there is no Apple team ID, so the legacy login keychain prompts after
/// every ad-hoc rebuild and during `swift test`. Replace this with the keychain store before any
/// build leaves the owner's Mac (ADR 0003 §1).
public struct FileDeviceKeyStore: DeviceKeyStore {
    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    private func fileURL(_ vaultID: String) throws -> URL {
        try DeviceKeys.validate(vaultID: vaultID)
        return directory.appending(path: ".keylet-device-\(vaultID).keys", directoryHint: .notDirectory)
    }

    public func load(vaultID: String) throws -> Data? {
        let url = try fileURL(vaultID)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let data = try Data(contentsOf: url)
        guard data.count == DeviceKeys.byteCount else { throw DeviceKeyStoreError.invalidKeyData }
        return data
    }

    public func save(_ keys: Data, vaultID: String) throws {
        let url = try fileURL(vaultID)
        guard keys.count == DeviceKeys.byteCount else { throw DeviceKeyStoreError.invalidKeyData }
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        // Create the temp file with 0600 from the start, then rename it into place.
        let temp = directory.appending(path: ".keylet-device-\(UUID().uuidString).tmp", directoryHint: .notDirectory)
        guard fm.createFile(atPath: temp.path, contents: keys, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            if fm.fileExists(atPath: url.path) {
                _ = try fm.replaceItemAt(url, withItemAt: temp)
            } else {
                try fm.moveItem(at: temp, to: url)
            }
        } catch {
            try? fm.removeItem(at: temp)
            throw error
        }
    }

    public func delete(vaultID: String) throws {
        let url = try fileURL(vaultID)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }
}

/// Keeps device keys in memory only. For tests and previews.
public final class InMemoryDeviceKeyStore: DeviceKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: Data] = [:]

    public init() {}

    public func load(vaultID: String) throws -> Data? {
        try DeviceKeys.validate(vaultID: vaultID)
        return lock.withLock { entries[vaultID] }
    }

    public func save(_ keys: Data, vaultID: String) throws {
        try DeviceKeys.validate(vaultID: vaultID)
        lock.withLock { entries[vaultID] = keys }
    }

    public func delete(vaultID: String) throws {
        try DeviceKeys.validate(vaultID: vaultID)
        lock.withLock { entries[vaultID] = nil }
    }

    /// Forgets every key, as if this device had lost them.
    public func removeAll() {
        lock.withLock { entries.removeAll() }
    }
}
