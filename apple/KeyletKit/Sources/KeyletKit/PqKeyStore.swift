import Foundation
import Security
import Synchronization

// ADR 0013 C10: this device's two post-quantum seeds (ξ for ML-DSA-65 and the q-chain X-Wing
// seed), one pair per vault, in the platform keystore. The core makes them only in a store that
// says it is a real keystore, and never asks to overwrite one.

/// The few Keychain calls the seed store needs, so tests can run on a stand-in.
public protocol SeedKeychain: Sendable {
    /// The item's bytes, or nil if there is none.
    func read(service: String, account: String) throws -> Data?
    /// Adds a new item. Throws `SeedKeychainError.duplicate` if one exists (never overwrites).
    func add(service: String, account: String, data: Data) throws
    /// Deletes the item. A missing item is fine.
    func delete(service: String, account: String) throws
}

public enum SeedKeychainError: Error, Equatable, Sendable {
    case duplicate
    case status(OSStatus)
}

/// The system Keychain: generic-password items, readable after the first unlock, this device
/// only, never synced to iCloud.
///
/// It uses the data-protection keychain. A Mac build without a team ID has no keychain
/// entitlement for that (`errSecMissingEntitlement`); it then falls back to the login keychain,
/// still device-only and not synced.
public final class SystemSeedKeychain: SeedKeychain {
    public static let shared = SystemSeedKeychain()

    /// nil until the first call finds out which keychain works here.
    private let dataProtection = Mutex<Bool?>(nil)

    public init() {}

    private func base(_ service: String, _ account: String, dataProtection dp: Bool) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        #if os(macOS)
        if dp { q[kSecUseDataProtectionKeychain as String] = true }
        #endif
        return q
    }

    /// Whether the data-protection keychain works here. A read can't tell: without the entitlement
    /// it answers "not found" like an empty keychain, and only writes and deletes are refused. So
    /// this deletes an item that can't exist, once, and remembers a clear answer.
    private func usesDataProtection() -> Bool {
        #if os(macOS)
        dataProtection.withLock { known in
            if let known { return known }
            let probe = base("app.keylet.keychain-probe", UUID().uuidString, dataProtection: true)
            switch SecItemDelete(probe as CFDictionary) {
            case errSecMissingEntitlement:
                known = false
                return false
            case errSecSuccess, errSecItemNotFound:
                known = true
                return true
            default:
                return true  // Unclear, such as a locked keychain: ask again next time.
            }
        }
        #else
        true
        #endif
    }

    private func run<T>(_ body: (Bool) throws -> T) rethrows -> T { try body(usesDataProtection()) }

    public func read(service: String, account: String) throws -> Data? {
        let (status, data) = try run { dp -> (OSStatus, Data?) in
            var q = base(service, account, dataProtection: dp)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &out)
            return (s, out as? Data)
        }
        switch status {
        case errSecSuccess: return data
        case errSecItemNotFound: return nil
        default: throw SeedKeychainError.status(status)
        }
    }

    public func add(service: String, account: String, data: Data) throws {
        let (status, _) = try run { dp -> (OSStatus, Void) in
            var q = base(service, account, dataProtection: dp)
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            q[kSecValueData as String] = data
            return (SecItemAdd(q as CFDictionary, nil), ())
        }
        switch status {
        case errSecSuccess: return
        case errSecDuplicateItem: throw SeedKeychainError.duplicate
        default: throw SeedKeychainError.status(status)
        }
    }

    public func delete(service: String, account: String) throws {
        let (status, _) = try run { dp -> (OSStatus, Void) in
            (SecItemDelete(base(service, account, dataProtection: dp) as CFDictionary), ())
        }
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SeedKeychainError.status(status)
        }
    }
}

/// Keeps items in memory. For tests and previews.
public final class InMemorySeedKeychain: SeedKeychain {
    private let items = Mutex<[String: Data]>([:])

    public init() {}

    private func key(_ service: String, _ account: String) -> String { service + "\u{0}" + account }

    public func read(service: String, account: String) throws -> Data? {
        items.withLock { $0[key(service, account)] }
    }

    public func add(service: String, account: String, data: Data) throws {
        try items.withLock {
            let k = key(service, account)
            guard $0[k] == nil else { throw SeedKeychainError.duplicate }
            $0[k] = data
        }
    }

    public func delete(service: String, account: String) throws {
        _ = items.withLock { $0.removeValue(forKey: key(service, account)) }
    }

    /// How many items are stored.
    public var count: Int { items.withLock { $0.count } }
}

/// The core's `PqKeyStore` on a `SeedKeychain`: one namespace (a vault id, or a pending join),
/// two 32-byte slots. Reports itself as a real keystore.
public final class KeychainPqKeyStore: PqKeyStore {
    public static let service = "app.keylet.pq-seeds"
    static let seedLength = 32

    public let namespace: String
    private let keychain: any SeedKeychain

    public init(namespace: String, keychain: any SeedKeychain = SystemSeedKeychain.shared) {
        self.namespace = namespace
        self.keychain = keychain
    }

    static func account(_ slot: PqKeySlot, namespace: String) -> String {
        switch slot {
        case .mlDsaSeed: "\(namespace).ml-dsa"
        case .xWingSeed: "\(namespace).x-wing"
        }
    }

    public func isRealKeystore() -> Bool { true }

    public func load(slot: PqKeySlot) throws -> Data? {
        let data: Data?
        do {
            data = try keychain.read(service: Self.service, account: Self.account(slot, namespace: namespace))
        } catch {
            throw KeyletError.Io(message: "keychain read failed")
        }
        guard let data else { return nil }
        guard data.count == Self.seedLength else { throw KeyletError.Corrupt }
        return data
    }

    public func store(slot: PqKeySlot, secret: Data) throws {
        guard secret.count == Self.seedLength else {
            throw KeyletError.InvalidInput(message: "a post-quantum seed is 32 bytes")
        }
        do {
            try keychain.add(service: Self.service, account: Self.account(slot, namespace: namespace), data: secret)
        } catch SeedKeychainError.duplicate {
            throw KeyletError.InvalidInput(message: "key slot already holds a seed")
        } catch {
            throw KeyletError.Io(message: "keychain write failed")
        }
    }

    /// Deletes both seeds. Missing ones are fine.
    public func deleteAll() throws {
        for slot in [PqKeySlot.mlDsaSeed, .xWingSeed] {
            try keychain.delete(service: Self.service, account: Self.account(slot, namespace: namespace))
        }
    }
}

/// Where a `VaultService` keeps post-quantum seeds: one `KeychainPqKeyStore` per vault id, plus
/// a pending namespace for a device that is joining (its seeds are made before it knows the
/// vault's id and are moved under the id once it joined).
public struct PqKeyStores: Sendable {
    public let keychain: any SeedKeychain

    public init(keychain: any SeedKeychain) { self.keychain = keychain }

    /// The system Keychain.
    public static var keychain: PqKeyStores { PqKeyStores(keychain: SystemSeedKeychain.shared) }

    /// A fresh in-memory store, for tests and previews.
    public static func memory() -> PqKeyStores { PqKeyStores(keychain: InMemorySeedKeychain()) }

    /// The store for `vaultID` (32 lowercase hex characters).
    public func store(vaultID: String) throws -> KeychainPqKeyStore {
        try DeviceKeys.validate(vaultID: vaultID)
        return KeychainPqKeyStore(namespace: vaultID, keychain: keychain)
    }

    /// A new, empty namespace for a device about to join.
    public func pendingJoinStore() -> KeychainPqKeyStore {
        KeychainPqKeyStore(namespace: "join-" + UUID().uuidString.lowercased(), keychain: keychain)
    }

    /// Moves the seeds of a joined device from `pending` to `vaultID`, then deletes the pending
    /// ones. Seeds already under the vault id are kept.
    public func adopt(_ pending: KeychainPqKeyStore, vaultID: String) throws -> KeychainPqKeyStore {
        let target = try store(vaultID: vaultID)
        for slot in [PqKeySlot.mlDsaSeed, .xWingSeed] {
            guard let seed = try pending.load(slot: slot), try target.load(slot: slot) == nil else { continue }
            try target.store(slot: slot, secret: seed)
        }
        try pending.deleteAll()
        return target
    }

    /// Deletes this device's seeds for `vaultID` (the remote and local wipe, ADR 0008).
    public func delete(vaultID: String) throws {
        try store(vaultID: vaultID).deleteAll()
    }
}
