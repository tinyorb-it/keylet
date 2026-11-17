import Foundation

/// Owns the vault and exposes it to SwiftUI as async calls.
///
/// This is an `actor` rather than a `@MainActor @Observable` model: every core call can block
/// (Argon2 takes ~0.5 s), and an actor runs them on its own executor, never the main thread,
/// while also serialising access. The app layers a thin `@MainActor @Observable` view model on
/// top for UI state (lock status, current list), which is easier to test and reuse from the
/// AutoFill extensions than one baked into the service.
public actor VaultService {
    public let url: URL
    private let kdfClass: KdfClass
    private let deviceKeys: any DeviceKeyStore
    private var vault: TuckVault?

    /// - Parameters:
    ///   - url: Vault file. Defaults to the platform's standard location.
    ///   - kdfClass: Argon2id class used when creating a vault. Defaults per platform.
    ///   - deviceKeys: Where this device's keys live (ADR 0003 §1). Defaults to the development
    ///     `FileDeviceKeyStore` next to the vault file.
    public init(
        url: URL? = nil, kdfClass: KdfClass = VaultLocation.defaultKdfClass,
        deviceKeys: (any DeviceKeyStore)? = nil
    ) throws {
        let resolved: URL
        do {
            resolved = try url ?? VaultLocation.defaultURL()
        } catch {
            throw VaultError.storage(error.localizedDescription)
        }
        self.url = resolved
        self.kdfClass = kdfClass
        self.deviceKeys = deviceKeys ?? FileDeviceKeyStore(directory: resolved.deletingLastPathComponent())
    }

    // MARK: Lifecycle

    /// True if a vault file exists at `url`.
    public var vaultExists: Bool { TuckCore.vaultExists(path: url.path) }

    public var isUnlocked: Bool { vault?.isUnlocked() ?? false }

    /// False while locked, and when this device's keys are missing or don't match the vault: items
    /// can then be read but every edit throws `VaultError.readOnly`.
    public var canEdit: Bool { vault?.canEdit() ?? false }

    /// Creates a new vault, leaves it unlocked and returns its Recovery Kit text.
    ///
    /// The kit is shown once and never stored: the caller keeps it in view state only.
    public func create(password: String) throws -> String {
        guard !vaultExists else { throw VaultError.vaultAlreadyExists }
        do {
            try VaultLocation.prepareDirectory(url.deletingLastPathComponent())
            // The id is chosen first and the keys stored under it before the vault exists, so a
            // crash never leaves a vault whose keys were not saved.
            let id = try newVaultId()
            let keys = try generateDeviceKeys()
            do {
                try deviceKeys.save(keys, vaultID: id)
            } catch {
                throw VaultError.storage("device keys could not be saved")
            }
            let created: TuckVault
            do {
                created = try TuckVault.create(
                    path: url.path, password: password, kdfClass: kdfClass, deviceKeys: keys,
                    vaultId: id)
            } catch {
                try? deviceKeys.delete(vaultID: id)
                throw error
            }
            vault = created
            guard let kit = created.takeRecoveryKit() else {
                throw VaultError.internalFailure("missing recovery kit")
            }
            return kit
        } catch { throw VaultError(error) }
    }

    // MARK: Recovery Kit

    /// Whether this vault has a Recovery Kit. Works while locked.
    public var hasRecovery: Bool {
        guard let v = try? vault ?? openVault() else { return false }
        return v.hasRecovery()
    }

    /// Forgot the master password: unlocks with the kit text and sets a new master password.
    public func recover(kit: String, newPassword: String) throws {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? openVault()
            try v.recover(
                kitText: RecoveryKit.normalized(kit), newPassword: newPassword,
                deviceKeys: try keys(for: v))
        } catch { throw VaultError(error) }
    }

    /// Starts a new kit and returns its text, to be shown once. Nothing is stored and the current
    /// kit keeps working until `commitRecoveryRotation()`. Calling it again replaces the pending kit.
    /// - Parameter password: the master password, needed to re-seal the vault's admin key to the new
    ///   kit. Pass nil only right after a recovery, when the core already holds the admin key;
    ///   otherwise a missing password throws `passwordRequired` and a wrong one `wrongPassword`.
    public func beginRecoveryRotation(password: String?) throws -> String {
        try call { try $0.beginRecoveryRotation(password: password) }
    }

    /// Makes the pending kit the vault's kit. Only now does the old one stop working.
    /// Throws `noPendingRecovery` if nothing is pending (for example after a lock).
    public func commitRecoveryRotation() throws {
        try call { try $0.commitRecoveryRotation() }
    }

    /// Drops the pending kit, if any. The current kit is untouched. Always safe to call.
    public func cancelRecoveryRotation() {
        try? vault?.cancelRecoveryRotation()
    }

    /// Whether `password` is this vault's master password. Changes nothing. Takes about as long as
    /// an unlock, which is why this is an async actor call and never runs on the main thread.
    public func verifyPassword(_ password: String) throws -> Bool {
        try call { try $0.verifyPassword(password: password) }
    }

    /// Live feedback on kit text while it is typed or pasted. No vault needed.
    public static func checkKit(_ text: String) -> RecoveryKitCheck {
        checkRecoveryKit(text: RecoveryKit.normalized(text))
    }

    private func openVault() throws -> TuckVault {
        let v = try TuckVault.open(path: url.path)
        vault = v
        return v
    }

    /// This device's keys for `v`, found by vault id. If there are none, fresh ones are made and
    /// saved: a vault whose keys are gone then opens read-only, by design (ADR 0003 §10).
    private func keys(for v: TuckVault) throws -> Data {
        let id = try v.vaultId()
        if let existing = try deviceKeys.load(vaultID: id) { return existing }
        let fresh = try generateDeviceKeys()
        try deviceKeys.save(fresh, vaultID: id)
        return fresh
    }

    public func unlock(password: String) throws {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? TuckVault.open(path: url.path)
            try v.unlock(password: password, deviceKeys: try keys(for: v))
            vault = v
        } catch { throw VaultError(error) }
    }

    /// Locks the vault and zeroizes its keys and decrypted items. Always safe to call.
    public func lock() {
        try? vault?.lock()
    }

    public func changePassword(old: String, new: String) throws {
        try call { try $0.changePassword(old: old, new: new) }
    }

    // MARK: Items

    public func items() throws -> [ItemSummary] { try call { try $0.list() } }
    public func search(_ query: String) throws -> [ItemSummary] { try call { try $0.search(query: query) } }
    public func matches(forHost host: String) throws -> [ItemSummary] {
        try call { try $0.matchesForHost(host: host) }
    }
    public func login(id: String) throws -> LoginRecord { try call { try $0.get(id: id) } }
    /// Adds a login and returns its id.
    @discardableResult
    public func add(_ input: LoginInput) throws -> String { try call { try $0.add(input: input) } }
    public func update(id: String, _ input: LoginInput) throws {
        try call { try $0.update(id: id, input: input) }
    }
    public func trash(id: String) throws { try call { try $0.trash(id: id) } }
    public func restore(id: String) throws { try call { try $0.restore(id: id) } }
    public func deleteForever(id: String) throws { try call { try $0.deleteForever(id: id) } }

    /// The current one-time code for an item, or `nil` if it has no TOTP secret.
    /// Computed inside the Rust core; the secret never reaches Swift.
    public func totp(id: String, at date: Date = .now) throws -> TotpCode? {
        let seconds = UInt64(max(0, date.timeIntervalSince1970))
        return try call { try $0.totp(id: id, unixTimeSecs: seconds) }
    }

    private func call<T>(_ body: (TuckVault) throws -> T) throws -> T {
        guard let vault else { throw VaultError.locked }
        do { return try body(vault) } catch { throw VaultError(error) }
    }
}

// MARK: - Generators and strength (stateless, no vault needed)

public enum Generator {
    public static func password(_ options: PasswordOptions = .standard) throws -> Generated {
        do { return try generatePassword(options: options) } catch { throw VaultError(error) }
    }

    public static func passphrase(_ options: PassphraseOptions = .standard) throws -> Generated {
        do { return try generatePassphrase(options: options) } catch { throw VaultError(error) }
    }

    public static func strength(of password: String) -> Strength {
        estimateStrength(password: password)
    }

    public static func rating(forEntropyBits bits: Double) -> EntropyRating {
        rateEntropy(bits: bits)
    }

    /// Validates a TOTP secret or `otpauth://` URI for the editor. Returns public details only.
    public static func otpInfo(for input: String) throws -> OtpInfo {
        do { return try parseOtp(input: input) } catch { throw VaultError(error) }
    }
}

extension PasswordOptions {
    public static let standard = PasswordOptions(
        length: 20, lowercase: true, uppercase: true, digits: true, symbols: true,
        avoidAmbiguous: false)
}

extension PassphraseOptions {
    public static let standard = PassphraseOptions(
        words: 5, separator: "-", capitalize: false, includeNumber: false)
}
