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
    private var vault: TuckVault?

    /// - Parameters:
    ///   - url: Vault file. Defaults to the platform's standard location.
    ///   - kdfClass: Argon2id class used when creating a vault. Defaults per platform.
    public init(url: URL? = nil, kdfClass: KdfClass = VaultLocation.defaultKdfClass) throws {
        do {
            self.url = try url ?? VaultLocation.defaultURL()
        } catch {
            throw VaultError.storage(error.localizedDescription)
        }
        self.kdfClass = kdfClass
    }

    // MARK: Lifecycle

    /// True if a vault file exists at `url`.
    public var vaultExists: Bool { TuckCore.vaultExists(path: url.path) }

    public var isUnlocked: Bool { vault?.isUnlocked() ?? false }

    /// Creates a new vault and leaves it unlocked.
    public func create(password: String) throws {
        guard !vaultExists else { throw VaultError.vaultAlreadyExists }
        do {
            try VaultLocation.prepareDirectory(url.deletingLastPathComponent())
            vault = try TuckVault.create(path: url.path, password: password, kdfClass: kdfClass)
        } catch { throw VaultError(error) }
    }

    public func unlock(password: String) throws {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? TuckVault.open(path: url.path)
            try v.unlock(password: password)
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
