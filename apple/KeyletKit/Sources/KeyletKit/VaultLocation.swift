import Foundation

/// Where the vault lives on disk and how it is protected there.
public enum VaultLocation {
    /// macOS: `~/Library/Application Support/Keylet/vault.keyletdb`.
    /// iOS: the same path inside the app container.
    // TODO(AutoFill): App Group container, so the AutoFill extension can open the same vault.
    public static func defaultURL() throws -> URL {
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true)
        let dir = support.appending(path: "Keylet", directoryHint: .isDirectory)
        try prepareDirectory(dir)
        return dir.appending(path: "vault.keyletdb", directoryHint: .notDirectory)
    }

    /// Where a vault goes when this device joins another one in its place. Each is still encrypted.
    public static func previousVaultsDirectory(in directory: URL) -> URL {
        directory.appending(path: "previous-vaults", directoryHint: .isDirectory)
    }

    /// Creates the parent directory of `url` if needed and applies file protection.
    public static func prepareDirectory(_ dir: URL) throws {
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        #if os(iOS)
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete], ofItemAtPath: dir.path)
        #endif
    }

    /// Argon2id class for this platform: Desktop on macOS, Constrained on iOS (CRYPTO §5.1 / §14 Q4).
    public static var defaultKdfClass: KdfClass {
        #if os(macOS)
        .desktop
        #else
        .constrained
        #endif
    }
}
