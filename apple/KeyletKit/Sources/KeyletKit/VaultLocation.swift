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

    /// The vaults kept in `previous-vaults/`: each folder there that holds a vault file. Symlinks
    /// are never followed, so nothing outside the vault's directory is read, swapped or deleted.
    /// Throws if the folder is there but can't be listed.
    static func keptVaults(in directory: URL) throws -> [(folder: URL, file: URL)] {
        let fm = FileManager.default
        let root = previousVaultsDirectory(in: directory)
        func isA(_ type: FileAttributeType, _ url: URL) -> Bool {
            (try? fm.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType == type
        }
        guard isA(.typeDirectory, root) else { return [] }
        return try fm.contentsOfDirectory(atPath: root.path).compactMap { name in
            let folder = root.appending(path: name, directoryHint: .isDirectory)
            let file = folder.appending(path: "vault.keyletdb", directoryHint: .notDirectory)
            guard isA(.typeDirectory, folder), isA(.typeRegular, file) else { return nil }
            return (folder, file)
        }
    }

    /// The id of the vault in `file`, without unlocking it. Nil if there is no such file or it
    /// can't be read. The file must exist first: opening a missing one would create it.
    static func vaultID(at file: URL) -> String? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        return try? KeyletVault.open(path: file.path).vaultId()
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
