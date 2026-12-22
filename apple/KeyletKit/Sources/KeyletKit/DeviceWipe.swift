import Foundation
import Synchronization

/// The Apple half of a remote wipe (ADR 0008 §3 step 2). The core calls `wipe` after it dropped
/// every key and deleted the vault database with its WAL/SHM files; this deletes what lives
/// outside the database:
///
/// - the device-key item (`DeviceKeyStore`; on the Mac today the `FileDeviceKeyStore` file),
/// - both post-quantum seeds in the Keychain (ADR 0013 C10),
/// - the quick-unlock blobs and PIN counter. Each blob holds the only copy of its Secure Enclave
///   key's handle (`dataRepresentation`, no Keychain item), so deleting the blob deletes the key
///   that opens the wrap,
/// - the favicon cache (`site-icons/` next to the vault),
/// - vaults this device used before it joined this one (`previous-vaults/`),
/// - any files the app registers with `addFiles` (the extension's `ext-paired.json` and
///   `ext-key.bin`).
///
/// Every step is idempotent and missing files are fine: the core retries the whole executor
/// from `wipeThisDevice()` after a failure. Generator history and the wrap headers go with the
/// database.
public final class LocalWipeExecutor: WipeExecutor, Sendable {
    private let deviceKeys: any DeviceKeyStore
    private let pqKeys: PqKeyStores?
    private let directory: URL
    private let extra = Mutex<[URL]>([])

    /// - Parameters:
    ///   - deviceKeys: The store this device's keys are kept in.
    ///   - pqKeys: Where this device's post-quantum seeds are kept.
    ///   - directory: The vault's directory: quick-unlock blobs and the favicon cache live there.
    public init(deviceKeys: any DeviceKeyStore, pqKeys: PqKeyStores? = nil, directory: URL) {
        self.deviceKeys = deviceKeys
        self.pqKeys = pqKeys
        self.directory = directory
    }

    /// More files to delete in a wipe (pairing records the app keeps outside the vault directory).
    public func addFiles(_ urls: [URL]) {
        extra.withLock { $0.append(contentsOf: urls) }
    }

    /// The favicon cache's directory for a vault in `directory`.
    public static func siteIconDirectory(in directory: URL) -> URL {
        directory.appending(path: "site-icons", directoryHint: .isDirectory)
    }

    public func wipe(vaultId: String, vaultPath: String) throws {
        var failed: [String] = []
        func remove(_ url: URL) {
            do {
                try FileManager.default.removeItem(at: url)
            } catch let e as CocoaError where e.code == .fileNoSuchFile {
            } catch {
                failed.append(url.lastPathComponent)
            }
        }
        do { try deviceKeys.delete(vaultID: vaultId) } catch { failed.append("device keys") }
        if let pqKeys {
            do { try pqKeys.delete(vaultID: vaultId) } catch { failed.append("post-quantum keys") }
        }
        #if os(macOS)
        for url in QuickUnlockStore(directory: directory).files(vaultID: vaultId) { remove(url) }
        #endif
        remove(Self.siteIconDirectory(in: directory))
        remove(VaultLocation.previousVaultsDirectory(in: directory))
        for url in extra.withLock({ $0 }) { remove(url) }
        if !failed.isEmpty {
            throw KeyletError.Io(message: "couldn't delete " + failed.joined(separator: ", "))
        }
    }
}
