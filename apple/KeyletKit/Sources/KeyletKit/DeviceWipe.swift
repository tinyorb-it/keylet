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
/// - vaults this device used before it joined this one (`previous-vaults/`), with each one's
///   device keys, seeds and quick-unlock files. The vault files go even when a key can't be
///   deleted; a retry in the same run still knows whose keys are left,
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
    /// Earlier vaults whose files are gone but whose keys could not be deleted yet.
    private let unfinished = Mutex<Set<String>>([])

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

    /// Deletes what opens one vault on this device. Returns what could not be deleted.
    static func deleteKeys(
        vaultID: String, deviceKeys: any DeviceKeyStore, pqKeys: PqKeyStores?, directory: URL
    ) -> [String] {
        var failed: [String] = []
        do { try deviceKeys.delete(vaultID: vaultID) } catch { failed.append("device keys") }
        if let pqKeys {
            do { try pqKeys.delete(vaultID: vaultID) } catch { failed.append("post-quantum keys") }
        }
        #if os(macOS)
        for url in QuickUnlockStore(directory: directory).files(vaultID: vaultID) {
            do {
                try FileManager.default.removeItem(at: url)
            } catch let e as CocoaError where e.code == .fileNoSuchFile {
            } catch {
                failed.append(url.lastPathComponent)
            }
        }
        #endif
        return failed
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
        failed += Self.deleteKeys(vaultID: vaultId, deviceKeys: deviceKeys, pqKeys: pqKeys, directory: directory)
        remove(Self.siteIconDirectory(in: directory))
        // Which keys belong to the earlier vaults is written only in their files, so read that first. The files
        // go even if a key can't be deleted: a retry after a relaunch would never come back for them.
        var ids = unfinished.withLock { $0 }
        do {
            // An unreadable file names no keys: it goes with the folder.
            for slot in try VaultLocation.keptVaults(in: directory) {
                if let id = VaultLocation.vaultID(at: slot.file) { ids.insert(id) }
            }
        } catch {
            failed.append("earlier vaults' keys")
        }
        for id in ids {
            let left = Self.deleteKeys(vaultID: id, deviceKeys: deviceKeys, pqKeys: pqKeys, directory: directory)
            failed += left.map { "an earlier vault's " + $0 }
            if left.isEmpty { ids.remove(id) }
        }
        unfinished.withLock { [ids] in $0 = ids }
        // After the keys: a wipe cut off in between can still read whose are left.
        remove(VaultLocation.previousVaultsDirectory(in: directory))
        for url in extra.withLock({ $0 }) { remove(url) }
        if !failed.isEmpty {
            throw KeyletError.Io(message: "couldn't delete " + failed.joined(separator: ", "))
        }
    }
}

/// The executor for a vault being restored (ADR 0014 §6). A wipe order in a kept vault is about that
/// vault only: this deletes its keys and nothing else, never the vault in use, the other kept vaults,
/// the favicon cache or pairing files. If another vault file here has the same id, the keys are its
/// keys too and they stay.
final class KeptVaultWipeExecutor: WipeExecutor, Sendable {
    private let deviceKeys: any DeviceKeyStore
    private let pqKeys: PqKeyStores
    private let liveURL: URL

    init(deviceKeys: any DeviceKeyStore, pqKeys: PqKeyStores, liveURL: URL) {
        self.deviceKeys = deviceKeys
        self.pqKeys = pqKeys
        self.liveURL = liveURL
    }

    func wipe(vaultId: String, vaultPath: String) throws {
        let directory = liveURL.deletingLastPathComponent()
        let others: [URL]
        do {
            others = [liveURL] + (try VaultLocation.keptVaults(in: directory)).map(\.file)
        } catch {
            throw KeyletError.Io(message: "couldn't list earlier vaults")
        }
        // Called while the core holds the wiped vault's lock: that file is left alone here.
        if others.contains(where: { $0.path != vaultPath && VaultLocation.vaultID(at: $0) == vaultId }) { return }
        let failed = LocalWipeExecutor.deleteKeys(
            vaultID: vaultId, deviceKeys: deviceKeys, pqKeys: pqKeys, directory: directory)
        if !failed.isEmpty {
            throw KeyletError.Io(message: "couldn't delete " + failed.joined(separator: ", "))
        }
    }
}
