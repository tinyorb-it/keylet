import CryptoKit
import Foundation

/// An icon ready to draw: a small PNG and whether it is a full-bleed tile.
public struct SiteIcon: Equatable, Sendable {
    public let png: Data
    public let full: Bool
}

/// What the cache keeps for one host. A host with no icon is kept too (`png` nil), so it isn't asked again at once.
struct SiteIconRecord: Codable, Equatable {
    /// When `png` was fetched (seconds since 1970), or nil when there is none.
    var fetchedAt: Double?
    /// When the site was last asked, successfully or not.
    var checkedAt: Double
    var full: Bool
    var png: Data?

    /// What to do with the record at `now`.
    enum Freshness: Equatable { case fresh, stale, missing }

    func freshness(now: Date, hitTTL: TimeInterval = SiteIconRules.hitTTL, missTTL: TimeInterval = SiteIconRules.missTTL) -> Freshness {
        let t = now.timeIntervalSince1970
        if png != nil, let fetchedAt {
            // Past the refresh age, but not asked again until the retry delay is over.
            return t - fetchedAt < hitTTL || t - checkedAt < missTTL ? .fresh : .stale
        }
        return t - checkedAt < missTTL ? .fresh : .missing
    }
}

/// The per-domain icon cache, encrypted at rest with a key derived from the vault's unlock secret.
///
/// - **Key.** `HKDF-SHA256(unlock secret, salt = vault id, info = "keylet/v1/mac/site-icons/…")`, one subkey for the
///   file contents and one for the file names. The unlock secret is the core's 32-byte device unlock key (the same
///   one quick unlock wraps), so the cache can only be read while the vault is unlocked, and a password change
///   (which changes the secret) makes every entry unreadable: they are dropped and fetched again.
/// - **File names.** `HMAC-SHA256(name key, host)`, so the folder does not list which sites are in the vault.
/// - **Contents.** AES-256-GCM with the vault id and file name as associated data, so a file can't be swapped for
///   another host's or another vault's.
/// - **Folder.** `0700`, files `0600`. Nothing is written while locked.
///
/// Misses are stored the same way: that a site has no icon is as private as that it is in the vault.
public actor SiteIconService {
    public static let fileExtension = "icon"
    private static let version: UInt8 = 1
    private static let maxConcurrent = 4

    private let directory: URL
    private let fetcher: SiteIconFetcher
    private let now: @Sendable () -> Date

    private var keys: (content: SymmetricKey, name: SymmetricKey, vaultID: String)?
    /// Bumped on every lock and unlock, so work that started under an old key never writes.
    private var generation = 0
    private var memory: [String: SiteIconRecord] = [:]
    private var inflight: [String: Task<SiteIcon?, Never>] = [:]
    private var active = 0
    private var waiters: [CheckedContinuation<Void, Never>] = []

    public init(directory: URL, fetcher: SiteIconFetcher = SiteIconFetcher(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.directory = directory
        self.fetcher = fetcher
        self.now = now
    }

    // MARK: Lock state

    public var isUnlocked: Bool { keys != nil }

    /// Derives the cache keys from the vault's unlock secret. The secret is not kept.
    public func unlock(secret: Data, vaultID: String) {
        generation += 1
        memory = [:]
        let ikm = SymmetricKey(data: secret)
        let salt = Data(vaultID.utf8)
        func derive(_ info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data(info.utf8), outputByteCount: 32)
        }
        keys = (derive("keylet/v1/mac/site-icons/content"), derive("keylet/v1/mac/site-icons/name"), vaultID)
    }

    /// Drops the keys and everything decrypted. In-flight downloads finish but are discarded.
    public func lock() {
        generation += 1
        keys = nil
        memory = [:]
    }

    // MARK: Reading

    /// The icon of `host`: from the cache when it is fresh, otherwise fetched from the site itself. Nil while
    /// locked, for a name that is not public, when the site has no icon, or offline. A stale icon (older than 30
    /// days) is returned at once and refreshed in the background.
    public func icon(for rawHost: String) async -> SiteIcon? {
        guard keys != nil, let host = SiteIconRules.publicHost(rawHost) else { return nil }
        let record = loadRecord(host)
        switch record?.freshness(now: now()) {
        case .fresh?:
            return record.flatMap(Self.icon)
        case .stale?:
            _ = startFetch(host)
            return record.flatMap(Self.icon)
        case .missing?, nil:
            return await startFetch(host).value
        }
    }

    private static func icon(_ r: SiteIconRecord) -> SiteIcon? {
        r.png.map { SiteIcon(png: $0, full: r.full) }
    }

    private func startFetch(_ host: String) -> Task<SiteIcon?, Never> {
        if let existing = inflight[host] { return existing }
        let task = Task { [fetcher] in
            await self.acquire()
            let startedUnder = self.generation
            let found = await fetcher.fetch(host: host)
            self.release()
            return self.finish(host: host, found: found, generation: startedUnder)
        }
        inflight[host] = task
        return task
    }

    private func finish(host: String, found: FetchedSiteIcon?, generation started: Int) -> SiteIcon? {
        inflight[host] = nil
        guard started == generation, keys != nil else { return nil }
        let t = now().timeIntervalSince1970
        let old = memory[host] ?? loadRecord(host)
        var record: SiteIconRecord
        if let found {
            record = SiteIconRecord(fetchedAt: t, checkedAt: t, full: found.full, png: found.png)
        } else if var kept = old, kept.png != nil {
            // The refresh failed: keep the old icon and wait before asking again.
            kept.checkedAt = t
            record = kept
        } else {
            record = SiteIconRecord(fetchedAt: nil, checkedAt: t, full: false, png: nil)
        }
        memory[host] = record
        writeRecord(record, host: host)
        return Self.icon(record)
    }

    private func acquire() async {
        if active < Self.maxConcurrent { active += 1; return }
        await withCheckedContinuation { waiters.append($0) }
    }

    private func release() {
        if waiters.isEmpty { active -= 1 } else { waiters.removeFirst().resume() }
    }

    // MARK: Housekeeping

    /// Deletes every cached file that does not belong to one of `hosts`: icons of logins that were deleted, whose
    /// website changed, or that were encrypted under an earlier key (after a password change).
    public func prune(keeping hosts: [String]) {
        guard let keys else { return }
        let keep = Set(hosts.compactMap(SiteIconRules.publicHost).map { fileName(for: $0, keys: keys) })
        memory = memory.filter { SiteIconRules.publicHost($0.key).map { fileName(for: $0, keys: keys) }.map(keep.contains) ?? false }
        for url in (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? [] {
            guard url.pathExtension == Self.fileExtension, !keep.contains(url.deletingPathExtension().lastPathComponent) else { continue }
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Deletes the whole cache (Show website icons turned off, or the vault removed).
    public func removeAll() {
        generation += 1
        memory = [:]
        inflight.values.forEach { $0.cancel() }
        inflight = [:]
        try? FileManager.default.removeItem(at: directory)
    }

    // MARK: Files

    func fileName(for host: String, keys: (content: SymmetricKey, name: SymmetricKey, vaultID: String)) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(host.utf8), using: keys.name)
        return mac.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    private func fileURL(_ name: String) -> URL {
        directory.appending(path: "\(name).\(Self.fileExtension)", directoryHint: .notDirectory)
    }

    private func aad(_ name: String, vaultID: String) -> Data {
        Data("keylet/v1/mac/site-icon|\(vaultID)|\(name)".utf8)
    }

    /// The decrypted record for `host`, from memory or disk. A file that doesn't open (password changed, damaged,
    /// moved) is deleted.
    private func loadRecord(_ host: String) -> SiteIconRecord? {
        if let hit = memory[host] { return hit }
        guard let keys else { return nil }
        let name = fileName(for: host, keys: keys)
        let url = fileURL(name)
        guard let blob = try? Data(contentsOf: url) else { return nil }
        guard blob.first == Self.version,
            let box = try? AES.GCM.SealedBox(combined: blob.dropFirst()),
            let plain = try? AES.GCM.open(box, using: keys.content, authenticating: aad(name, vaultID: keys.vaultID)),
            let record = try? JSONDecoder().decode(SiteIconRecord.self, from: plain)
        else {
            try? FileManager.default.removeItem(at: url)
            return nil
        }
        memory[host] = record
        return record
    }

    private func writeRecord(_ record: SiteIconRecord, host: String) {
        guard let keys, let plain = try? JSONEncoder().encode(record) else { return }
        let name = fileName(for: host, keys: keys)
        guard let box = try? AES.GCM.seal(plain, using: keys.content, authenticating: aad(name, vaultID: keys.vaultID)),
            let combined = box.combined
        else { return }
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let url = fileURL(name)
            let temp = directory.appending(path: ".\(UUID().uuidString).tmp", directoryHint: .notDirectory)
            guard fm.createFile(atPath: temp.path, contents: Data([Self.version]) + combined, attributes: [.posixPermissions: 0o600])
            else { return }
            if fm.fileExists(atPath: url.path) {
                _ = try fm.replaceItemAt(url, withItemAt: temp)
            } else {
                try fm.moveItem(at: temp, to: url)
            }
            var excluded = URLResourceValues()
            excluded.isExcludedFromBackup = true
            var mutable = url
            try? mutable.setResourceValues(excluded)
        } catch {
            // The cache is an optimisation: a failed write just means the icon is fetched again next time.
        }
    }
}
