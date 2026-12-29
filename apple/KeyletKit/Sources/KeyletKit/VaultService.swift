import Foundation

/// A vault this device used before it joined another one (ADR 0014 §2). Still encrypted under its
/// own password.
public struct PreviousVault: Identifiable, Hashable, Sendable {
    public let id: UUID
    /// When it was set aside.
    public let date: Date
}

/// The two points of a restore a test needs to make fail. The app never changes them.
struct RestoreHooks: Sendable {
    /// Swaps two files in one step; 0 on success.
    var swap: @Sendable (String, String) -> Int32 = { renamex_np($0, $1, UInt32(RENAME_SWAP)) }
    /// Runs after the swap, before the restored vault is opened.
    var afterSwap: @Sendable () throws -> Void = {}
}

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
    /// This device's post-quantum seeds, one pair per vault (ADR 0013 C10).
    public nonisolated let pqKeys: PqKeyStores
    /// Deletes this device's files outside the database when a remote wipe runs (ADR 0008 §3).
    /// The app adds its extension pairing files with `addFiles`.
    public nonisolated let wipeExecutor: LocalWipeExecutor
    private var vault: KeyletVault?
    /// Bumped whenever the vault is locked, unlocked, joined or created, or a device change broke off, so a sync round
    /// that awaited the network can tell that what it started with is gone.
    private var generation = 0
    private var restoreHooks = RestoreHooks()

    /// - Parameters:
    ///   - url: Vault file. Defaults to the platform's standard location.
    ///   - kdfClass: Argon2id class used when creating a vault. Defaults per platform.
    ///   - deviceKeys: Where this device's keys live (ADR 0003 §1). Defaults to the development
    ///     `FileDeviceKeyStore` next to the vault file.
    ///   - pqKeys: Where the post-quantum seeds live (ADR 0013 C10). Defaults to the Keychain;
    ///     tests pass `.memory()`.
    public init(
        pqKeys: PqKeyStores = .keychain,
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
        let keyStore = deviceKeys ?? FileDeviceKeyStore(directory: resolved.deletingLastPathComponent())
        self.deviceKeys = keyStore
        self.pqKeys = pqKeys
        wipeExecutor = LocalWipeExecutor(
            deviceKeys: keyStore, pqKeys: pqKeys, directory: resolved.deletingLastPathComponent())
    }

    /// Every vault handle gets the wipe executor before its first unlock: the core wipes at
    /// unlock when it holds an order for this device. It also gets this device's post-quantum key
    /// store; an unlock attaches (and if needed makes) the seeds.
    private func adopt(_ v: KeyletVault) -> KeyletVault {
        try? v.setWipeExecutor(executor: wipeExecutor)
        if let id = try? v.vaultId(), let store = try? pqKeys.store(vaultID: id) {
            try? v.setKeyStore(keyStore: store)
        }
        return v
    }

    // MARK: Lifecycle

    /// True if a vault file exists at `url`.
    public var vaultExists: Bool { KeyletCore.vaultExists(path: url.path) }

    public var isUnlocked: Bool { vault?.isUnlocked() ?? false }

    /// The core vault handle for the Agent Bridge's broker (ADR 0009), which keeps its own records in it.
    /// Opens the vault file if needed, so the broker can answer `locked`; nil when there is no vault yet.
    /// The handle changes only when a vault is created, joined or restored.
    public func agentVault() -> KeyletVault? {
        guard vaultExists else { return nil }
        return try? vault ?? openVault()
    }

    /// False while locked, and when this device's keys are missing or don't match the vault: items
    /// can then be read but every edit throws `VaultError.readOnly`.
    public var canEdit: Bool { vault?.canEdit() ?? false }

    /// Creates a new vault, leaves it unlocked and returns its Recovery Kit text.
    ///
    /// The kit is shown once and never stored: the caller keeps it in view state only.
    public func create(password: String, meta: DeviceMeta = .current) throws -> String {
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
            let created: KeyletVault
            do {
                created = try KeyletVault.create(
                    path: url.path, password: password, kdfClass: kdfClass, deviceKeys: keys,
                    vaultId: id, meta: meta.record)
            } catch {
                try? deviceKeys.delete(vaultID: id)
                throw error
            }
            vault = adopt(created)
            generation += 1
            guard let kit = created.takeRecoveryKit() else {
                throw VaultError.internalFailure("missing recovery kit")
            }
            return kit
        } catch { throw VaultError(error) }
    }

    // MARK: Sync

    /// One sync round against the mailbox server. Each core step is atomic; the actor may be
    /// re-entered during a network await, so a lock in between ends the round with `.locked`.
    public func sync(server: URL, transport: any HTTPTransport = URLSessionTransport()) async throws -> SyncReport {
        guard let vault, vault.isUnlocked() else { throw VaultError.locked }
        let started = generation
        let session: SyncSession
        do { session = try vault.beginSync(serverUrl: server.absoluteString) } catch { throw VaultError(error) }
        do {
            while let request = try session.nextRequest() {
                let response: HttpResponseRecord
                do {
                    response = try await transport.send(request)
                } catch {
                    if Task.isCancelled { throw CancellationError() }
                    throw VaultError.network
                }
                // Locked, unlocked again or replaced meanwhile: this round is over, quietly.
                guard generation == started else { throw CancellationError() }
                guard vault.isUnlocked() else { throw VaultError.locked }
                try session.handleResponse(response: response)
            }
            let report = SyncReport(try session.report())
            // The core locked or wiped the vault itself (ADR 0008): anything that awaited is stale.
            if report.lockedFrom != nil || report.lockedSelf || report.wipedSelf { generation += 1 }
            if report.wipedSelf { await postWipedReport(server: server, transport: transport) }
            return report
        } catch {
            if error is CancellationError { throw error }
            if case .internalFailure(let m) = VaultError(error) { throw VaultError.syncFailed(m) }
            throw VaultError(error)
        }
    }

    // MARK: Pairing

    /// Sponsor side: admits the joiner and returns the Welcome and vault export to hand over.
    public func sponsor(password: String, joinerRecord: Data) throws -> (welcome: Data, export: Data) {
        let bundle = try call { try $0.sponsor(password: password, joinerRecord: joinerRecord) }
        return (bundle.welcome, bundle.export)
    }

    /// `sponsor` for a person at the screen (ADR 0003 §9): says which device was added, and what happened when the
    /// core failed. `mayAdmit` is asked right before the core is, in the same turn of this actor; `false` throws
    /// `DeviceChangeError.stopped` with nothing checked or saved.
    public func admitDevice(
        password: String, joinerRecord: Data, mayAdmit: @Sendable () -> Bool
    ) throws -> Admission {
        let before = try readDevices()
        guard mayAdmit() else { throw DeviceChangeError.stopped }
        let bundle: (welcome: Data, export: Data)
        do {
            bundle = try sponsor(password: password, joinerRecord: joinerRecord)
        } catch {
            throw endingRound(DeviceChangeRules.addFailed(VaultError(error), before: before, after: try? readDevices()))
        }
        // Without an id it couldn't be marked as unfinished, so nothing may be sent.
        let added = (try? readDevices())?.activeAnywhere.subtracting(before.activeAnywhere) ?? []
        guard !added.isEmpty else { throw DeviceChangeError.maybeAdded([]) }
        return Admission(ids: added, welcome: bundle.welcome, export: bundle.export)
    }

    /// Sponsor side, step one: opens this network for one new device and returns the pairing, whose
    /// `code` the person reads out. The master password is asked for later, in `sponsor`. Needs an
    /// unlocked vault that can make changes.
    public func startSponsorPairing(platform: String = DeviceMeta.current.platform) throws -> any PairingSession {
        guard let vault, vault.isUnlocked() else { throw VaultError.locked }
        do {
            let session = try pairStartSponsor(vault: vault, deviceKeys: try keys(for: vault), platform: platform)
            return CorePairingSession(session, advertiser: PairingAdvertiser())
        } catch { throw Self.pairingError(error) }
    }

    static let pairingBlockedMessage =
        "Keylet can't use your local network. In Settings, open Keylet and turn on Local Network, then try again."
    static let pairingNotFoundMessage =
        "Couldn't find your other device. Keep Add a device open there, and put both devices on the same Wi-Fi."

    /// Joiner side, step two: looks for the sponsor showing `code` (six words, or the
    /// `KEYLET1:` text of its QR code) on this network.
    /// `hosts` are sponsor addresses to probe directly; `nil` browses Bonjour first. A
    /// phone cannot broadcast without the multicast entitlement, so there the search must find the
    /// sponsor, and it says so when it can't; a Mac browses briefly and then also broadcasts.
    @concurrent
    public static func startJoinerPairing(
        code: String, request: JoinRequest, platform: String = DeviceMeta.current.platform,
        hosts: [String]? = nil
    ) async throws -> any PairingSession {
        let found: [String]
        if let hosts {
            found = hosts
        } else {
            #if os(iOS)
            let outcome = await PairingBrowser.discover(limit: 40)
            guard !outcome.hosts.isEmpty else {
                throw VaultError.pairing(outcome.blocked ? pairingBlockedMessage : pairingNotFoundMessage)
            }
            #else
            let outcome = await PairingBrowser.discover(limit: 2)
            #endif
            found = outcome.hosts
        }
        do {
            let session = try pairStartJoinerAt(
                code: code, deviceKeys: request.deviceKeys, joinerRecord: request.record, platform: platform,
                hosts: found)
            return CorePairingSession(session)
        } catch { throw pairingError(error) }
    }

    /// Pairing failures come over the boundary as `InvalidInput` carrying a sentence meant for people.
    private static func pairingError(_ error: any Error) -> VaultError {
        if case KeyletError.InvalidInput(let message) = error { return .pairing(message) }
        return VaultError(error)
    }

    /// Joiner side, step one: fresh device keys and the record to give the sponsor. The record
    /// carries this device's post-quantum keys (made in `pqKeys` under a pending name), so an
    /// upgraded vault can pair it onto its chain (ADR 0013 V10); a classic vault ignores them.
    public static func makeJoinRequest(
        pqKeys: PqKeyStores = .keychain,
        kdfClass: KdfClass = VaultLocation.defaultKdfClass, meta: DeviceMeta = .current
    ) throws -> JoinRequest {
        do {
            let keys = try generateDeviceKeys()
            let pending = pqKeys.pendingJoinStore()
            let record = try joinerRecordPq(deviceKeys: keys, class: kdfClass, meta: meta.record, keyStore: pending)
            return JoinRequest(deviceKeys: keys, record: record, pqKeys: pqKeys, pqStore: pending)
        } catch { throw VaultError(error) }
    }

    /// Joiner side, step three: creates this device's vault from the sponsor's Welcome and leaves it unlocked.
    public func join(_ request: JoinRequest, welcome: Data, password: String, export: Data) throws {
        guard !vaultExists else { throw VaultError.vaultAlreadyExists }
        do {
            guard try welcomeCheckPassword(welcome: welcome, password: password) else {
                throw VaultError.wrongPassword
            }
            try VaultLocation.prepareDirectory(url.deletingLastPathComponent())
            let id = try welcomeVaultId(welcome: welcome).map { String(format: "%02x", $0) }.joined()
            // This device may already hold keys for this vault: a kept copy of it from before a
            // replace (ADR 0014 §5). Read them before anything changes, so a failed join can put
            // them back and that copy stays editable.
            let earlierKeys: Data?
            let earlierSeeds: [(PqKeySlot, Data)]
            do {
                earlierKeys = try deviceKeys.load(vaultID: id)
                let store = try request.pqKeys.store(vaultID: id)
                earlierSeeds = try [PqKeySlot.mlDsaSeed, .xWingSeed].compactMap { slot in
                    try store.load(slot: slot).map { (slot, $0) }
                }
            } catch {
                throw VaultError.storage("the keys already on this device could not be read")
            }
            func putBackEarlierKeys() {
                if let earlierKeys {
                    try? deviceKeys.save(earlierKeys, vaultID: id)
                } else {
                    try? deviceKeys.delete(vaultID: id)
                }
                guard let store = try? request.pqKeys.store(vaultID: id) else { return }
                // The store never overwrites.
                try? store.deleteAll()
                for (slot, seed) in earlierSeeds { try? store.store(slot: slot, secret: seed) }
            }
            // Keys first, as in `create`: a crash never leaves a vault whose keys were not saved.
            do {
                try deviceKeys.save(request.deviceKeys, vaultID: id)
            } catch {
                putBackEarlierKeys()
                throw VaultError.storage("device keys could not be saved")
            }
            // The seeds were made before the vault id was known: file them under it before the
            // join, as the keys above (ADR 0013 build note 3e-4), so a joined vault never has its
            // seeds stranded under the pending name. Seeds already under this id are an earlier
            // membership's: the new ones take their place, and they come back if the join fails.
            let seeds: KeychainPqKeyStore
            do {
                try request.pqKeys.delete(vaultID: id)
                seeds = try request.pqKeys.adopt(request.pqStore, vaultID: id)
            } catch {
                try? request.pqStore.deleteAll()
                putBackEarlierKeys()
                throw VaultError.storage("post-quantum keys could not be saved")
            }
            do {
                generation += 1
                let joined = try KeyletVault.joinWithKeyStore(
                    path: url.path, welcome: welcome, password: password, class: kdfClass,
                    deviceKeys: request.deviceKeys, export: export, keyStore: seeds)
                vault = adopt(joined)
            } catch {
                try? seeds.deleteAll()
                putBackEarlierKeys()
                throw error
            }
        } catch { throw VaultError(error) }
    }

    /// Joiner side for a device that already has a vault: joins the sponsor's vault in its place and
    /// adds the items of `archive` (a `.keylet` export of the current vault) to it.
    ///
    /// The current vault's file is moved aside, never deleted, and stays encrypted under its own password
    /// (`VaultLocation.previousVaultsDirectory`). A wrong password or an unreadable archive changes
    /// nothing. If the join itself fails the old vault is put back, locked. Returns nil when the join
    /// worked but the items could not be added: they are then only in the file that was moved aside.
    public func replaceByJoining(
        _ request: JoinRequest, welcome: Data, password: String, export: Data,
        archive: URL, archivePassword: String
    ) throws -> ImportResult? {
        guard let current = vault, current.isUnlocked() else { throw VaultError.locked }
        let items: ImportPreview
        do {
            guard try welcomeCheckPassword(welcome: welcome, password: password) else { throw VaultError.wrongPassword }
            let id = try welcomeVaultId(welcome: welcome).map { String(format: "%02x", $0) }.joined()
            guard try current.vaultId() != id else {
                throw VaultError.pairing("This device already uses that vault.")
            }
            items = try readImport(path: archive.path, password: archivePassword)
        } catch { throw VaultError(error) }

        let moved: [(from: URL, to: URL)]
        do {
            try current.lock()
            vault = nil
            generation += 1
            moved = try moveVaultAside()
        } catch {
            items.discard()
            throw VaultError(error)
        }
        do {
            try join(request, welcome: welcome, password: password, export: export)
        } catch {
            items.discard()
            vault = nil
            let fm = FileManager.default
            for name in Self.databaseFiles(url) { try? fm.removeItem(at: name) }
            for file in moved { try? fm.moveItem(at: file.to, to: file.from) }
            throw error
        }
        return try? commitImport(items)
    }

    private static func databaseFiles(_ url: URL) -> [URL] {
        ["", "-wal", "-shm", "-journal"].map { URL(filePath: url.path + $0) }
    }

    /// Moves the vault file with its WAL and SHM files into a new folder. All of them or none.
    private func moveVaultAside() throws -> [(from: URL, to: URL)] {
        let fm = FileManager.default
        let folder = VaultLocation.previousVaultsDirectory(in: url.deletingLastPathComponent())
            .appending(path: UUID().uuidString, directoryHint: .isDirectory)
        var moved: [(from: URL, to: URL)] = []
        do {
            try VaultLocation.prepareDirectory(folder)
            for file in Self.databaseFiles(url) where fm.fileExists(atPath: file.path) {
                let target = folder.appending(path: file.lastPathComponent)
                try fm.moveItem(at: file, to: target)
                moved.append((file, target))
            }
            return moved
        } catch {
            for file in moved { try? fm.moveItem(at: file.to, to: file.from) }
            throw VaultError.storage("The vault on this device could not be moved aside.")
        }
    }

    // MARK: Earlier vaults (ADR 0014)

    /// The vaults this device used before joining another, newest first.
    public func previousVaults() -> [PreviousVault] {
        let slots = (try? VaultLocation.keptVaults(in: url.deletingLastPathComponent())) ?? []
        return slots.compactMap { slot -> PreviousVault? in
            guard let id = UUID(uuidString: slot.folder.lastPathComponent) else { return nil }
            let made = (try? FileManager.default.attributesOfItem(atPath: slot.folder.path))?[.creationDate] as? Date
            return PreviousVault(id: id, date: made ?? .distantPast)
        }
        .sorted { $0.date > $1.date }
    }

    /// The vault id of a kept vault (by slot id), or nil if its file can't be read.
    public func previousVaultID(_ id: UUID) -> String? {
        guard let slot = (try? VaultLocation.keptVaults(in: url.deletingLastPathComponent()))?
            .first(where: { UUID(uuidString: $0.folder.lastPathComponent) == id }) else { return nil }
        return VaultLocation.vaultID(at: slot.file)
    }

    /// Puts the kept vault `id` back in use, unlocked with its own `password`, and keeps the current
    /// one in its place. The current vault must be unlocked. Synchronous on purpose: nothing else
    /// runs on this actor between the steps.
    public func restorePrevious(_ id: UUID, password: String) throws {
        guard vault?.isUnlocked() == true else { throw VaultError.locked }
        let slot: (folder: URL, file: URL)
        let currentID: String
        do {
            currentID = try vaultID()
            guard let found = try VaultLocation.keptVaults(in: url.deletingLastPathComponent())
                .first(where: { UUID(uuidString: $0.folder.lastPathComponent) == id })
            else { throw VaultError.previousVaultNotFound }
            slot = found
        } catch { throw VaultError(error) }
        let scoped = KeptVaultWipeExecutor(deviceKeys: deviceKeys, pqKeys: pqKeys, liveURL: url)

        // 1. Prove the password and that the file opens, while nothing has moved.
        let keptID = try checkKeptVault(slot, currentID: currentID, password: password, executor: scoped)

        // 2. Both closed with their logs folded in, or nothing moves: a log left beside a path
        // would be read into the other vault.
        generation += 1
        do {
            try vault?.lock()
            vault = nil
            for file in [url, slot.file] { try Self.foldLog(file) }
            for file in [url, slot.file] { Self.removeIdleSideFiles(file) }
        } catch {
            try? vault?.lock()
            vault = nil
            throw VaultError.restoreFailed
        }

        // 3. The two change places in one step: a crash leaves one vault or the other in use.
        guard restoreHooks.swap(slot.file.path, url.path) == 0 else { throw VaultError.restoreFailed }
        let fm = FileManager.default
        let keptSince = (try? fm.attributesOfItem(atPath: slot.folder.path))?[.creationDate] as? Date
        try? fm.setAttributes([.creationDate: Date()], ofItemAtPath: slot.folder.path)

        // 4. Open the restored vault. The real executor only once it is open.
        do {
            try openRestored(keptID: keptID, password: password, executor: scoped)
        } catch VaultError.previousVaultErased {
            // Move the other vault back over what is left of the erased one.
            for file in Self.databaseFiles(url) { try? fm.removeItem(at: file) }
            // Only the database file: its side files went before the swap.
            do {
                try fm.moveItem(at: slot.file, to: url)
            } catch {
                throw VaultError.previousVaultErasedOtherKept
            }
            try? fm.removeItem(at: slot.folder)
            throw VaultError.previousVaultErased
        } catch {
            try? Self.foldLog(url)
            if Self.hasLog(url) { throw VaultError.restoreLeftInPlace }
            Self.removeIdleSideFiles(url)
            guard restoreHooks.swap(slot.file.path, url.path) == 0 else { throw VaultError.restoreLeftInPlace }
            if let keptSince { try? fm.setAttributes([.creationDate: keptSince], ofItemAtPath: slot.folder.path) }
            throw VaultError(error)
        }
    }

    /// Step 1: unlocks the kept vault where it is, then locks it again. Returns its id.
    private func checkKeptVault(
        _ slot: (folder: URL, file: URL), currentID: String, password: String, executor: any WipeExecutor
    ) throws -> String {
        var opened: KeyletVault?
        do {
            let v = try KeyletVault.open(path: slot.file.path)
            let id = try v.vaultId()
            guard id != currentID else { throw VaultError.previousVaultInUse }
            opened = v
            try unlockKept(v, id: id, password: password, executor: executor)
            try v.lock()
            return id
        } catch {
            if opened?.isWiped() == true {
                try? FileManager.default.removeItem(at: slot.folder)
                throw VaultError.previousVaultErased
            }
            try? opened?.lock()
            throw VaultError(error)
        }
    }

    /// Unlocks a vault that was kept. No `try?`: without the executor a wipe order would be
    /// ignored, so failing to attach it stops the restore.
    private func unlockKept(_ v: KeyletVault, id: String, password: String, executor: any WipeExecutor) throws {
        try v.setWipeExecutor(executor: executor)
        try v.setKeyStore(keyStore: try pqKeys.store(vaultID: id))
        try v.unlock(password: password, deviceKeys: try keys(for: v))
        if v.isWiped() { throw VaultError.previousVaultErased }
    }

    /// Step 4. Any failure leaves the restored vault locked; a wipe is `previousVaultErased`.
    private func openRestored(keptID: String, password: String, executor: any WipeExecutor) throws {
        try restoreHooks.afterSwap()
        let v = try KeyletVault.open(path: url.path)
        do {
            try unlockKept(v, id: keptID, password: password, executor: executor)
            try v.setWipeExecutor(executor: wipeExecutor)
        } catch {
            if v.isWiped() { throw VaultError.previousVaultErased }
            try? v.lock()
            throw error
        }
        vault = v
        generation += 1
    }

    /// Opening and closing a vault makes SQLite fold a leftover log into the file. A log that is
    /// still there afterwards means something else holds the file open.
    private static func foldLog(_ file: URL) throws {
        _ = try KeyletVault.open(path: file.path)
        if hasLog(file) { throw VaultError.restoreFailed }
    }

    private static func hasLog(_ file: URL) -> Bool {
        ["-wal", "-journal"].contains { suffix in
            let size = (try? FileManager.default.attributesOfItem(atPath: file.path + suffix))?[.size] as? Int
            return (size ?? 0) > 0
        }
    }

    /// Removes empty logs and the shared-memory file. A log with anything in it is never deleted.
    private static func removeIdleSideFiles(_ file: URL) {
        guard !hasLog(file) else { return }
        for suffix in ["-wal", "-journal", "-shm"] {
            try? FileManager.default.removeItem(atPath: file.path + suffix)
        }
    }

    /// For tests only.
    func setRestoreHooks(_ hooks: RestoreHooks) { restoreHooks = hooks }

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

    private func openVault() throws -> KeyletVault {
        let v = adopt(try KeyletVault.open(path: url.path))
        vault = v
        return v
    }

    /// This device's keys for `v`, found by vault id. If there are none, fresh ones are made and
    /// saved: a vault whose keys are gone then opens read-only, by design (ADR 0003 §10).
    private func keys(for v: KeyletVault) throws -> Data {
        let id = try v.vaultId()
        if let existing = try deviceKeys.load(vaultID: id) { return existing }
        let fresh = try generateDeviceKeys()
        try deviceKeys.save(fresh, vaultID: id)
        return fresh
    }

    public func unlock(password: String) throws {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? openVault()
            try v.unlock(password: password, deviceKeys: try keys(for: v))
            vault = v
            generation += 1
        } catch { throw VaultError(error) }
    }

    /// Unlocks with the core's unlock secret (quick unlock, ADR 0005) instead of the password.
    public func unlock(secret: Data) throws {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? openVault()
            try v.unlockWithSecret(secret: secret, deviceKeys: try keys(for: v))
            vault = v
            generation += 1
        } catch { throw VaultError(error) }
    }

    /// The core's 32-byte unlock secret. Unlocked only. The caller zeroes it after use.
    public func unlockSecret() throws -> Data { try call { try $0.unlockSecret() } }

    /// The vault's id. Works while locked (opens the vault file if needed).
    public func vaultID() throws -> String {
        guard vaultExists else { throw VaultError.noVault }
        do {
            let v = try vault ?? openVault()
            return try v.vaultId()
        } catch { throw VaultError(error) }
    }

    /// Where quick-unlock blobs live: the vault file's directory, like the device keys.
    public nonisolated var quickUnlockDirectory: URL { url.deletingLastPathComponent() }

    /// Locks the vault and zeroizes its keys and decrypted items. Always safe to call.
    public func lock() {
        generation += 1
        try? vault?.lock()
    }

    /// Changes the master password; the report says whether the other devices were sent it.
    @discardableResult
    public func changePassword(old: String, new: String) throws -> PasswordChangeReport {
        try call { try $0.changePassword(old: old, new: new) }
    }

    // MARK: Devices

    /// Every device the vault knows, this device first. On an upgraded vault the post-quantum list decides who is in
    /// it: devices added after the upgrade are only there. Devices removed before it are only on the old list and stay
    /// listed, so a wipe that is still waiting isn't lost from sight.
    public func devices() throws -> [DeviceSummary] {
        try call {
            let old = try $0.devices().map(DeviceSummary.init)
            let chain = try $0.chainDevices()
            guard !chain.isEmpty else { return old }
            let known = Dictionary(old.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let merged = chain.map { DeviceSummary($0, known: known[$0.id]) }
            let listed = Set(merged.map(\.id))
            return merged.filter(\.isThisDevice) + merged.filter { !$0.isThisDevice }
                + old.filter { !listed.contains($0.id) }
        }
    }

    private func readDevices() throws -> DeviceReading {
        try call {
            DeviceReading(
                old: Dictionary(try $0.devices().map { ($0.id, DeviceStatus($0.status)) }, uniquingKeysWith: { a, _ in a }),
                chain: Dictionary(
                    try $0.chainDevices().map { ($0.id, DeviceStatus($0.status)) }, uniquingKeysWith: { a, _ in a }))
        }
    }

    /// Runs a removal and says whether a failure left it half done.
    private func removing(_ ids: Set<Data>, _ body: () throws -> Void) throws {
        let before = try? readDevices()
        do { try body() } catch {
            throw endingRound(DeviceChangeRules.removalFailed(
                VaultError(error), ids: ids, before: before, after: try? readDevices()))
        }
    }

    /// The open vault may now hold a change it couldn't save. A sync round that is waiting for the network would send
    /// that without saving it first, so the round ends here; a new round saves before it sends.
    private func endingRound(_ error: any Error) -> any Error {
        if error is DeviceChangeError { generation += 1 }
        return error
    }

    /// Removes a device (`lost` marks it lost) and rotates the vault key. Needs the master
    /// password. Removing this device throws `VaultError.invalidInput`; a removal that broke off throws
    /// `DeviceChangeError.removalUnfinished`.
    public func removeDevice(id: Data, password: String, lost: Bool) throws {
        try removing([id]) { try call { try $0.removeDevice(password: password, deviceId: id, lost: lost) } }
    }

    // MARK: Vault protection (ADR 0013 clean cutover)

    /// Where this device is in the move to post-quantum protection. Cheap; unlocked only.
    public func protectionStatus() throws -> VaultProtection {
        try call { VaultProtection(try $0.cutoverStatus()) }
    }

    /// "Upgrade vault protection" (or, with `reset`, "Reset vault keys"): whether it can run and
    /// the devices to confirm. Writes nothing.
    public func protectionPreview(reset: Bool) throws -> VaultProtectionPreview {
        try refusing { VaultProtectionPreview(reset ? try $0.resetPreview() : try $0.upgradePreview()) }
    }

    /// Starts the upgrade (or the reset) for the devices the owner confirmed: the preview's
    /// `invitees`. A list that no longer matches throws `refused` ("Review it again").
    public func startProtection(reset: Bool, password: String, confirmed: [Data]) throws {
        _ = try refusing {
            reset
                ? try $0.resetVaultKeys(password: password, confirmed: confirmed)
                : try $0.upgradeVaultProtection(password: password, confirmed: confirmed)
        }
    }

    /// ADR 0013 3g (O1): opens the upgrade invite `chainID` with the master password used before. `password` is
    /// the current one; `earlierPassword` is used for this invite only and never stored.
    public func openInviteWithEarlierPassword(chainID: Data, password: String, earlierPassword: String) throws {
        try refusing {
            try $0.openInviteWithEarlierPassword(
                chainId: chainID, password: password, earlierPassword: earlierPassword)
        }
    }

    /// ADR 0013 F6: the answer to "Unknown device in this upgrade" for `chainID`: `join` ("Continue") or not
    /// ("Don't join", for good on this device). No password.
    public func answerUnknownInvitees(chainID: Data, join: Bool) throws {
        try refusing { try $0.answerUnknownInvitees(chainId: chainID, join: join) }
    }

    /// ADR 0013 F6b: "Remove this device" on "Unknown device in this upgrade" for `chainID` (when `canRemove`).
    /// Needs the master password; this device joins that upgrade first if it hasn't yet.
    public func removeUnknownInvitee(chainID: Data, deviceID: Data, password: String) throws {
        do {
            try refusing { try $0.removeUnknownInvitee(password: password, chainId: chainID, deviceId: deviceID) }
        } catch {
            throw endingRound(DeviceChangeRules.inviteeRemovalFailed(
                VaultError(error), id: deviceID, after: try? readDevices()))
        }
    }

    /// The post-quantum device list (empty before the upgrade).
    public func chainDevices() throws -> [ChainDevice] {
        try call { try $0.chainDevices().map(ChainDevice.init) }
    }

    /// "Make a new Recovery Kit" for the upgraded vault, step one: the kit text to show once.
    public func beginChainRecoveryKit() throws -> String {
        try call { try $0.beginChainRecoveryKit() }
    }

    /// Step two, after the person confirmed they saved it: makes it the vault's kit.
    public func commitChainRecoveryKit(password: String) throws {
        try refusing { try $0.commitChainRecoveryKit(password: password) }
    }

    /// `call`, but a refusal from the core keeps its sentence for people.
    private func refusing<T>(_ body: (KeyletVault) throws -> T) throws -> T {
        guard let vault else { throw VaultError.locked }
        do { return try body(vault) } catch KeyletError.InvalidInput(let message) {
            throw VaultError.refused(message)
        } catch { throw VaultError(error) }
    }

    // MARK: Lock all and remote wipe (ADR 0008)

    /// Queues "Lock all devices" for every other device; the next sync round sends it. With
    /// `includeSelf` this vault locks when that round ends. At most one per 30 s
    /// (`tooManyAttempts`). No password.
    @discardableResult
    public func lockAllDevices(includeSelf: Bool) throws -> LockAllReport {
        try call { try $0.lockAllDevices(includeSelf: includeSelf) }
    }

    /// The last remote lock this device obeyed, once. Works while locked.
    public func takeRemoteLock() -> RemoteLock? {
        vault?.takeRemoteLock().map(RemoteLock.init)
    }

    /// An admin sheet (remove, wipe, password change) opened or closed. While one is open a remote
    /// lock waits; closing it applies a waiting lock and returns it.
    public func setAdminSheetOpen(_ open: Bool) -> RemoteLock? {
        guard let vault else { return nil }
        guard let rec = try? vault.setAdminSheetOpen(open: open) else { return nil }
        generation += 1
        return RemoteLock(rec)
    }

    /// Removes the devices `ids`, orders each to wipe itself and rotates the vault key, in one
    /// transaction. Needs the master password. This device can't be among them.
    public func wipeDevices(ids: [Data], password: String) throws {
        try removing(Set(ids)) { try call { try $0.wipeDevices(deviceIds: ids, masterPassword: password) } }
    }

    /// True once this device wiped itself: the app shows "This device was removed from the vault".
    public var isWiped: Bool { vault?.isWiped() ?? false }

    /// Runs the wipe again after its platform half failed (or now, if an order is waiting).
    public func wipeThisDevice() throws {
        try call { try $0.wipeThisDevice() }
    }

    /// Posts the signed `wiped` report once, best effort: the answers don't matter.
    public func postWipedReport(server: URL, transport: any HTTPTransport = URLSessionTransport()) async {
        guard let vault, let requests = try? vault.takeWipedReport(serverUrl: server.absoluteString) else { return }
        for request in requests { _ = try? await transport.send(request) }
    }

    // MARK: Items

    /// Every item, of every kind, live and trashed. (The browser bridge asks `matches` and `siteCandidates`, which
    /// are logins-only by their nature.)
    public func items() throws -> [ItemSummary] { try call { try $0.list() } }
    public func search(_ query: String) throws -> [ItemSummary] { try call { try $0.search(query: query) } }
    /// One-pass candidates for the menu bar's site section (summaries, URLs, passkey flag; no passwords).
    public func siteCandidates(host: String, label: String) throws -> [SiteCandidateRecord] {
        try call { try $0.siteCandidates(host: host, label: label) }
    }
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
    /// Needs the master password (ADR 0010 R2); a wrong one counts toward the same back-off as unlocking.
    public func deleteForever(id: String, password: String) throws {
        try call { try $0.deleteForever(id: id, password: password) }
    }

    /// `deleteForever` for several logins under one password check ("Empty Trash").
    public func deleteForeverMany(ids: [String], password: String) throws {
        try call { try $0.deleteForeverMany(ids: ids, password: password) }
    }

    /// The current one-time code for an item, or `nil` if it has no TOTP secret.
    /// Computed inside the Rust core; the secret never reaches Swift.
    public func totp(id: String, at date: Date = .now) throws -> TotpCode? {
        let seconds = UInt64(max(0, date.timeIntervalSince1970))
        return try call { try $0.totp(id: id, unixTimeSecs: seconds) }
    }

    // MARK: Notes, cards, identities, SSH keys (ADR 0011)

    public func note(id: String) throws -> NoteRecord { try call { try $0.getNote(id: id) } }
    @discardableResult
    public func add(_ input: NoteInput) throws -> String { try call { try $0.addNote(input: input) } }
    public func update(id: String, _ input: NoteInput) throws { try call { try $0.updateNote(id: id, input: input) } }

    public func card(id: String) throws -> CardRecord { try call { try $0.getCard(id: id) } }
    @discardableResult
    public func add(_ input: CardInput) throws -> String { try call { try $0.addCard(input: input) } }
    public func update(id: String, _ input: CardInput) throws { try call { try $0.updateCard(id: id, input: input) } }

    public func identity(id: String) throws -> IdentityRecord { try call { try $0.getIdentity(id: id) } }
    @discardableResult
    public func add(_ input: IdentityInput) throws -> String { try call { try $0.addIdentity(input: input) } }
    public func update(id: String, _ input: IdentityInput) throws { try call { try $0.updateIdentity(id: id, input: input) } }

    /// The public side of an SSH key. Never the private key.
    public func sshKey(id: String) throws -> SshKeyRecord { try call { try $0.getSshKey(id: id) } }

    /// Generates an ed25519 key in the core and stores it.
    @discardableResult
    public func generateSshKey(title: String, comment: String?) throws -> String {
        try call { try $0.sshKeyGenerate(title: title, comment: comment) }
    }

    /// Imports an OpenSSH private key. A protected key throws `.sshPassphraseRequired` until `passphrase` is given;
    /// a wrong one throws `.sshWrongPassphrase`. Neither the passphrase nor the key text is kept here.
    @discardableResult
    public func importSshKey(title: String, privateKey: String, passphrase: String?, comment: String?) throws -> String {
        try call { try $0.sshKeyImport(title: title, privateKey: privateKey, passphrase: passphrase, comment: comment) }
    }

    public func updateSshKey(id: String, title: String, notes: String, favorite: Bool, comment: String?) throws {
        try call { try $0.updateSshKey(id: id, title: title, notes: notes, favorite: favorite, comment: comment) }
    }

    /// The private key, for an app that has just had the person pass a fresh biometric check. The core cannot verify
    /// that check, so only `SshPrivateKeyAccess` calls this.
    func sshPrivateKeyAfterLocalAuth(id: String) throws -> String {
        try call { try $0.sshKeyPrivateAfterLocalAuth(id: id) }
    }

    /// The private key after a fresh check of the master password in the core (throttled like every password check).
    func sshPrivateKey(id: String, masterPassword: String) throws -> String {
        try call { try $0.sshKeyPrivate(id: id, masterPassword: masterPassword) }
    }

    /// Sets or clears the favourite star of one item of any kind. Returns whether it changed (an item already in that
    /// state is left alone).
    @discardableResult
    public func setFavorite(_ favorite: Bool, id: String, kind: ItemKind) throws -> Bool {
        try call { v in
            switch kind {
            case .login:
                let r = try v.get(id: id)
                guard r.favorite != favorite else { return false }
                try v.update(
                    id: id,
                    input: LoginInput(
                        title: r.title, username: r.username, password: r.password, urls: r.urls, notes: r.notes,
                        totp: r.totp, favorite: favorite))
            case .note:
                let r = try v.getNote(id: id)
                guard r.favorite != favorite else { return false }
                try v.updateNote(id: id, input: NoteInput(title: r.title, body: r.body, favorite: favorite))
            case .card:
                let r = try v.getCard(id: id)
                guard r.favorite != favorite else { return false }
                var d = CardDraft(r)
                d.favorite = favorite
                try v.updateCard(id: id, input: d.input)
            case .identity:
                let r = try v.getIdentity(id: id)
                guard r.favorite != favorite else { return false }
                var d = IdentityDraft(r)
                d.favorite = favorite
                try v.updateIdentity(id: id, input: d.input)
            case .sshKey:
                let r = try v.getSshKey(id: id)
                guard r.favorite != favorite else { return false }
                try v.updateSshKey(id: id, title: r.title, notes: r.notes, favorite: favorite, comment: nil)
            }
            return true
        }
    }

    // MARK: Collections (ADR 0011 §5)

    /// Every collection in sidebar order, trashed ones flagged, each with its count of live items.
    public func collections() throws -> [CollectionRecord] { try call { try $0.collections() } }

    @discardableResult
    public func createCollection(name: String, icon: String, color: String) throws -> String {
        try call { try $0.createCollection(name: name, icon: icon, color: color) }
    }

    public func updateCollection(id: String, name: String, icon: String, color: String) throws {
        try call { try $0.updateCollection(id: id, name: name, icon: icon, color: color) }
    }

    /// Moves a collection to just after `after`, or to the top when `after` is nil.
    public func moveCollection(id: String, after: String?) throws { try call { try $0.moveCollection(id: id, after: after) } }
    public func trashCollection(id: String) throws { try call { try $0.trashCollection(id: id) } }
    public func restoreCollection(id: String) throws { try call { try $0.restoreCollection(id: id) } }
    public func deleteCollectionForever(id: String) throws { try call { try $0.deleteCollectionForever(id: id) } }

    /// Adds every item to each collection of `add` and removes it from each of `remove`, in one write per changed
    /// item. Returns how many items changed.
    @discardableResult
    public func setCollections(itemIDs: [String], add: [String], remove: [String]) throws -> Int {
        Int(try call { try $0.setCollections(itemIds: itemIDs, add: add, remove: remove) })
    }

    // MARK: Account history (#35)

    /// The past values of a login's fields (core: newest first per field, at most 32 each). Read-only.
    public func itemHistory(id: String) throws -> [HistoryEntryRecord] {
        try call { try $0.itemHistory(id: id) }
    }

    /// Sets one field of a login back to an old value. A normal edit: the value it replaces becomes history.
    public func restoreHistoryValue(id: String, field: HistoryFieldRecord, value: String) throws {
        try call {
            let record = try $0.get(id: id)
            try $0.update(id: id, input: AccountHistory.restoreInput(from: record, field: field, value: value))
        }
    }

    /// "Save account history": one setting for the whole vault, synced to every device (ADR 0010 B). On by default.
    public func accountHistoryEnabled() throws -> Bool { try call { try $0.accountHistoryEnabled() } }

    /// Turns "Save account history" on or off for every device. Off: values written from now on are not kept once
    /// replaced (on devices that have this version); history already kept stays.
    public func setAccountHistory(_ on: Bool) throws { try call { try $0.setAccountHistory(on: on) } }

    /// "Delete existing history…" (ADR 0010 C): removes every replaced value from the history of every login. Needs
    /// the master password; a wrong one counts toward the same back-off as unlocking.
    public func deleteAccountHistory(password: String) throws {
        try call { try $0.deleteAccountHistory(password: password) }
    }

    /// "Remove this and older values" (ADR 0010 D): the value `entry` names and every older value of its field.
    public func removeHistoryValueAndOlder(id: String, entry: HistoryValue, password: String) throws {
        try call {
            try $0.removeHistoryValueAndOlder(
                password: password, id: id, field: entry.field, writeHlc: entry.writeHLC, deviceId: entry.deviceID)
        }
    }

    // MARK: Generator history (#26)

    /// The last 50 generated values this device remembers, newest first. Local: never synced.
    public func generatorHistory() throws -> [GeneratorEntryRecord] { try call { try $0.generatorHistory() } }

    /// Remembers a value the person copied or used.
    public func recordGenerated(_ value: String, kind: GeneratorKindRecord) throws {
        try call { try $0.recordGenerated(value: value, kind: kind) }
    }

    public func clearGeneratorHistory() throws { try call { try $0.clearGeneratorHistory() } }

    // MARK: Passkeys

    /// Stored passkeys that can answer a request for `rpId`; an empty `allowCredentials` allows all.
    public func passkeyCandidates(
        caller: PasskeyCaller, rpId: String, allowCredentials: [Data] = []
    ) throws -> [PasskeyCandidate] {
        try call {
            try $0.passkeyCandidates(caller: caller, rpId: rpId, allowCredentials: allowCredentials)
        }
    }

    /// Creates a passkey and stores it on a login (new, matching, or `input.attachTo`).
    public func passkeyRegister(
        caller: PasskeyCaller, _ input: PasskeyCreateInput
    ) throws -> PasskeyRegistration {
        try call { try $0.passkeyRegister(caller: caller, input: input) }
    }

    /// Signs an assertion with the passkey stored on login `itemId`.
    public func passkeyAssert(
        caller: PasskeyCaller, rpId: String, itemId: String, clientDataHash: Data,
        userVerified: Bool, userVerificationRequired: Bool = false
    ) throws -> PasskeyAssertion {
        try call {
            try $0.passkeyAssert(
                caller: caller, rpId: rpId, itemId: itemId, clientDataHash: clientDataHash,
                userVerified: userVerified, userVerificationRequired: userVerificationRequired)
        }
    }

    /// Removes the passkey from a login, keeping the login.
    public func passkeyRemove(itemId: String) throws { try call { try $0.passkeyRemove(itemId: itemId) } }

    // MARK: Import and export

    /// Reads and parses an import file in the core; the file's bytes never reach Swift. Needs no
    /// unlocked vault. A `.keylet` archive needs `password`. Slow for archives (Argon2), hence an actor call.
    public func readImport(path: String, password: String?) throws -> ImportPreview {
        do { return ImportPreview(try readImportFile(path: path, password: password)) } catch { throw VaultError(error) }
    }

    /// Adds the previewed logins and passkeys in one write. The preview is used up either way.
    public func commitImport(_ preview: ImportPreview) throws -> ImportResult {
        try call { try $0.importCommit(pending: preview.pending) }
    }

    /// Writes the vault to `toPath` (created 0600, never overwritten). The master password is checked
    /// in the core; a wrong one is `.wrongPassword`. `exportPassword` is for `.keyletArchive` only.
    public func export(
        toPath path: String, format: ExportFormat, masterPassword: String, exportPassword: String?
    ) throws -> ExportSummary {
        try call {
            try $0.exportToFile(
                path: path, format: format, masterPassword: masterPassword, exportPassword: exportPassword)
        }
    }

    private func call<T>(_ body: (KeyletVault) throws -> T) throws -> T {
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

    /// The `clientDataJSON` for a web caller; hash it with SHA-256 for the passkey calls.
    public static func passkeyClientDataJSON(
        _ ceremony: PasskeyCeremony, challenge: Data, caller: PasskeyCaller
    ) throws -> String {
        do {
            return try passkeyClientDataJson(
                ceremony: ceremony, challenge: challenge, caller: caller)
        } catch { throw VaultError(error) }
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

/// Outcome of a sync round.
public struct SyncReport: Equatable, Sendable {
    public let segmentsDownloaded: UInt32
    public let recordsReceived: UInt32
    public let segmentsUploaded: UInt32
    public let finished: Bool
    /// Another device asked this one to lock, and it did (or will once the admin sheet closes).
    public let lockedFrom: RemoteLock?
    /// The round ended and the vault locked itself, as "Lock this device too" asked.
    public let lockedSelf: Bool
    /// This device holds a wipe order.
    public let wipeOrdered: Bool
    /// This device wiped itself in this round.
    public let wipedSelf: Bool
    /// Removed devices that reported they wiped themselves in this round.
    public let wipedReports: UInt32

    init(_ r: SyncReportRecord) {
        segmentsDownloaded = UInt32(truncatingIfNeeded: r.segmentsDownloaded)
        recordsReceived = UInt32(truncatingIfNeeded: r.recordsReceived)
        segmentsUploaded = UInt32(truncatingIfNeeded: r.segmentsUploaded)
        finished = r.finished
        lockedFrom = r.lockedFrom.map(RemoteLock.init)
        lockedSelf = r.lockedSelf
        wipeOrdered = r.wipeOrdered
        wipedSelf = r.wipedSelf
        wipedReports = r.wipedReports
    }
}

/// A remote lock this device obeyed: which device asked, and when (this device's clock).
public struct RemoteLock: Equatable, Sendable {
    public let deviceID: Data
    /// The sender's name as this device knew it.
    public let deviceName: String?
    public let at: Date

    public init(deviceID: Data, deviceName: String?, at: Date) {
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.at = at
    }

    init(_ r: RemoteLockRecord) {
        self.init(
            deviceID: r.deviceId, deviceName: r.deviceName,
            at: Date(timeIntervalSince1970: TimeInterval(r.atMs) / 1000))
    }
}

/// A joiner's device keys and the record to give the sponsor. Keys are secret and never printed.
public struct JoinRequest: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let deviceKeys: Data
    public let record: Data
    /// Where this device's post-quantum seeds were made, under a pending name until it joins.
    let pqKeys: PqKeyStores
    let pqStore: KeychainPqKeyStore
    public var description: String { "JoinRequest(deviceKeys: <redacted>, record: \(record.count) bytes)" }
    public var debugDescription: String { description }
}
