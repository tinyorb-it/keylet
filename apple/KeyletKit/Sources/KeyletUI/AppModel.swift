import Foundation
import Observation
import CryptoKit
import SwiftUI
import KeyletKit

/// Where an export landed. `isTemporary` files live in a private temp folder that `finishExport()` removes.
public struct ExportOutcome: Sendable {
    public let fileURL: URL
    public let summary: ExportSummary
    public let isTemporary: Bool
}

public enum CopyKind: Sendable { case password, username, code, privateKey }

/// What the last copy was, so views can flash "Copied" and VoiceOver can announce it.
public struct CopyEvent: Equatable, Sendable {
    public let id = UUID()
    public let itemID: String
    public let kind: CopyKind
    /// False when the copy came from the keyboard, so the "Copied" change is instant (The Silent Keyboard Rule).
    public let animated: Bool

    public init(itemID: String, kind: CopyKind, animated: Bool = true) {
        self.itemID = itemID
        self.kind = kind
        self.animated = animated
    }
}

/// The one thing the editor is asked to do.
public enum EditorRequest: Identifiable, Hashable, Sendable {
    /// A new login (what ⌘N and the original + button make).
    case new
    /// A new item of another kind (the + menu).
    case newKind(ItemKind)
    case edit(String)
    public var id: String {
        switch self {
        case .new: "new"
        case .newKind(let kind): "new-\(kind.singular)"
        case .edit(let id): "edit-\(id)"
        }
    }

    /// The kind a new-item request makes; nil for an edit (the item says).
    public var newItemKind: ItemKind? {
        switch self {
        case .new: .login
        case .newKind(let kind): kind
        case .edit: nil
        }
    }
}

/// The one thing the collection editor is asked to do.
public enum CollectionEditorRequest: Identifiable, Hashable, Sendable {
    case new
    case edit(String)
    public var id: String {
        switch self {
        case .new: "new-collection"
        case .edit(let id): "edit-collection-\(id)"
        }
    }
}

/// A request to show the Recovery Kit flow from Settings.
public enum RecoveryKitRequest: Identifiable, Hashable, Sendable {
    /// The vault has no kit yet.
    case setUp
    /// Replace the current kit.
    case replace
    /// "Make a new Recovery Kit" for an upgraded vault (ADR 0013 V6).
    case chain
    public var id: String {
        switch self {
        case .setUp: "set-up"
        case .replace: "replace"
        case .chain: "chain"
        }
    }
}

/// Where Keylet Sync stands, for Settings and the menu.
public enum SyncStatus: Equatable, Sendable {
    /// No sync server is set.
    case off
    case idle
    case syncing
    case synced(Date)
    /// A plain-words reason.
    case failed(String)
}

/// UI state on top of `VaultService`: vault phase, the item list, copy, back-off and auto-lock.
/// Holds no passwords. Anything decrypted is cleared on `lock()`.
@MainActor @Observable
public final class AppModel {
    /// `removed`: another device removed this one and it erased its copy (ADR 0008 §3); the app shows
    /// "This device was removed from the vault" until the person moves on to setting up again.
    public enum Phase: Equatable, Sendable { case starting, noVault, locked, unlocked, removed }

    public private(set) var phase: Phase = .starting {
        didSet { if phase != oldValue { onPhaseChange?(phase) } }
    }
    /// Called on every phase change (the browser bridge follows lock and unlock through it).
    @ObservationIgnored public var onPhaseChange: ((Phase) -> Void)?
    /// Settings › Agents, when the Agent Bridge runs (ADR 0009). Set once at launch.
    #if os(macOS)
    @ObservationIgnored public var agents: AgentsModel?
    #endif
    /// The browser extension channel (macOS app); Settings › Browser lists its paired browsers.
    @ObservationIgnored public var extensionBridge: ExtensionBridge? {
        didSet { pushExtensionPreferences() }
    }
    /// Hands Settings › Autofill (blocked sites, inline list) to the browser bridge.
    private func pushExtensionPreferences() {
        extensionBridge?.setPreferences(settings.extensionPreferences)
    }

    /// Fills, copies and passkey sign-ins per login (ADR 0006 §8); orders the Pocket's site section.
    @ObservationIgnored public let usage: ItemUsageStore
    /// The site the user is on in a paired browser, resolved when the Pocket opens (§8). Nil: no site.
    public private(set) var currentSite: BrowserSite?
    /// The Pocket's site section for `currentSite`.
    public private(set) var siteSections = SiteSections.empty
    /// Live items in display order (favourites first). Cleared on lock.
    public private(set) var items: [ItemSummary] = []
    public private(set) var trashedItems: [ItemSummary] = []
    /// Every collection in sidebar order, trashed ones included (flagged), each with its count of live items.
    public private(set) var collections: [CollectionRecord] = []
    /// What the "other devices may not show this yet" notice says, while it is on screen (ADR 0011 §7).
    public var newTypesNotice: NewTypesNotice?
    /// The id of the item just made, so the vault window can select it (a new SSH key shows its public key and
    /// fingerprint right away). The window clears it once it has looked.
    public var revealRequest: String?
    /// Every device the vault knows, this device first. Cleared on lock.
    public private(set) var devices: [DeviceSummary] = []
    /// Vault protection (ADR 0013): where this device is in the upgrade. Nil while locked.
    public private(set) var protection: VaultProtection?
    /// The post-quantum device list (empty before the upgrade).
    public private(set) var chainDevices: [ChainDevice] = []
    /// The "removed automatically" notice was dismissed this session.
    public private(set) var removedNoticeDismissed = false
    /// ADR 0013 3g (O1): the "previous master password" prompt was answered or put off this session.
    public private(set) var earlierPasswordDismissed = false
    /// ADR 0013 3g (O3): a device was removed this session and the "change your master password" notice is up.
    public private(set) var passwordChangeSuggested = false
    /// ADR 0003 §9: devices let into the vault that weren't seen to finish joining. Kept across a lock, until the
    /// device finishes or is removed, or this device opens another vault.
    public private(set) var unfinishedJoins: Set<Data> = []
    /// ADR 0003 §9: devices whose removal began and may not have been saved. Kept across a lock, until a removal
    /// succeeds or an unlock shows that it was saved.
    public private(set) var unfinishedRemovals: Set<Data> = []
    /// ADR 0003 §9: adding a device broke off and the vault couldn't say which device, if any, it added.
    public private(set) var deviceMayHaveBeenAdded = false
    /// True while Argon2 or another vault call is running off the main actor.
    public private(set) var isWorking = false
    public private(set) var errorMessage: String?
    public private(set) var lockedOutUntil: Date?
    public private(set) var lastCopy: CopyEvent?
    /// Increments on every write to the clipboard; drives haptic feedback.
    public private(set) var copyTick = 0
    /// Changes on every lock so views can drop any state they derived from decrypted data.
    public private(set) var sessionID = UUID()

    /// False when this device's keys are missing or don't match, so the vault is read-only (ADR 0003 §10).
    public private(set) var canEdit = true
    /// True when the vault has a Recovery Kit. Assumed true until checked so no warning flashes.
    public private(set) var hasRecovery = true
    /// "Save account history", the vault-wide setting (ADR 0010 B). Read with the list, so a change synced from
    /// another device shows up on the next refresh. On until read.
    public private(set) var accountHistoryOn = true
    /// Bumped when history was deleted, so an open detail pane reloads even though no login's own time changed.
    public private(set) var historyRevision = 0
    /// Set by Settings (macOS shows it in the vault window); the flow itself lives in view state.
    public var recoveryKitRequest: RecoveryKitRequest?
    /// The "Add a device" flow while the Devices screen shows it (the button's action; cleared on lock).
    public private(set) var addDevice: AddDeviceModel?
    /// True while the Devices screen shows its "Add a device" step.
    public var addDeviceRequested: Bool { addDevice != nil }
    /// Set by the Mac toolbar and View menu to show the Devices page in the vault window; cleared on lock.
    public var devicesPageRequested = false
    /// When each other device was last seen up to date by this one (device id to time), kept across launches.
    public private(set) var devicesLastSeen: [Data: Date] = [:]
    /// Set by Settings on the Mac to show Change Password in the vault window.
    public var changePasswordRequested = false
    /// Set by Settings on the Mac to show Import / Export in the vault window.
    public var importRequested = false
    public var exportRequested = false
    /// Set by the Mac Vault menu to show the Password Generator in the vault window.
    public var generatorRequested = false
    #if DEBUG
    /// DEBUG only (`--import-path`, `--export-path`): skip the file picker / save panel in UI tests.
    public var debugImportURL: URL?
    #if DEBUG
    /// `--pocket-site URL`: the site the Pocket shows when no browser reports one.
    public var debugSite: BrowserSite?
    #endif
    public var debugExportURL: URL?
    /// DEBUG only (`--show-recovery-kit`): opens onboarding at the kit step with this kit.
    public var debugOnboardingKit: String?
    #endif

    /// Set by ⌘N and the + menu; the vault window presents the editor when it sees this.
    public var editorRequest: EditorRequest?
    /// Set by the sidebar's Collections section and the "+" menu; the vault window presents the collection editor.
    public var collectionEditorRequest: CollectionEditorRequest?
    /// Set by the Item menu (macOS); the detail view shows its one "Delete this login forever?" dialog for this id.
    /// A fresh token each time, so a repeat request for the same id still registers as a change.
    public var deleteForeverRequest: DeleteForeverRequest?
    /// Set by the Vault menu and the Trash toolbar button (macOS); the vault window shows the one confirmation.
    public var emptyTrashRequested = false
    public struct DeleteForeverRequest: Equatable, Sendable {
        public let id: String
        let token = UUID()
        public init(id: String) { self.id = id }
    }
    /// Bumped by ⌘F; search fields focus themselves when it changes.
    public private(set) var findTick = 0

    public let settings: KeyletSettings
    public let service: VaultService
    /// Joining another device's vault: this device's keys while the pairing runs (see `JoinDeviceModel`).
    @ObservationIgnored var joinRequest: JoinRequest?
    /// What moving to another device's vault did, in a sentence to show once.
    public var vaultMoveMessage: String? {
        didSet { vaultMoveTitle = nil }
    }
    /// The title for `vaultMoveMessage` when it isn't the replace one.
    public private(set) var vaultMoveTitle: String?

    // MARK: Earlier vaults (ADR 0014)

    /// The vaults this device used before, newest first.
    public private(set) var previousVaults: [PreviousVault] = []
    /// Slot id to the guess counter's key: the kept vault's id, or the slot id if its file can't be read.
    private var previousVaultKeys: [UUID: String] = [:]
    /// Wrong passwords per kept vault. In memory only; a lock or an ordinary unlock never clears them.
    private var restoreBackoffs: [String: UnlockBackoff] = [:]
    @ObservationIgnored private var isRestoring = false
    #if os(macOS)
    /// Website icons for lists, details and the Pocket (encrypted per-domain cache; see `SiteIconService`).
    public let siteIcons: SiteIconLoader
    #endif
    @ObservationIgnored private let clipboard: any Clipboard
    /// Asks Touch ID before an SSH private key is copied (ADR 0011 §11). Replaced by a fake in tests.
    @ObservationIgnored private let authenticator: any LocalAuthenticator
    @ObservationIgnored private let now: @MainActor () -> Date
    /// When the Mac started (injected so tests can "restart" it).
    @ObservationIgnored private let bootTime: @MainActor () -> Date?
    @ObservationIgnored private let monotonic: @MainActor () -> ContinuousClock.Instant
    /// When the master password was last typed correctly (unlock, recovery, or a check), by the monotonic clock.
    @ObservationIgnored private var authenticatedAt: ContinuousClock.Instant?
    @ObservationIgnored private var backoff = UnlockBackoff()
    /// Parsed import waiting for confirmation; `lock()` discards it.
    @ObservationIgnored private var pendingImport: ImportPreview?
    /// Bumped when the import sheet closes, so a read still in flight is dropped when it lands.
    private var importGeneration = 0
    /// Temp folder holding the last export made without a destination; `finishExport()` / `lock()` remove it.
    @ObservationIgnored private var pendingExportDirectory: URL?
    /// Set by `readImport` when the file is a `.keylet` archive that needs its password (and none, or none
    /// yet, was given). The view should then ask for the password and call `readImport` again. It is
    /// reset at the start of every `readImport`; no error message is set for this case.
    public private(set) var importNeedsPassword = false
    @ObservationIgnored private var lastActivity: Date
    /// When the vault was last unlocked; the "Stay unlocked" session limit counts from here.
    @ObservationIgnored private var unlockedAt: Date?
    @ObservationIgnored private var started = false
    /// True while the vault is open in the service but the UI is still on a step that must finish
    /// first (the Recovery Kit after creating a vault, or after recovering). A lock ends it.
    @ObservationIgnored private var sessionHeld = false
    @ObservationIgnored private var idleTask: Task<Void, Never>?
    /// The in-flight `service.lock()`; unlock waits for it so a quick re-unlock can't race it.
    @ObservationIgnored private var pendingLock: Task<Void, Never>?
    @ObservationIgnored private let syncTransport: any HTTPTransport
    @ObservationIgnored private let syncSettings: SyncSettings
    @ObservationIgnored private var isSyncing = false
    /// The one in-flight sync round, however it was started; `lock()` cancels it.
    @ObservationIgnored private var activeSync: Task<SyncReport, any Error>?
    @ObservationIgnored private var syncRun: UUID?
    /// Every round that has not returned yet, cancelled ones too: a restore waits for all of them.
    @ObservationIgnored private var syncRounds: [UUID: Task<SyncReport, any Error>] = [:]
    @ObservationIgnored private var syncLoopTask: Task<Void, Never>?
    @ObservationIgnored private var syncDebounceTask: Task<Void, Never>?

    public private(set) var syncStatus: SyncStatus = .off

    // MARK: Remote lock state (ADR 0008)

    /// "Locked from <device>": another device locked this one. Shown on the unlock screen until the next unlock.
    public private(set) var remoteLockNotice: RemoteLock?
    /// What the last "Lock all devices" did, in one sentence for the line under the button.
    public private(set) var lockAllMessage: String?
    /// Called when another device locks this one, before the lock (the Mac closes the Pocket).
    @ObservationIgnored public var onRemoteLock: (() -> Void)?
    /// The clipboard write a remote lock clears if it is still there.
    @ObservationIgnored private var lastClipboardToken: Int?

    // MARK: Quick unlock state (macOS only in effect; plain values so @Observable tracks them)

    /// Raw names of the quick-unlock methods enabled for this vault.
    private var quickUnlockRaw: Set<String> = []
    /// True after a password change turned quick unlock off, so Settings can say to turn it back on.
    public private(set) var quickUnlockNeedsReenable = false
    /// Longest the master password may go unasked while quick unlock is on (ADR 0005 section 3).
    public static let quickUnlockMaxAge: TimeInterval = 14 * 24 * 60 * 60

    /// False when the master password was never typed here or not within 14 days: quick unlock is then not offered.
    public var quickUnlockAllowed: Bool {
        guard let last = settings.lastPasswordUnlock else { return false }
        let age = now().timeIntervalSince(last)
        return age <= Self.quickUnlockMaxAge && !needsPasswordAfterRestart
    }

    /// "Require master password after restart" is on and the Mac restarted since the password was last typed.
    public var needsPasswordAfterRestart: Bool {
        !RestartPolicy.allowsQuickUnlock(
            required: settings.requireMasterAfterRestart, stored: settings.lastPasswordUnlockBoot, current: bootTime())
    }

    /// The master password was just typed: the 14-day clock and the boot session both restart from now.
    private func recordPasswordUnlock() {
        settings.lastPasswordUnlock = now()
        settings.lastPasswordUnlockBoot = bootTime()
    }

    /// Quick unlock is on for some method but lapsed: the unlock screen says the password is needed.
    public var quickUnlockLapsed: Bool { !quickUnlockRaw.isEmpty && !quickUnlockAllowed }

    #if os(macOS)
    /// Enabled methods for this vault.
    public var quickUnlock: Set<QuickUnlockMethod> { Set(quickUnlockRaw.compactMap(QuickUnlockMethod.init(rawValue:))) }
    private var quickStore: QuickUnlockStore { QuickUnlockStore(directory: service.quickUnlockDirectory) }
    #endif

    /// A server for this session only (DEBUG `--sync-server`); it wins over the saved setting and is
    /// never written to `UserDefaults`, which a Release build of the same app shares.
    public var syncServerOverride: URL? {
        didSet {
            if let url = syncServerOverride, !SyncSettings.isAllowed(url) { syncServerOverride = nil; return }
            serverChanged()
        }
    }

    /// The Keylet Sync server (https, or http on the user's own network); nil turns sync off. Setting
    /// one saves it, drops any session override and syncs right away if unlocked.
    public var syncServer: URL? {
        get {
            access(keyPath: \.syncServer)
            return syncServerOverride ?? syncSettings.serverURL
        }
        set {
            syncServerOverride = nil
            withMutation(keyPath: \.syncServer) { try? syncSettings.setServerURL(newValue) }
            serverChanged()
        }
    }

    private func serverChanged() {
        if syncServer == nil {
            syncStatus = .off
        } else {
            if syncStatus == .off { syncStatus = .idle }
            if phase == .unlocked { Task { [weak self] in await self?.syncNow() } }
        }
    }

    public init(
        service: VaultService,
        settings: KeyletSettings = KeyletSettings(),
        clipboard: any Clipboard,
        now: @escaping @MainActor () -> Date = { Date() },
        monotonic: @escaping @MainActor () -> ContinuousClock.Instant = { .now },
        syncTransport: any HTTPTransport = URLSessionTransport(),
        syncSettings: SyncSettings = SyncSettings(),
        usage: ItemUsageStore = ItemUsageStore(),
        authenticator: any LocalAuthenticator = BiometricAuthenticator(),
        bootTime: @escaping @MainActor () -> Date? = { BootClock.current() }
    ) {
        self.bootTime = bootTime
        self.authenticator = authenticator
        self.usage = usage
        self.syncTransport = syncTransport
        self.syncSettings = syncSettings
        self.syncStatus = syncSettings.serverURL == nil ? .off : .idle
        self.service = service
        self.settings = settings
        #if os(macOS)
        self.siteIcons = SiteIconLoader(
            directory: service.quickUnlockDirectory.appending(path: "site-icons", directoryHint: .isDirectory),
            settings: settings)
        #endif
        self.clipboard = clipboard
        self.now = now
        self.monotonic = monotonic
        self.lastActivity = now()
        settings.onExtensionPreferencesChange = { [weak self] in self?.pushExtensionPreferences() }
    }

    // MARK: Lifecycle

    /// Works out whether there is a vault. Safe to call more than once.
    public func start() async {
        guard !started else { return }
        started = true
        phase = await service.vaultExists ? .locked : .noVault
        #if os(macOS)
        await refreshQuickUnlock()
        if phase == .locked, quickUnlockAllowed, quickUnlock.contains(.macLogin) {
            await quickUnlock(.macLogin)
        }
        #endif
    }

    public func clearError() { errorMessage = nil }

    /// Creates the vault and goes straight to the unlocked app. Returns the Recovery Kit text, which
    /// the caller must not keep (onboarding uses `beginVault` so it can show the kit first).
    @discardableResult
    public func createVault(password: String) async -> String? {
        guard let kit = await beginVault(password: password) else { return nil }
        await completeHeldSession()
        return kit
    }

    /// Creates the vault but stays on the setup screen so the Recovery Kit can be shown once.
    /// The kit text goes to the caller's view state only. Call `completeOnboarding()` afterwards.
    public func beginVault(password: String) async -> String? {
        guard phase == .noVault, !isWorking else { return nil }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        do {
            let kit = try await service.create(password: password)
            forgetDeviceMarks()
            sessionHeld = true
            hasRecovery = true
            authenticatedAt = monotonic()
            recordPasswordUnlock()
            return kit
        } catch {
            errorMessage = message(for: error)
            return nil
        }
    }

    /// Leaves the setup screen for the unlocked app (after the kit step).
    public func completeOnboarding() async { await completeHeldSession() }

    /// Forgot the master password: sets a new one from the Recovery Kit. The app stays on the
    /// recovery screen so it can offer a new kit; call `completeRecovery()` afterwards.
    /// Returns `nil` on success, or the error (also shown via `errorMessage`).
    public func recover(kit: String, newPassword: String) async -> VaultError? {
        guard phase == .locked, !isWorking else { return .locked }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        await pendingLock?.value
        do {
            try await service.recover(kit: kit, newPassword: newPassword)
            backoff.recordSuccess()
            lockedOutUntil = nil
            sessionHeld = true
            authenticatedAt = monotonic()
            recordPasswordUnlock()
            return nil
        } catch {
            errorMessage = message(for: error)
            return (error as? VaultError) ?? .internalFailure(String(describing: type(of: error)))
        }
    }

    public func completeRecovery() async { await completeHeldSession() }

    private func completeHeldSession() async {
        guard sessionHeld else { return }
        sessionHeld = false
        await enterUnlocked()
    }

    // MARK: Recovery Kit rotation

    /// How long a typed master password counts as proof for showing a new Recovery Kit.
    public static let recentAuthenticationWindow: Duration = .seconds(120)

    /// True if the vault was unlocked or recovered (or the password re-checked) within the last two minutes.
    public var isRecentlyAuthenticated: Bool {
        guard let at = authenticatedAt else { return false }
        return at.duration(to: monotonic()) < Self.recentAuthenticationWindow
    }

    /// Checks the master password for a sensitive action. Runs off the main actor; on success the
    /// recent-authentication window restarts. Failures use the same message and back-off as unlock.
    public func verifyPassword(_ password: String) async -> Bool {
        guard !isWorking else { return false }
        errorMessage = nil
        guard remainingLockout() == 0 else { return false }
        isWorking = true
        defer { isWorking = false }
        do {
            if try await service.verifyPassword(password) {
                backoff.recordSuccess()
                lockedOutUntil = nil
                authenticatedAt = monotonic()
                return true
            }
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultError.wrongPassword.errorDescription
        } catch {
            handle(error)
        }
        return false
    }

    /// Starts a new Recovery Kit and returns its text, for view state only. The current kit keeps
    /// working until `commitRecoveryRotation()`. `password` is the master password (nil only right
    /// after a recovery).
    public func beginRecoveryRotation(password: String?) async -> String? {
        errorMessage = nil
        await pendingLock?.value
        do {
            return try await service.beginRecoveryRotation(password: password)
        } catch {
            handle(error)
            return nil
        }
    }

    /// Makes the pending kit the real one; the old kit stops working. Returns false on failure.
    public func commitRecoveryRotation() async -> Bool {
        errorMessage = nil
        await pendingLock?.value
        do {
            try await service.commitRecoveryRotation()
            hasRecovery = true
            return true
        } catch {
            handle(error)
            return false
        }
    }

    /// Changes the master password. The old one is checked in the core, off the main actor; a wrong one
    /// uses the same message and back-off as unlock. On success the change is synced promptly so other
    /// devices get it. Returns `nil` on failure (the reason is in `errorMessage`).
    public func changePassword(old: String, new: String) async -> PasswordChangeReport? {
        guard !isWorking else { return nil }
        errorMessage = nil
        guard remainingLockout() == 0 else { return nil }
        isWorking = true
        defer { isWorking = false }
        do {
            let report = try await service.changePassword(old: old, new: new)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            recordPasswordUnlock()
            #if os(macOS)
            // The unlock secret changed with the password, so every wrap is stale.
            if !quickUnlockRaw.isEmpty, let id = await vaultIDForQuickUnlock() {
                quickStore.disableAll(vaultID: id)
                quickUnlockNeedsReenable = true
            }
            await refreshQuickUnlock()
            #endif
            passwordChangeSuggested = false
            scheduleSync()
            return report
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultError.wrongPassword.errorDescription
        } catch {
            handle(error)
        }
        return nil
    }

    // MARK: Import and export

    public var canImport: Bool { phase == .unlocked && canEdit }

    /// Reads an import file in the core (the file's bytes never reach Swift). Uses file coordination so
    /// iCloud and File Provider files are downloaded first. Returns nil on failure; if the file is an
    /// archive that needs a password, `importNeedsPassword` becomes true and `errorMessage` stays nil.
    public func readImport(from url: URL, password: String?) async -> ImportPreview? {
        errorMessage = nil
        importNeedsPassword = false
        let generation = importGeneration
        let session = sessionID
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let path = try await Self.coordinatedPath(for: url)
            let preview = try await service.readImport(path: path, password: password)
            // The sheet closed or the vault locked while the file was being read: drop what was parsed.
            guard generation == importGeneration, session == sessionID else {
                preview.discard()
                return nil
            }
            pendingImport?.discard()
            pendingImport = preview
            return preview
        } catch VaultError.archivePasswordRequired {
            importNeedsPassword = true
        } catch VaultError.archiveWrongPassword {
            // Stay on the password step so the user can try again. Never the master-password back-off.
            importNeedsPassword = true
            errorMessage = VaultError.archiveWrongPassword.errorDescription
        } catch {
            handle(error)
        }
        return nil
    }

    private nonisolated static func coordinatedPath(for url: URL) async throws -> String {
        try await Task.detached {
            var coordError: NSError?
            var result: String?
            NSFileCoordinator().coordinate(readingItemAt: url, options: [.withoutChanges], error: &coordError) {
                result = $0.path
            }
            if let coordError { throw VaultError.storage(coordError.localizedDescription) }
            guard let result else { throw VaultError.storage("The file could not be opened.") }
            return result
        }.value
    }

    /// Adds the previewed entries to the vault, then reloads the list and syncs.
    public func commitImport(_ preview: ImportPreview) async -> ImportResult? {
        errorMessage = nil
        defer { if pendingImport?.id == preview.id { pendingImport = nil } }
        do {
            let result = try await service.commitImport(preview)
            await refresh()
            scheduleSync()
            return result
        } catch {
            handle(error)
            return nil
        }
    }

    public func discardImport(_ preview: ImportPreview) {
        preview.discard()
        if pendingImport?.id == preview.id { pendingImport = nil }
    }

    /// The import sheet closed without importing: drops any parsed preview, including one still being read.
    public func cancelImport() {
        importGeneration &+= 1
        pendingImport?.discard()
        pendingImport = nil
        importNeedsPassword = false
    }

    /// Exports the vault after re-checking the master password (same message and back-off as unlock).
    /// With no `destination` the file goes to a private temp folder (mode 0700) as
    /// "Keylet Export <date>.<ext>"; call `finishExport()` when the person is done with it.
    public func export(
        format: ExportFormat, masterPassword: String, exportPassword: String?, to destination: URL? = nil
    ) async -> ExportOutcome? {
        guard !isWorking else { return nil }
        errorMessage = nil
        guard remainingLockout() == 0 else { return nil }
        isWorking = true
        defer { isWorking = false }
        finishExport()
        let session = sessionID
        var tempDir: URL?
        let target: URL
        do {
            if let destination {
                target = destination
            } else {
                let dir = FileManager.default.temporaryDirectory
                    .appending(path: "KeyletExport-\(UUID().uuidString)", directoryHint: .isDirectory)
                try FileManager.default.createDirectory(
                    at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                tempDir = dir
                let f = DateFormatter()
                f.locale = Locale(identifier: "en_US_POSIX")
                f.dateFormat = "yyyy-MM-dd"
                target = dir.appending(path: "Keylet Export \(f.string(from: Date())).\(format.fileExtension)")
            }
            let summary = try await service.export(
                toPath: target.path, format: format, masterPassword: masterPassword,
                exportPassword: exportPassword)
            // Locked while the export ran: don't leave the file behind for a later session.
            guard session == sessionID else {
                if let tempDir { try? FileManager.default.removeItem(at: tempDir) }
                return nil
            }
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            pendingExportDirectory = tempDir
            return ExportOutcome(fileURL: target, summary: summary, isTemporary: tempDir != nil)
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultError.wrongPassword.errorDescription
        } catch {
            handle(error)
        }
        if let tempDir { try? FileManager.default.removeItem(at: tempDir) }
        return nil
    }

    /// Deletes the temp folder of the last export made without a destination.
    public func finishExport() {
        if let dir = pendingExportDirectory { try? FileManager.default.removeItem(at: dir) }
        pendingExportDirectory = nil
    }

    /// Deletes every `KeyletExport-*` folder in the temp directory (best effort). Call at launch.
    public nonisolated static func sweepExportLeftovers() {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory
        guard let names = try? fm.contentsOfDirectory(atPath: tmp.path) else { return }
        for name in names where name.hasPrefix("KeyletExport-") {
            try? fm.removeItem(at: tmp.appending(path: name))
        }
    }

    #if DEBUG
    /// DEBUG only: gives `--seed-demo` a login that holds a passkey, through the real passkey API.
    public func debugSeedPasskey() async throws {
        let caller = PasskeyCaller.web(origin: "https://webauthn.io", topOrigin: nil, crossOriginAllowed: false)
        let json = try Generator.passkeyClientDataJSON(.create, challenge: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), caller: caller)
        let hash = Data(SHA256.hash(data: Data(json.utf8)))
        let input = PasskeyCreateInput(
            rpId: "webauthn.io", rpName: "WebAuthn.io",
            userHandle: Data((0..<16).map { _ in UInt8.random(in: 0...255) }),
            userName: "alex@example.com", userDisplayName: "Alex", algorithms: [-7],
            clientDataHash: hash, userVerified: true, userVerificationRequired: false,
            excludeCredentials: [], attachTo: nil)
        _ = try await service.passkeyRegister(caller: caller, input)
        await refresh()
    }
    #endif

    /// "Add a device" was pressed: show its step. Only an unlocked vault that can write may sponsor a device.
    /// The flow starts listening when its screen asks it to (`AddDeviceModel.start()`), not here.
    public func beginAddDevice() {
        guard phase == .unlocked, canEdit, addDevice == nil else { return }
        addDevice = AddDeviceModel(host: self)
    }

    /// Closes the step and its pairing, if one is open.
    public func endAddDevice() {
        addDevice?.cancel()
        addDevice = nil
    }

    /// Cancel or Esc on the step: closes it, or while a device is being added stops that and stays open to say
    /// how it ended.
    public func cancelAddDevice() {
        if let flow = addDevice, flow.isBusy { flow.cancel() } else { endAddDevice() }
    }

    /// Re-reads the device list. A failure keeps the list on screen.
    public func refreshDevices() async {
        guard phase == .unlocked else { return }
        let session = sessionID
        do {
            let fresh = try await service.devices()
            // A lock during the await already cleared the list; don't refill it on the locked screen.
            guard session == sessionID, phase == .unlocked else { return }
            devices = fresh
            noteSeen(fresh)
        } catch {
            guard session == sessionID else { return }
            handle(error)
        }
    }

    /// Removes another device and rotates the vault key. Same back-off rules as `changePassword`; on success
    /// the removal goes out promptly (ADR 0003 section 13).
    public func removeDevice(id: Data, password: String, lost: Bool) async -> DeviceRemoval {
        await remove([id]) { try await $0.removeDevice(id: id, password: password, lost: lost) }
    }

    /// Removes the devices `ids`, orders each to erase its copy and rotates the vault key, in one transaction
    /// (ADR 0008 §3). Same back-off rules as `removeDevice`; on success the order goes out promptly.
    public func wipeDevices(ids: [Data], password: String) async -> DeviceRemoval {
        guard !ids.isEmpty else { return .refused }
        return await remove(Set(ids)) { try await $0.wipeDevices(ids: ids, password: password) }
    }

    /// The one way a device is removed. ADR 0003 §9: a removal that broke off is marked and never called done or
    /// undone, and an answer that comes after a lock changes only the back-off and the marks.
    private func remove(_ ids: Set<Data>, _ call: (VaultService) async throws -> Void) async -> DeviceRemoval {
        guard !isWorking else { return .refused }
        errorMessage = nil
        guard remainingLockout() == 0 else { return .refused }
        isWorking = true
        defer { isWorking = false }
        let session = sessionID
        let result: DeviceRemoval
        do {
            try await call(service)
            passwordAccepted(session: session)
            unfinishedJoins.subtract(ids)
            unfinishedRemovals.subtract(ids)
            if session == sessionID { passwordChangeSuggested = true }
            result = .removed
        } catch DeviceChangeError.removalUnfinished(let broken) {
            unfinishedRemovals.formUnion(broken)
            result = .unfinished
        } catch VaultError.notFound where !unfinishedRemovals.isDisjoint(with: ids) {
            // Already gone from the list in memory, but the removal that did that may not be saved.
            result = .unfinished
        } catch {
            passwordCallFailed(error, session: session)
            result = .refused
        }
        guard session == sessionID else { return result }
        // Every error too: what is on screen must be what the vault says now. No sync after a broken-off
        // removal: an unlock has to show first what was saved.
        let shown = errorMessage
        await refreshDevices()
        await refreshProtection()
        if session == sessionID, errorMessage == nil { errorMessage = shown }
        if result == .removed { scheduleSync() }
        return result
    }

    /// The vault took the master password. After a lock only the back-off changes.
    private func passwordAccepted(session: UUID) {
        backoff.recordSuccess()
        lockedOutUntil = nil
        if session == sessionID { authenticatedAt = monotonic() }
    }

    /// A call that checks the master password failed. After a lock only the back-off changes: an old answer must
    /// not put words on, or lock, the session that came after.
    private func passwordCallFailed(_ error: any Error, session: UUID) {
        guard session != sessionID else { return handle(error) }
        switch error as? VaultError {
        case .wrongPassword?: backoff.recordFailure(at: now())
        case .tooManyAttempts(let ms)?: backoff.recordThrottle(retryAfter: TimeInterval(ms) / 1000, at: now())
        default: return
        }
        lockedOutUntil = backoff.lockedUntil
    }

    /// After an unlock the list is what was saved: a marked device that is no longer active was removed after
    /// all, so it is time for the master-password advice; one that still is keeps its mark.
    private func settleDeviceMarks() {
        guard !devices.isEmpty else { return }
        let active = Set(devices.lazy.filter { $0.status == .active }.map(\.id))
        if !unfinishedRemovals.isSubset(of: active) { passwordChangeSuggested = true }
        unfinishedRemovals.formIntersection(active)
        unfinishedJoins.formIntersection(active)
    }

    /// The marks belong to the vault that was open.
    private func forgetDeviceMarks() {
        unfinishedJoins = []
        unfinishedRemovals = []
        deviceMayHaveBeenAdded = false
    }

    /// "OK" on "A device may have been added."
    public func dismissDeviceMayHaveBeenAdded() { deviceMayHaveBeenAdded = false }

    /// Locks every other device (ADR 0008 §2): queues the request, sends it in a sync round now, then locks this
    /// device too when `includeSelf` ("Lock this device too", on by default). No password. At most once per 30 s.
    /// The outcome is in `lockAllMessage`.
    public func lockAllDevices(includeSelf: Bool) async {
        guard phase == .unlocked else { return }
        lockAllMessage = nil
        let queued: LockAllReport
        do {
            // The app locks itself after the round rather than asking the core to: a round already running when
            // this was queued may end before it sends the request.
            queued = try await service.lockAllDevices(includeSelf: false)
        } catch VaultError.tooManyAttempts(let ms) {
            let s = max(1, (ms + 999) / 1000)
            lockAllMessage = "You just locked all devices. Try again in \(s) \(s == 1 ? "second" : "seconds")."
            return
        } catch VaultError.readOnly {
            lockAllMessage = "This device can't lock the others: it isn't an active device of this vault."
            return
        } catch {
            handle(error)
            return
        }
        var sent = false
        if syncServer != nil {
            // Let a round already running finish, so this one is sure to carry the request.
            var spins = 0
            while isSyncing, let running = activeSync, spins < 100 {
                _ = await running.result
                await Task.yield()
                spins += 1
            }
            await syncNow()
            if case .synced = syncStatus { sent = true }
        }
        lockAllMessage = Self.lockAllSummary(queued, sent: sent, syncOn: syncServer != nil)
        if includeSelf, phase == .unlocked { lock() }
    }

    /// The line under "Lock all devices".
    nonisolated static func lockAllSummary(_ r: LockAllReport, sent: Bool, syncOn: Bool) -> String {
        let total = r.recipients + r.unconfirmed
        guard total > 0 else { return "There are no other devices to lock." }
        guard syncOn else { return "Turn on sync to lock your other devices." }
        var text = sent
            ? "Lock sent. Your other devices lock the next time they sync, within a minute when they're online."
            : "Lock queued. It goes out with the next sync."
        if r.unconfirmed > 0 {
            text += r.unconfirmed == 1
                ? " 1 device can't receive it yet."
                : " \(r.unconfirmed) devices can't receive it yet."
        }
        return text
    }

    /// Another device locked this one: clear a copied secret, close the Pocket, lock, and keep the notice for the
    /// unlock screen. The browser bridge follows the phase change and ends its sessions.
    private func obeyRemoteLock(_ notice: RemoteLock) async {
        _ = await service.takeRemoteLock()
        if let token = lastClipboardToken { clipboard.clearIfUnchanged(since: token) }
        lastClipboardToken = nil
        onRemoteLock?()
        lock()
        remoteLockNotice = notice
    }

    /// An admin sheet (remove, wipe, change password) opened or closed. While one is open a remote lock waits
    /// (ADR 0008 review S3), so a thief's lock loop can't interrupt the owner removing their device; closing it
    /// applies a waiting lock.
    public func adminSheetChanged(open: Bool) async {
        guard let waiting = await service.setAdminSheetOpen(open), !open else { return }
        await obeyRemoteLock(waiting)
    }

    /// This device erased its copy of the vault (ADR 0008 §3): drop every value, show the removed screen and send
    /// the signed report. `retry` runs the platform half again after it failed during unlock.
    private func enterRemoved(retry: Bool = false) async {
        lock()
        await pendingLock?.value
        if retry { try? await service.wipeThisDevice() }
        remoteLockNotice = nil
        forgetDeviceMarks()
        phase = .removed
        if let server = syncServer { await service.postWipedReport(server: server, transport: syncTransport) }
    }

    /// The removed screen's button: on to setting Keylet up again (a new vault, or joining the old one).
    public func acknowledgeRemoval() {
        guard phase == .removed else { return }
        phase = .noVault
    }

    /// Added under the wrong-password message on the unlock screen when sync is on.
    public static let syncedUnlockHint = "If you changed it on another device, this one still opens with the old password until it syncs."

    /// Drops a pending kit so the current one keeps working.
    public func cancelRecoveryRotation() async { await service.cancelRecoveryRotation() }

    /// Re-reads whether the vault has a Recovery Kit.
    public func refreshRecovery() async { hasRecovery = await service.hasRecovery }

    public func unlock(password: String) async {
        guard phase == .locked, !isWorking, remainingLockout() == 0 else { return }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        await pendingLock?.value
        do {
            try await service.unlock(password: password)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            recordPasswordUnlock()
            await enterUnlocked()
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            let base = VaultError.wrongPassword.errorDescription ?? ""
            errorMessage = syncServer == nil ? base : base + " " + Self.syncedUnlockHint
        } catch {
            if await removedDuringUnlock(error) { return }
            if !noteThrottle(error) { errorMessage = message(for: error) }
        }
    }

    /// The unlock found a wipe order for this device and the core erased the vault (or the vault was already
    /// erased). True if so; the removed screen is up.
    private func removedDuringUnlock(_ error: any Error) async -> Bool {
        let removed = (error as? VaultError) == .deviceRemoved
        let wiped = await service.isWiped
        guard removed || wiped else { return false }
        await enterRemoved(retry: !removed)
        return true
    }

    /// Seconds left before another unlock attempt is allowed.
    public func remainingLockout() -> TimeInterval { backoff.remaining(at: now()) }

    /// The words shown while attempts are refused.
    public static func lockoutMessage(seconds: Int) -> String {
        "Too many tries. Try again in \(seconds) second\(seconds == 1 ? "" : "s")."
    }

    /// Locks the vault and drops every decrypted value this model holds.
    public func lock() {
        dropSessionState()
        if phase == .unlocked || phase == .starting || sessionHeld { phase = .locked }
        sessionHeld = false
        let service = service
        pendingLock = Task { await service.lock() }
    }

    /// Everything held in memory for the open vault. `lock()` and a restore share it.
    private func dropSessionState() {
        idleTask?.cancel()
        idleTask = nil
        syncLoopTask?.cancel()
        syncLoopTask = nil
        syncDebounceTask?.cancel()
        syncDebounceTask = nil
        activeSync?.cancel()
        activeSync = nil
        syncRun = nil
        isSyncing = false
        if syncStatus == .syncing { syncStatus = .idle }
        items = []
        trashedItems = []
        collections = []
        newTypesNotice = nil
        revealRequest = nil
        collectionEditorRequest = nil
        devices = []
        protection = nil
        chainDevices = []
        removedNoticeDismissed = false
        earlierPasswordDismissed = false
        passwordChangeSuggested = false
        lastCopy = nil
        pendingImport?.discard()
        pendingImport = nil
        importNeedsPassword = false
        finishExport()
        editorRequest = nil
        recoveryKitRequest = nil
        changePasswordRequested = false
        endAddDevice()
        devicesPageRequested = false
        devicesLastSeen = [:]
        importRequested = false
        deleteForeverRequest = nil
        emptyTrashRequested = false
        exportRequested = false
        generatorRequested = false
        errorMessage = nil
        authenticatedAt = nil
        unlockedAt = nil
        sessionID = UUID()
        #if os(macOS)
        siteIcons.lock()
        #endif
        previousVaults = []
        previousVaultKeys = [:]
        canEdit = true
    }

    private func enterUnlocked() async {
        let session = sessionID
        canEdit = await service.canEdit
        // A lock during the await: the locked screen, also right after a join or setup.
        guard session == sessionID else {
            if phase == .noVault { phase = .locked }
            return
        }
        remoteLockNotice = nil
        lockAllMessage = nil
        phase = .unlocked
        #if os(macOS)
        openSiteIcons()
        #endif
        lastActivity = now()
        unlockedAt = lastActivity
        await refreshRecovery()
        await refresh()
        await refreshDevices()
        if session == sessionID { settleDeviceMarks() }
        await refreshProtection()
        await refreshPreviousVaults()
        startIdleWatch()
        startSyncLoop()
        #if os(macOS)
        await refreshQuickUnlock()
        #endif
    }

    #if os(macOS)
    /// Hands the icon cache this session's key material, off the main path: rows show letters until it is ready.
    private func openSiteIcons() {
        let session = sessionID
        Task { [weak self, service] in
            guard let secret = try? await service.unlockSecret(), let id = try? await service.vaultID() else { return }
            guard let self, session == self.sessionID, self.phase == .unlocked else { return }
            await self.siteIcons.unlock(secret: secret, vaultID: id)
        }
    }

    /// Settings › Show website icons.
    public func setShowSiteIcons(_ on: Bool) {
        settings.showSiteIcons = on
        siteIcons.settingChanged()
        if on { siteIcons.prune(hosts: (items + trashedItems).compactMap(\.primaryHost)) }
    }
    #endif

    /// For a vault just made by joining another device's vault: the service is already unlocked.
    public func vaultJoined() async {
        guard phase == .noVault else { return }
        forgetDeviceMarks()
        let session = sessionID
        // A joiner seals its own recovery wrap to the vault's Recovery Kit (ADR 0003 §11), so the
        // kit the sponsor's owner saved opens this device too; ask the vault rather than assume.
        hasRecovery = await service.hasRecovery
        guard session == sessionID else {
            if phase == .noVault { phase = .locked }
            return
        }
        authenticatedAt = monotonic()
        await enterUnlocked()
    }

    /// The vault on this device was replaced by another device's: drop everything held for the old one and
    /// open the new one with the password just typed.
    func reopenAfterReplacing(password: String) async {
        lock()
        await pendingLock?.value
        devicesLastSeen = [:]
        forgetDeviceMarks()
        await unlock(password: password)
    }

    /// The old vault could not be replaced and is back, locked.
    func lockAfterFailedReplace(_ message: String) {
        lock()
        errorMessage = message
    }

    // MARK: Restore a previous vault (ADR 0014)

    /// Re-reads the kept vaults.
    public func refreshPreviousVaults() async {
        guard phase == .unlocked else { return }
        let session = sessionID
        let vaults = await service.previousVaults()
        var keys: [UUID: String] = [:]
        for vault in vaults { keys[vault.id] = await guessKey(vault.id) }
        // A lock during the await already cleared the list.
        guard session == sessionID, phase == .unlocked else { return }
        previousVaults = vaults
        previousVaultKeys = keys
    }

    /// Until when guesses at this kept vault's password are refused.
    public func lockedOutUntil(forPrevious id: UUID) -> Date? {
        restoreBackoffs[previousVaultKeys[id] ?? id.uuidString]?.lockedUntil
    }

    /// Seconds left before another guess at this kept vault's password is allowed.
    public func remainingLockout(forPrevious id: UUID) -> TimeInterval {
        restoreBackoffs[previousVaultKeys[id] ?? id.uuidString]?.remaining(at: now()) ?? 0
    }

    private func guessKey(_ id: UUID) async -> String {
        await service.previousVaultID(id) ?? id.uuidString
    }

    /// Puts a kept vault back in use with its own master password; the open one is kept in its place.
    /// True when the vaults were swapped.
    @discardableResult
    public func restorePrevious(_ id: UUID, password: String) async -> Bool {
        guard phase == .unlocked, !isWorking else { return false }
        errorMessage = nil
        isWorking = true
        isRestoring = true
        defer {
            isWorking = false
            isRestoring = false
        }
        let session = sessionID
        let key = await guessKey(id)
        guard session == sessionID else { return false }
        previousVaultKeys[id] = key
        guard (restoreBackoffs[key]?.remaining(at: now()) ?? 0) == 0 else { return false }
        let made = previousVaults.first { $0.id == id }?.date
        endAddDevice()
        guard await stopSyncing(), session == sessionID else { return false }
        do {
            try await service.restorePrevious(id, password: password)
        } catch {
            isRestoring = false
            await restoreFailed(error, key: key, session: session)
            return false
        }
        restoreBackoffs[key] = nil
        forgetDeviceMarks()
        let message = RestoreVaultCopy.doneMessage(made)
        // Locked while the swap ran: the restored vault must be locked too.
        let lockedMeanwhile = session != sessionID
        if lockedMeanwhile {
            await pendingLock?.value
            await service.lock()
        } else {
            dropSessionState()
            syncStatus = .idle
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            recordPasswordUnlock()
        }
        vaultMoveMessage = message
        vaultMoveTitle = RestoreVaultCopy.doneTitle
        isRestoring = false
        if !lockedMeanwhile { await enterUnlocked() }
        return true
    }

    /// Stops syncing and waits for every round to return: one in flight holds the vault's file open.
    /// False if a round brought a wipe or a lock, which is then applied.
    private func stopSyncing() async -> Bool {
        syncLoopTask?.cancel()
        syncLoopTask = nil
        syncDebounceTask?.cancel()
        syncDebounceTask = nil
        activeSync = nil
        syncRun = nil
        isSyncing = false
        if syncStatus == .syncing { syncStatus = .idle }
        var reports: [SyncReport] = []
        for round in Array(syncRounds.values) {
            round.cancel()
            if case .success(let report) = await round.result { reports.append(report) }
        }
        // `syncNow` skips its own handling of a round we took over, so do it here.
        let wiped = await service.isWiped
        if wiped || reports.contains(where: \.wipedSelf) {
            await enterRemoved()
            return false
        }
        if let notice = reports.compactMap(\.lockedFrom).first, !(await service.isUnlocked) {
            await obeyRemoteLock(notice)
            return false
        }
        if reports.contains(where: \.lockedSelf) {
            lock()
            return false
        }
        return true
    }

    /// The restore did not happen. The service says whether the current vault is still open.
    private func restoreFailed(_ error: any Error, key: String, session: UUID) async {
        var text = message(for: error)
        // Only guesses at the kept vault count, never against the ordinary unlock back-off.
        if (error as? VaultError) == .wrongPassword {
            restoreBackoffs[key, default: UnlockBackoff()].recordFailure(at: now())
        } else if case VaultError.tooManyAttempts(let ms)? = error as? VaultError {
            restoreBackoffs[key, default: UnlockBackoff()].recordThrottle(retryAfter: TimeInterval(ms) / 1000, at: now())
            text = message(for: error)
        }
        let open = await service.isUnlocked
        if session != sessionID {
            await pendingLock?.value
            await service.lock()
            let quiet = (error as? VaultError) == .locked || (error as? VaultError) == .wrongPassword
            if !quiet { errorMessage = text }
        } else if !open {
            lockAfterFailedReplace(text)
        } else {
            errorMessage = text
            startSyncLoop()
            await refresh()
            await refreshPreviousVaults()
        }
    }

    // MARK: Quick unlock (macOS, ADR 0005)

    #if os(macOS)
    private func vaultIDForQuickUnlock() async -> String? {
        // Not cached: the vault can be replaced (recovery, joining), and the lookup is cheap.
        try? await service.vaultID()
    }

    /// Re-reads which methods are on for this vault.
    public func refreshQuickUnlock() async {
        guard phase != .noVault, let id = await vaultIDForQuickUnlock() else {
            quickUnlockRaw = []
            return
        }
        let store = quickStore
        quickUnlockRaw = Set(QuickUnlockMethod.allCases.filter { store.isEnabled($0, vaultID: id) }.map(\.rawValue))
    }

    /// Unlocks with a quick-unlock method. The Secure Enclave step runs off the main actor (it waits for
    /// Touch ID and runs PBKDF2). Does not open the recent-authentication window.
    public func quickUnlock(_ m: QuickUnlockMethod, pin: String? = nil) async {
        guard phase == .locked, !isWorking, quickUnlockAllowed else { return }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        await pendingLock?.value
        guard let id = await vaultIDForQuickUnlock() else { return }
        let store = quickStore
        var secret: Data
        do {
            secret = try await Task.detached {
                try store.unwrap(m, pin: pin, vaultID: id, reason: "Unlock Keylet")
            }.value
        } catch {
            await quickUnlockFailed(error, method: m)
            return
        }
        defer { Self.zero(&secret) }
        do {
            try await service.unlock(secret: secret)
            backoff.recordSuccess()
            lockedOutUntil = nil
            // No authenticatedAt: a quick unlock is not proof of the master password.
            await enterUnlocked()
        } catch VaultError.wrongPassword, VaultError.passwordRequired {
            store.disableAll(vaultID: id)
            await refreshQuickUnlock()
            errorMessage = "Your master password changed. Enter it once to turn quick unlock back on."
        } catch {
            if await removedDuringUnlock(error) { return }
            if !noteThrottle(error) { errorMessage = message(for: error) }
        }
    }

    private func quickUnlockFailed(_ error: any Error, method m: QuickUnlockMethod) async {
        guard let e = error as? QuickUnlockError else {
            errorMessage = message(for: error)
            return
        }
        switch e {
        case .cancelled, .unavailable: break
        case .notSet: await refreshQuickUnlock()
        case .biometryLockout: errorMessage = "Touch ID is locked. Use your master password."
        case .wrongPIN(let remaining):
            errorMessage = remaining == 1 ? "Wrong PIN. 1 try left." : "Wrong PIN. \(remaining) tries left."
        case .invalidPIN: errorMessage = "Enter your 4–8 digit PIN."
        case .invalidated:
            await refreshQuickUnlock()
            errorMessage = m == .pin
                ? "Too many wrong PINs. Use your master password."
                : "Quick unlock was turned off. Use your master password."
        }
    }

    /// Turns a method on. Needs the vault unlocked and the master password (same back-off as `verifyPassword`).
    public func enableQuickUnlock(_ m: QuickUnlockMethod, password: String, pin: String?) async -> Bool {
        guard phase == .unlocked, !isWorking else { return false }
        if m == .pin, !QuickUnlockPIN.isValid(pin ?? "") {
            errorMessage = "Enter your 4–8 digit PIN."
            return false
        }
        guard await verifyPassword(password) else { return false }
        guard phase == .unlocked else { return false }
        isWorking = true
        defer { isWorking = false }
        guard let id = await vaultIDForQuickUnlock() else {
            errorMessage = "Couldn't turn on quick unlock."
            return false
        }
        let store = quickStore
        var secret: Data
        do {
            secret = try await service.unlockSecret()
        } catch {
            handle(error)
            return false
        }
        defer { Self.zero(&secret) }
        let copy = secret
        do {
            try await Task.detached { try store.enable(m, secret: copy, pin: pin, vaultID: id) }.value
        } catch QuickUnlockError.invalidPIN {
            errorMessage = "Enter your 4–8 digit PIN."
            return false
        } catch QuickUnlockError.unavailable {
            errorMessage = "This isn't available on this Mac."
            return false
        } catch {
            errorMessage = "Couldn't turn on quick unlock."
            return false
        }
        recordPasswordUnlock()
        quickUnlockNeedsReenable = false
        await refreshQuickUnlock()
        return true
    }

    /// Turns a method off. No password needed.
    public func disableQuickUnlock(_ m: QuickUnlockMethod) {
        Task {
            if let id = await vaultIDForQuickUnlock() { quickStore.disable(m, vaultID: id) }
            await refreshQuickUnlock()
        }
    }

    /// The Mac was unlocked (screen unlock): opens the vault if macLogin is on.
    public func macDidUnlock() async {
        guard phase == .locked, quickUnlockAllowed else { return }
        await refreshQuickUnlock()
        if quickUnlock.contains(.macLogin) { await quickUnlock(.macLogin) }
    }

    private static func zero(_ data: inout Data) {
        data.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress { memset(base, 0, raw.count) }
        }
    }
    #endif

    // MARK: Sync

    /// One sync round. Does nothing when locked, when no server is set, or while another round runs.
    /// Failures only set `syncStatus`; they never raise an alert.
    public func syncNow() async {
        guard phase == .unlocked, !isSyncing, !isRestoring, let server = syncServer else { return }
        isSyncing = true
        syncStatus = .syncing
        let run = UUID()
        syncRun = run
        let service = service, transport = syncTransport
        let task = Task { try await service.sync(server: server, transport: transport) }
        activeSync = task
        syncRounds[run] = task
        let result = await task.result
        syncRounds[run] = nil
        // Locked (or locked and unlocked again) meanwhile: `lock()` already settled the status.
        guard syncRun == run else { return }
        isSyncing = false
        activeSync = nil
        guard phase == .unlocked else { syncStatus = .idle; return }
        switch result {
        case .success(let report):
            if report.wipedSelf {
                await enterRemoved()
                return
            }
            if let notice = report.lockedFrom, !(await service.isUnlocked) {
                await obeyRemoteLock(notice)
                return
            }
            if report.lockedSelf {
                lock()
                return
            }
            if report.recordsReceived > 0 || report.segmentsDownloaded > 0 { await refresh() }
            await refreshDevices()
            await refreshProtection()
            syncStatus = .synced(now())
        case .failure(let error):
            if error is CancellationError || task.isCancelled { syncStatus = .idle; return }
            if let e = error as? VaultError, e == .locked { syncStatus = .idle; return }
            syncStatus = .failed(message(for: error))
        }
    }

    private func startSyncLoop() {
        syncLoopTask?.cancel()
        syncLoopTask = Task { [weak self] in
            await self?.syncNow()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard let self, !Task.isCancelled else { return }
                await self.syncNow()
            }
        }
    }

    /// Syncs shortly after an edit; quick successive edits share one round.
    private func scheduleSync() {
        guard syncServer != nil, phase == .unlocked, !isRestoring else { return }
        syncDebounceTask?.cancel()
        syncDebounceTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.5))
            guard let self, !Task.isCancelled else { return }
            await self.syncNow()
        }
    }

    // MARK: Auto-lock

    /// Call on user interaction; resets the idle timer.
    public func noteActivity() { lastActivity = now() }

    /// Locks when the "Stay unlocked" policy says so: idle for the Auto-lock time (the default policy), or the chosen
    /// hours since the unlock. Returns true if it locked.
    @discardableResult
    public func lockIfIdle() -> Bool {
        guard phase == .unlocked else { return false }
        let current = now()
        let shouldLock = settings.stayUnlocked.shouldLock(
            idleFor: current.timeIntervalSince(lastActivity),
            unlockedFor: current.timeIntervalSince(unlockedAt ?? lastActivity),
            idleLimit: TimeInterval(settings.autoLockMinutes * 60))
        guard shouldLock else { return false }
        lock()
        return true
    }

    /// The Mac went to sleep or locked its screen. The default policy locks; the longer ones stay unlocked until
    /// their time is up (checked now, because timers do not run while the Mac sleeps).
    public func systemDidLock() {
        if settings.stayUnlocked.locksOnSystemLock { lock() } else { lockIfIdle() }
    }

    private func startIdleWatch() {
        idleTask?.cancel()
        idleTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard let self, !Task.isCancelled else { return }
                if self.lockIfIdle() { return }
            }
        }
    }

    // MARK: Items

    public func refresh() async {
        guard phase == .unlocked else { return }
        let session = sessionID
        do {
            let all = try await service.items()
            let historyOn = try await service.accountHistoryEnabled()
            let fresh = try await service.collections()
            // A lock during the await already cleared the items; don't refill them on the locked screen.
            guard session == sessionID, phase == .unlocked else { return }
            accountHistoryOn = historyOn
            collections = fresh
            let live = all.filter { !$0.trashed }
            items = HeroSelection.displayOrder(live)
            trashedItems = all.filter(\.trashed).sorted { $0.modifiedMs > $1.modifiedMs }
            #if os(macOS)
            siteIcons.prune(hosts: all.compactMap(\.primaryHost))
            #endif
        } catch {
            handle(error)
        }
    }

    /// The live logins: what the Pocket, the browser bridge and the iOS app list until they learn the other kinds.
    public var logins: [ItemSummary] { items.filter { $0.kind == .login } }

    /// Collections that are not in the Trash, in sidebar order.
    public var liveCollections: [CollectionRecord] { collections.filter { !$0.isTrashed } }
    public var trashedCollections: [CollectionRecord] { collections.filter(\.isTrashed) }

    public func collection(id: String) -> CollectionRecord? { collections.first { $0.id == id } }

    public var hero: (item: ItemSummary, reason: HeroSelection.Reason)? {
        HeroSelection.pick(from: logins, lastUsedID: settings.lastUsedItemID)
    }

    /// Search over every kind (titles; identity names, emails and companies; card holders and brands; SSH comments;
    /// note bodies). `loginsOnly` keeps only logins, for the surfaces that can't open the other kinds.
    public func search(_ query: String, loginsOnly: Bool = false) async -> [ItemSummary] {
        let trimmed = query.trimmingCharacters(in: .whitespaces)
        guard phase == .unlocked, !trimmed.isEmpty else { return [] }
        do {
            return try await service.search(trimmed).filter { !$0.trashed && (!loginsOnly || $0.kind == .login) }
        } catch {
            handle(error)
            return []
        }
    }

    public func login(id: String) async -> LoginRecord? {
        do { return try await service.login(id: id) } catch { handle(error); return nil }
    }

    public func totp(id: String) async -> TotpCode? {
        try? await service.totp(id: id)
    }

    /// Adds (`id == nil`) or updates a login. Returns the id on success.
    /// - Parameter generated: the password the editor's Generate button made, if any. When the login is saved with
    ///   exactly that password it counts as used and goes into the generator history (#26).
    @discardableResult
    public func save(_ input: LoginInput, id: String?, generated: String? = nil) async -> String? {
        do {
            let saved: String
            if let id {
                try await service.update(id: id, input)
                saved = id
            } else {
                saved = try await service.add(input)
            }
            await refresh()
            if id == nil { revealRequest = saved }
            scheduleSync()
            Haptics.play(.save)
            if let generated, generated == input.password { await recordGenerated(generated, kind: .password) }
            return saved
        } catch {
            handle(error)
            return nil
        }
    }

    // MARK: Notes, cards, identities, SSH keys

    /// What an editor save did: the id, or nil with `errorMessage` set.
    private func saved(_ id: String?, creating: ItemKind?) async -> String? {
        guard let id else { return nil }
        await refresh()
        if creating != nil { revealRequest = id }
        scheduleSync()
        Haptics.play(.save)
        if let creating, creating != .login { await noteNewTypeCreated() }
        return id
    }

    /// Adds (`id == nil`) or updates a secure note. Returns the id on success.
    @discardableResult
    public func save(_ input: NoteInput, id: String?) async -> String? {
        do {
            if let id { try await service.update(id: id, input); return await saved(id, creating: nil) }
            return await saved(try await service.add(input), creating: .note)
        } catch { handle(error); return nil }
    }

    @discardableResult
    public func save(_ input: CardInput, id: String?) async -> String? {
        do {
            if let id { try await service.update(id: id, input); return await saved(id, creating: nil) }
            return await saved(try await service.add(input), creating: .card)
        } catch { handle(error); return nil }
    }

    @discardableResult
    public func save(_ input: IdentityInput, id: String?) async -> String? {
        do {
            if let id { try await service.update(id: id, input); return await saved(id, creating: nil) }
            return await saved(try await service.add(input), creating: .identity)
        } catch { handle(error); return nil }
    }

    /// Makes an SSH key from the draft: a new ed25519 key, or the pasted or opened one. A protected key throws
    /// `VaultError.sshPassphraseRequired` (the form then asks for the passphrase) and `.sshWrongPassphrase`; those
    /// are returned in `error`, not shown as the sheet's message, so the form can answer them in place.
    public func create(_ draft: SshKeyDraft) async -> (id: String?, error: VaultError?) {
        errorMessage = nil
        do {
            let title = draft.title.trimmingCharacters(in: .whitespacesAndNewlines)
            let comment = draft.effectiveComment
            let id: String
            switch draft.source {
            case .generate: id = try await service.generateSshKey(title: title, comment: comment)
            case .import:
                id = try await service.importSshKey(
                    title: title, privateKey: draft.privateKey, passphrase: draft.passphrase.isEmpty ? nil : draft.passphrase,
                    comment: draft.commentEdited ? comment : nil)
            }
            return (await saved(id, creating: .sshKey), nil)
        } catch let e as VaultError where e == .sshPassphraseRequired || e == .sshWrongPassphrase {
            return (nil, e)
        } catch {
            handle(error)
            return (nil, (error as? VaultError) ?? .internalFailure(String(describing: type(of: error))))
        }
    }

    /// Changes the title, notes, star and comment of an SSH key (the key itself never changes).
    @discardableResult
    public func save(_ edit: SshKeyEdit, id: String, commentChanged: Bool) async -> Bool {
        do {
            try await service.updateSshKey(
                id: id, title: edit.title.trimmingCharacters(in: .whitespacesAndNewlines), notes: edit.notes,
                favorite: edit.favorite, comment: commentChanged ? edit.comment : nil)
            return await saved(id, creating: nil) != nil
        } catch { handle(error); return false }
    }

    public func note(id: String) async -> NoteRecord? { do { return try await service.note(id: id) } catch { handle(error); return nil } }
    public func card(id: String) async -> CardRecord? { do { return try await service.card(id: id) } catch { handle(error); return nil } }
    public func identity(id: String) async -> IdentityRecord? { do { return try await service.identity(id: id) } catch { handle(error); return nil } }
    public func sshKey(id: String) async -> SshKeyRecord? { do { return try await service.sshKey(id: id) } catch { handle(error); return nil } }

    // MARK: Copy an SSH private key (ADR 0011 §11)

    /// How a private-key copy ended.
    public enum PrivateKeyCopy: Equatable, Sendable {
        case copied
        /// The person cancelled Touch ID, or it failed. Nothing was copied.
        case cancelled
        /// Touch ID isn't available here: ask for the master password and call `copySshPrivateKey(id:masterPassword:)`.
        case needsPassword
        /// Something went wrong; `errorMessage` says what.
        case failed
    }

    /// Asks Touch ID, then copies the private key with the concealed-clipboard flags and the usual auto-clear. Every
    /// call asks again: a check from a minute ago never counts.
    public func copySshPrivateKey(id: String) async -> PrivateKeyCopy {
        noteActivity()
        errorMessage = nil
        let access = SshPrivateKeyAccess(service: service, authenticator: authenticator)
        do {
            switch try await access.requestPrivateKey(id: id) {
            case .key(let pem): return finishPrivateKeyCopy(pem, id: id)
            case .cancelled: return .cancelled
            case .needsPassword: return .needsPassword
            }
        } catch { handle(error); return .failed }
    }

    /// The fallback when Touch ID can't be used: the core checks the master password (same back-off and message as
    /// unlock) and returns the key.
    public func copySshPrivateKey(id: String, masterPassword: String) async -> PrivateKeyCopy {
        noteActivity()
        guard !isWorking else { return .failed }
        errorMessage = nil
        guard remainingLockout() == 0 else { return .failed }
        isWorking = true
        defer { isWorking = false }
        let access = SshPrivateKeyAccess(service: service, authenticator: authenticator)
        do {
            let pem = try await access.privateKey(id: id, masterPassword: masterPassword)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            return finishPrivateKeyCopy(pem, id: id)
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultError.wrongPassword.errorDescription
        } catch {
            handle(error)
        }
        return .failed
    }

    private func finishPrivateKeyCopy(_ pem: String, id: String) -> PrivateKeyCopy {
        write(pem)
        let event = CopyEvent(itemID: id, kind: .privateKey, animated: !InputOrigin.isKeyboard)
        lastCopy = event
        AccessibilityNotification.Announcement("Private key copied").post()
        Task { [weak self] in
            try? await Task.sleep(for: CopyFeedback.visibleFor)
            guard let self, self.lastCopy == event else { return }
            self.lastCopy = nil
        }
        return .copied
    }

    // MARK: Collections (ADR 0011 §5)

    /// Creates a collection at the end of the sidebar. Returns its id.
    @discardableResult
    public func createCollection(name: String, icon: String, color: String) async -> String? {
        do {
            let id = try await service.createCollection(name: CollectionName.trimmed(name), icon: icon, color: color)
            await refresh()
            scheduleSync()
            Haptics.play(.save)
            await noteNewTypeCreated()
            return id
        } catch { handle(error); return nil }
    }

    @discardableResult
    public func updateCollection(id: String, name: String, icon: String, color: String) async -> Bool {
        await mutate { try await $0.updateCollection(id: id, name: CollectionName.trimmed(name), icon: icon, color: color) }
    }

    /// Drops collection `id` where `target` is now (drag in the sidebar).
    @discardableResult
    public func moveCollection(_ id: String, onto target: String) async -> Bool {
        let order = liveCollections.map(\.id)
        return await applyMove(CollectionOrder.move(id, onto: target, in: order), id: id)
    }

    /// One step up or down (the context menu: the same move for keyboard and VoiceOver users).
    @discardableResult
    public func moveCollection(_ id: String, by delta: Int) async -> Bool {
        await applyMove(CollectionOrder.step(id, by: delta, in: liveCollections.map(\.id)), id: id)
    }

    private func applyMove(_ move: CollectionOrder.Move, id: String) async -> Bool {
        guard case .after(let after) = move else { return false }
        return await mutate { try await $0.moveCollection(id: id, after: after) }
    }

    /// Moves a collection to the Trash. Its items stay where they are; Restore brings the grouping back.
    @discardableResult
    public func trashCollection(id: String) async -> Bool {
        let done = await mutate { try await $0.trashCollection(id: id) }
        if done { Haptics.play(.delete) }
        return done
    }

    @discardableResult
    public func restoreCollection(id: String) async -> Bool { await mutate { try await $0.restoreCollection(id: id) } }

    @discardableResult
    public func deleteCollectionForever(id: String) async -> Bool {
        let done = await mutate { try await $0.deleteCollectionForever(id: id) }
        if done { Haptics.play(.delete) }
        return done
    }

    /// Adds `ids` to and removes them from the given collections in one write per changed item ("Add to…", the
    /// chips in an item's detail, a drop on a sidebar collection). Returns how many items changed, or nil on failure.
    @discardableResult
    public func setCollections(ids: [String], add: [String] = [], remove: [String] = []) async -> Int? {
        guard !ids.isEmpty, !(add.isEmpty && remove.isEmpty) else { return 0 }
        var changed: Int?
        let ok = await mutate { changed = try await $0.setCollections(itemIDs: ids, add: add, remove: remove) }
        if ok, (changed ?? 0) > 0 { Haptics.play(.save) }
        return ok ? changed : nil
    }

    /// The first time a note, card, identity, SSH key or collection is made, and the vault has other devices: says
    /// they may not show it yet. Once only; never blocks the save that came before it (ADR 0011 §7).
    func noteNewTypeCreated() async {
        guard !settings.newTypesNoticeShown else { return }
        await refreshDevices()
        // Nothing to warn about while this is the only device; ask again the next time a new kind is made.
        guard let notice = NewTypesNotice.make(devices: devices) else { return }
        settings.newTypesNoticeShown = true
        newTypesNotice = notice
    }

    public func trash(id: String) async { if await mutate({ try await $0.trash(id: id) }) { Haptics.play(.delete) } }
    public func restore(id: String) async { await mutate { try await $0.restore(id: id) } }

    /// Moves several logins to the Trash in one pass (bulk selection). One list refresh and one sync at the end.
    public func trash(ids: [String]) async {
        guard !ids.isEmpty else { return }
        if await mutate({ service in for id in ids { try await service.trash(id: id) } }) { Haptics.play(.delete) }
    }

    /// Sets or clears the favourite star on several items of any kind in one pass (bulk selection). Items already in
    /// that state are left alone. Returns how many changed.
    @discardableResult
    public func setFavorite(_ favorite: Bool, ids: [String]) async -> Int {
        var changed = 0
        let kinds = Dictionary((items + trashedItems).map { ($0.id, $0.kind) }, uniquingKeysWith: { a, _ in a })
        let ok = await mutate { service in
            for id in ids {
                guard let kind = kinds[id] else { continue }
                if try await service.setFavorite(favorite, id: id, kind: kind) { changed += 1 }
            }
        }
        if ok && changed > 0 { Haptics.play(.save) }
        return changed
    }
    /// Deletes one trashed login for good. Needs the master password (ADR 0010 R2), with the same back-off as unlocking.
    /// True if it went through.
    public func deleteForever(id: String, password: String) async -> Bool {
        let ok = await passwordGated { try await $0.deleteForever(id: id, password: password) }
        if ok { Haptics.play(.delete) }
        return ok
    }

    /// Deletes forever every login and collection currently in the Trash, then refreshes. Logins need the master
    /// password (one check for all of them); a Trash of only collections needs none, so `password` may be nil then.
    /// True if it went through.
    @discardableResult
    public func emptyTrash(password: String?) async -> Bool {
        let ids = trashedItems.map(\.id)
        let collectionIDs = trashedCollections.map(\.id)
        guard !ids.isEmpty || !collectionIDs.isEmpty else { return true }
        if ids.isEmpty {
            return await mutate { service in
                for id in collectionIDs { try await service.deleteCollectionForever(id: id) }
            }
        }
        guard let password else { return false }
        return await passwordGated { service in
            try await service.deleteForeverMany(ids: ids, password: password)
            for id in collectionIDs { try await service.deleteCollectionForever(id: id) }
        }
    }

    /// Runs one change, refreshes, and reports whether it went through.
    @discardableResult
    private func mutate(_ body: (VaultService) async throws -> Void) async -> Bool {
        do {
            try await body(service)
            await refresh()
            scheduleSync()
            return true
        } catch {
            handle(error)
            return false
        }
    }

    public func requestFind() { findTick += 1 }

    // MARK: The site you're on (ADR 0006 §8)

    /// Looks up the site the user is on right now and its logins. Call when the Pocket opens. Clears both
    /// when there is no bridge, no site, or the vault is locked.
    public func refreshCurrentSite() async {
        #if DEBUG
        // `--pocket-site`: a fixed site for screenshots when no browser reports.
        if let site = debugSite, phase == .unlocked, let core = extensionBridge?.core,
            let sections = try? await core.siteSections(for: site), !sections.isEmpty {
            currentSite = site
            siteSections = sections
            return
        }
        #endif
        guard phase == .unlocked, let core = extensionBridge?.core, let site = await core.currentSite(),
            let sections = try? await core.siteSections(for: site), !sections.isEmpty
        else {
            if currentSite != nil { currentSite = nil }
            if !siteSections.isEmpty { siteSections = .empty }
            return
        }
        currentSite = site
        siteSections = sections
    }

    /// Asks the browser to fill `itemID` into its current tab. False when the browser is gone.
    public func fillInBrowser(itemID: String) async -> Bool {
        noteActivity()
        guard let site = currentSite, let core = extensionBridge?.core else { return false }
        return await core.requestFill(itemID: itemID, site: site)
    }

    // MARK: Copy

    /// - Parameter recordsUsage: false when the caller counts the use itself (the browser bridge does).
    public func copy(_ kind: CopyKind, itemID: String, recordsUsage: Bool = true) async {
        noteActivity()
        let viaKeyboard = InputOrigin.isKeyboard  // before any await: this is still the event that asked for the copy
        let text: String?
        switch kind {
        case .password: text = await login(id: itemID)?.password
        case .username: text = await login(id: itemID)?.username
        case .code: text = await totp(id: itemID)?.code
        case .privateKey: text = nil  // only through `copySshPrivateKey`, which asks Touch ID first
        }
        guard let text, !text.isEmpty else { return }
        write(text)
        settings.lastUsedItemID = itemID
        if recordsUsage { usage.record(itemID, at: now()) }
        let event = CopyEvent(itemID: itemID, kind: kind, animated: !viaKeyboard)
        lastCopy = event
        announce(kind)
        Task { [weak self] in
            try? await Task.sleep(for: CopyFeedback.visibleFor)
            guard let self, self.lastCopy == event else { return }
            self.lastCopy = nil
        }
    }

    /// Copies text that is not a stored item field (a generated password, a field in the detail pane).
    public func copyText(_ text: String) {
        noteActivity()
        write(text)
        AccessibilityNotification.Announcement("Copied").post()
    }

    // MARK: Account history (#35)

    /// The past values of a login's fields, grouped by field for the History view. Empty when there are none, the
    /// vault is locked or the item is gone.
    public func itemHistory(id: String) async -> [HistorySection] {
        do { return AccountHistory.sections(from: try await service.itemHistory(id: id)) } catch {
            handle(error)
            return []
        }
    }

    /// Turns "Save account history" on or off for the whole vault, then refreshes and syncs. False if it did not go
    /// through (the switch then shows the stored value again).
    @discardableResult
    public func setAccountHistory(_ on: Bool) async -> Bool {
        noteActivity()
        accountHistoryOn = on
        let done = await mutate { try await $0.setAccountHistory(on) }
        if !done, let stored = try? await service.accountHistoryEnabled() { accountHistoryOn = stored }
        return done
    }

    /// "Delete existing history…" (ADR 0010 C): needs the master password, which counts toward the same back-off as
    /// unlocking. True if it went through; other devices apply it when they next sync (`AccountHistory.deletedNotice`).
    public func deleteAccountHistory(password: String) async -> Bool {
        await passwordGated { try await $0.deleteAccountHistory(password: password) }
    }

    /// "Remove this and older values" (ADR 0010 D): the value `entry` names and every older value of its field.
    public func removeHistoryValueAndOlder(itemID: String, entry: HistoryValue, password: String) async -> Bool {
        await passwordGated {
            try await $0.removeHistoryValueAndOlder(id: itemID, entry: entry, password: password)
        }
    }

    /// Runs one change that needs the master password, with the same back-off as `removeDevice`.
    private func passwordGated(_ body: (VaultService) async throws -> Void) async -> Bool {
        guard !isWorking else { return false }
        errorMessage = nil
        guard remainingLockout() == 0 else { return false }
        isWorking = true
        defer { isWorking = false }
        do {
            try await body(service)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
            historyRevision += 1
            await refresh()
            scheduleSync()
            return true
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultError.wrongPassword.errorDescription
        } catch {
            handle(error)
        }
        return false
    }

    /// Writes an old value back as the current one: an ordinary edit, so the value it replaces becomes history.
    /// Refreshes the list (the detail pane reloads) and syncs. False if it did not go through.
    @discardableResult
    public func restoreHistoryValue(itemID: String, field: HistoryFieldRecord, value: String) async -> Bool {
        noteActivity()
        let done = await mutate { try await $0.restoreHistoryValue(id: itemID, field: field, value: value) }
        if done { Haptics.play(.save) }
        return done
    }

    // MARK: Generator history (#26)

    /// The last 50 generated values this device remembers, newest first. Empty while locked.
    public func generatorHistory() async -> [GeneratorEntryRecord] {
        guard phase == .unlocked else { return [] }
        do { return try await service.generatorHistory() } catch {
            handle(error)
            return []
        }
    }

    /// Remembers a value the person copied or used. Never called for a slider tick or a regenerate.
    public func recordGenerated(_ text: String, kind: GeneratorKindRecord) async {
        guard phase == .unlocked else { return }
        do { try await service.recordGenerated(text, kind: kind) } catch { handle(error) }
    }

    /// Copies a generated value (with the usual copy feedback) and remembers it.
    public func copyGenerated(_ text: String, kind: GeneratorKindRecord) async {
        copyText(text)
        await recordGenerated(text, kind: kind)
    }

    public func clearGeneratorHistory() async {
        guard phase == .unlocked else { return }
        do { try await service.clearGeneratorHistory() } catch { handle(error) }
    }

    /// Whether `kind` of `itemID` was just copied (the "Copied" state of a row, button or code).
    func isCopied(_ kind: CopyKind, itemID: String) -> Bool {
        lastCopy?.itemID == itemID && lastCopy?.kind == kind
    }

    private func write(_ text: String) {
        Haptics.play(.copy)
        copyTick += 1
        let seconds = settings.clipboardClearSeconds
        let delay: TimeInterval? = seconds > 0 ? TimeInterval(seconds) : nil
        let token = clipboard.copyConcealed(text, expiresIn: delay)
        lastClipboardToken = token
        guard let delay, !clipboard.expiresNatively else { return }
        let clipboard = clipboard
        Task {
            try? await Task.sleep(for: .seconds(delay))
            clipboard.clearIfUnchanged(since: token)
        }
    }

    private func announce(_ kind: CopyKind) {
        let what = switch kind {
        case .password: "Password copied"
        case .username: "Username copied"
        case .code: "Code copied"
        case .privateKey: "Private key copied"
        }
        AccessibilityNotification.Announcement(what).post()
    }

    // MARK: Errors

    private func handle(_ error: any Error) {
        if let e = error as? VaultError, e == .locked {
            lock()
            return
        }
        if let e = error as? VaultError, e == .readOnly { canEdit = false }
        if let e = error as? VaultError, e == .wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
        }
        if noteThrottle(error) { return }
        errorMessage = message(for: error)
    }

    /// The core's own password throttle: feeds the UI back-off so the countdown shows. Returns true if handled.
    private func noteThrottle(_ error: any Error) -> Bool {
        guard case VaultError.tooManyAttempts(let ms)? = error as? VaultError else { return false }
        backoff.recordThrottle(retryAfter: TimeInterval(ms) / 1000, at: now())
        lockedOutUntil = backoff.lockedUntil
        errorMessage = message(for: error)
        return true
    }

    private func message(for error: any Error) -> String {
        (error as? LocalizedError)?.errorDescription ?? "Something went wrong. Please try again."
    }
}

/// How removing a device ended.
public enum DeviceRemoval: Equatable, Sendable {
    case removed
    /// It began and may not have been saved; Devices marks the device (ADR 0003 §9).
    case unfinished
    /// Nothing changed. The reason is `errorMessage`, or the back-off is running.
    case refused
}

/// A quick-unlock PIN is 4 to 8 ASCII digits.
public enum QuickUnlockPIN {
    public static func isValid(_ pin: String) -> Bool {
        (4...8).contains(pin.utf8.count) && pin.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }
}

// MARK: - Adding a device

extension AppModel: SponsorPairingHost {
    public func startSponsorPairing() async throws -> any PairingSession {
        try await service.startSponsorPairing()
    }

    /// The master password is re-checked in the core (ADR 0003 §11); a wrong one counts toward the same
    /// back-off as unlock and leaves the pairing open. A device that was, or may have been, let in is marked
    /// here, before anything else can happen to the flow (ADR 0003 §9).
    public func admit(
        joinerRecord: Data, password: String, mayAdmit: @escaping @Sendable () -> Bool
    ) async -> AdmitOutcome {
        guard !isWorking else { return .refused }
        errorMessage = nil
        guard remainingLockout() == 0 else { return .refused }
        isWorking = true
        defer { isWorking = false }
        let session = sessionID
        do {
            let admission = try await service.admitDevice(
                password: password, joinerRecord: joinerRecord, mayAdmit: mayAdmit)
            unfinishedJoins.formUnion(admission.ids)
            passwordAccepted(session: session)
            return .admitted(admission)
        } catch DeviceChangeError.stopped {
            return .stopped
        } catch DeviceChangeError.maybeAdded(let ids) {
            if ids.isEmpty { deviceMayHaveBeenAdded = true } else { unfinishedJoins.formUnion(ids) }
            if session == sessionID { await refreshDevices() }
            return .maybeAdded(marked: !ids.isEmpty)
        } catch {
            passwordCallFailed(error, session: session)
            switch error as? VaultError {
            case .wrongPassword?, .tooManyAttempts?: return .refused
            default: return .failed(message(for: error))
            }
        }
    }

    public func finishedJoining(_ ids: Set<Data>) { unfinishedJoins.subtract(ids) }

    public func didPair() async {
        await refreshDevices()
        scheduleSync()
    }
}

// MARK: - Last seen

extension AppModel {
    /// Remembers the time each other device was seen up to date, so the list can say when. A device that
    /// is up to date now is "seen" now; one that is behind keeps its older time.
    fileprivate func noteSeen(_ list: [DeviceSummary]) {
        var seen = settings.deviceLastSeen
        let at = now()
        for d in list where !d.isThisDevice && d.status == .active && d.upToDate {
            seen[d.id] = at
        }
        // Forget devices the vault no longer lists.
        let known = Set(list.map(\.id))
        seen = seen.filter { known.contains($0.key) }
        settings.deviceLastSeen = seen
        devicesLastSeen = seen
    }
}

// MARK: - Vault protection (ADR 0013 clean cutover)

extension AppModel {
    /// Re-reads the upgrade status and the post-quantum device list. A failure keeps what is shown.
    public func refreshProtection() async {
        guard phase == .unlocked else { return }
        let session = sessionID
        guard let status = try? await service.protectionStatus() else { return }
        let chain = (try? await service.chainDevices()) ?? []
        guard session == sessionID, phase == .unlocked else { return }
        protection = status
        chainDevices = chain
    }

    /// Every device name this device knows, from the device list and the post-quantum list.
    public var deviceNames: [Data: String] {
        var names: [Data: String] = [:]
        for d in devices { if let n = d.name { names[d.id] = n } }
        for d in chainDevices { if let n = d.name { names[d.id] = n } }
        return names
    }

    /// The id of this device, if known.
    public var thisDeviceID: Data? {
        devices.first(where: \.isThisDevice)?.id ?? chainDevices.first(where: \.isThisDevice)?.id
    }

    /// What "Upgrade vault protection" (or "Reset vault keys") would do. Nil on failure, with `errorMessage` set.
    public func protectionPreview(reset: Bool) async -> VaultProtectionPreview? {
        errorMessage = nil
        await refreshDevices()
        do {
            return try await service.protectionPreview(reset: reset)
        } catch {
            handle(error)
            return nil
        }
    }

    /// Starts the upgrade (or the reset) for the confirmed devices. Nil on success. A wrong password counts
    /// toward the unlock back-off; a refusal (the list changed) comes back so the screen can reload.
    public func startProtection(reset: Bool, password: String, confirmed: [Data]) async -> VaultError? {
        guard !isWorking else { return .internalFailure("busy") }
        errorMessage = nil
        guard remainingLockout() == 0 else { return .tooManyAttempts(retryAfterMs: 0) }
        isWorking = true
        defer { isWorking = false }
        do {
            try await service.startProtection(reset: reset, password: password, confirmed: confirmed)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
        } catch {
            handle(error)
            return (error as? VaultError) ?? .internalFailure("upgrade")
        }
        await refreshProtection()
        // The other devices see their invites once this round has run.
        Task { await syncNow() }
        return nil
    }

    /// "Make a new Recovery Kit" for the upgraded vault, step one: the kit text, for view state only.
    public func beginChainRecoveryKit() async -> String? {
        errorMessage = nil
        do {
            return try await service.beginChainRecoveryKit()
        } catch {
            handle(error)
            return nil
        }
    }

    /// Step two: makes it the vault's kit. Needs the master password.
    public func commitChainRecoveryKit(password: String) async -> Bool {
        errorMessage = nil
        do {
            try await service.commitChainRecoveryKit(password: password)
        } catch {
            handle(error)
            return false
        }
        await refreshProtection()
        scheduleSync()
        return true
    }

    /// Hides the "removed automatically" notice for this session.
    public func dismissRemovedNotice() { removedNoticeDismissed = true }

    /// ADR 0013 3g (O1): opens the waiting upgrade invite with the master password used before. `password` is the
    /// current one. A wrong password counts toward the unlock back-off. True on success (the prompt is then done).
    public func openInviteWithEarlierPassword(password: String, earlierPassword: String) async -> Bool {
        guard !isWorking, let chain = protection?.earlierPasswordInvites.first else { return false }
        errorMessage = nil
        guard remainingLockout() == 0 else { return false }
        isWorking = true
        defer { isWorking = false }
        do {
            try await service.openInviteWithEarlierPassword(
                chainID: chain, password: password, earlierPassword: earlierPassword)
            backoff.recordSuccess()
            lockedOutUntil = nil
            authenticatedAt = monotonic()
        } catch VaultError.wrongPassword {
            backoff.recordFailure(at: now())
            lockedOutUntil = backoff.lockedUntil
            errorMessage = VaultProtectionText.earlierWrong
            return false
        } catch {
            handle(error)
            return false
        }
        earlierPasswordDismissed = true
        await refreshProtection()
        Task { await syncNow() }
        return true
    }

    /// ADR 0013 F6: the answer to "Unknown device in this upgrade": `join` is "Continue", false "Don't join".
    /// True on success.
    public func answerUnknownInvitees(join: Bool) async -> Bool {
        guard !isWorking, let chain = protection?.unknownInvitees?.chainID else { return false }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await service.answerUnknownInvitees(chainID: chain, join: join)
        } catch {
            handle(error)
            return false
        }
        await refreshProtection()
        Task { await syncNow() }
        return true
    }

    /// ADR 0013 F6b: "Remove this device" on "Unknown device in this upgrade". Same back-off rules as `removeDevice`;
    /// on success the "Change your master password" row shows, as after any removal.
    public func removeUnknownInvitee(deviceID: Data, password: String) async -> DeviceRemoval {
        guard let chain = protection?.unknownInvitees?.chainID else { return .refused }
        return await remove([deviceID]) {
            try await $0.removeUnknownInvitee(chainID: chain, deviceID: deviceID, password: password)
        }
    }

    /// ADR 0013 3g (O1): "Not now" on the previous-password prompt; it comes back at the next password unlock.
    public func dismissEarlierPassword() { earlierPasswordDismissed = true }

    /// ADR 0013 3g (O3): "Not now" on the "change your master password" notice after a removal.
    public func dismissPasswordChangeSuggestion() { passwordChangeSuggested = false }

    #if DEBUG
    /// Previews and tests: shows a given status.
    public func debugSetProtection(_ status: VaultProtection?, chain: [ChainDevice] = []) {
        protection = status
        chainDevices = chain
    }
    #endif
}
