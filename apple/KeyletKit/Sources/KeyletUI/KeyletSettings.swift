import Foundation
import KeyletKit
import Observation

/// User preferences, persisted in `UserDefaults`. Never holds secrets.
@Observable
public final class KeyletSettings {
    public static let autoLockChoices = [1, 5, 15, 60]
    /// Seconds; 0 means never.
    public static let clipboardClearChoices = [30, 90, 0]

    @ObservationIgnored private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Minutes of inactivity before the vault locks.
    public var autoLockMinutes: Int {
        get {
            access(keyPath: \.autoLockMinutes)
            let v = defaults.integer(forKey: Keys.autoLock)
            return Self.autoLockChoices.contains(v) ? v : 15
        }
        set {
            withMutation(keyPath: \.autoLockMinutes) { defaults.set(newValue, forKey: Keys.autoLock) }
        }
    }

    /// How long one unlock lasts (macOS). Default: while using the Mac.
    public var stayUnlocked: StayUnlocked {
        get {
            access(keyPath: \.stayUnlocked)
            return defaults.string(forKey: Keys.stayUnlocked).flatMap(StayUnlocked.init(rawValue:)) ?? .whileUsing
        }
        set {
            withMutation(keyPath: \.stayUnlocked) { defaults.set(newValue.rawValue, forKey: Keys.stayUnlocked) }
        }
    }

    /// Seconds until a copied secret is cleared from the clipboard; 0 means never.
    public var clipboardClearSeconds: Int {
        get {
            access(keyPath: \.clipboardClearSeconds)
            guard defaults.object(forKey: Keys.clipboardClear) != nil else { return 90 }
            let v = defaults.integer(forKey: Keys.clipboardClear)
            return Self.clipboardClearChoices.contains(v) ? v : 90
        }
        set {
            withMutation(keyPath: \.clipboardClearSeconds) {
                defaults.set(newValue, forKey: Keys.clipboardClear)
            }
        }
    }

    /// The item whose password, username or code was copied last (drives the Pocket's hero).
    public var lastUsedItemID: String? {
        get {
            access(keyPath: \.lastUsedItemID)
            return defaults.string(forKey: Keys.lastUsed)
        }
        set {
            withMutation(keyPath: \.lastUsedItemID) { defaults.set(newValue, forKey: Keys.lastUsed) }
        }
    }

    /// When the master password was last typed to unlock (or recover); quick unlock lapses after 14 days.
    public var lastPasswordUnlock: Date? {
        get {
            access(keyPath: \.lastPasswordUnlock)
            return defaults.object(forKey: Keys.lastPasswordUnlock) as? Date
        }
        set {
            withMutation(keyPath: \.lastPasswordUnlock) { defaults.set(newValue, forKey: Keys.lastPasswordUnlock) }
        }
    }

    /// Show each website's own icon in lists, details and the Pocket. Default on. Off: no icon is asked for, and the
    /// saved ones are deleted. The icon comes from the site itself, never from a favicon service.
    public var showSiteIcons: Bool {
        get {
            access(keyPath: \.showSiteIcons)
            return defaults.object(forKey: Keys.showSiteIcons) as? Bool ?? true
        }
        set {
            withMutation(keyPath: \.showSiteIcons) { defaults.set(newValue, forKey: Keys.showSiteIcons) }
        }
    }

    /// The "other devices may not show this yet" notice was shown once (the first note, card, identity, SSH key or
    /// collection made here; ADR 0011 §7). It is not shown again.
    public var newTypesNoticeShown: Bool {
        get {
            access(keyPath: \.newTypesNoticeShown)
            return defaults.bool(forKey: Keys.newTypesNoticeShown)
        }
        set {
            withMutation(keyPath: \.newTypesNoticeShown) { defaults.set(newValue, forKey: Keys.newTypesNoticeShown) }
        }
    }

    /// When each other device was last seen up to date by this one (device id to time). Ids and times only.
    public var deviceLastSeen: [Data: Date] {
        get {
            access(keyPath: \.deviceLastSeen)
            let raw = defaults.dictionary(forKey: Keys.deviceLastSeen) as? [String: Double] ?? [:]
            var out: [Data: Date] = [:]
            for (hex, t) in raw {
                if let id = Self.data(hex: hex) { out[id] = Date(timeIntervalSince1970: t) }
            }
            return out
        }
        set {
            withMutation(keyPath: \.deviceLastSeen) {
                defaults.set(
                    Dictionary(uniqueKeysWithValues: newValue.map { (Self.hex($0.key), $0.value.timeIntervalSince1970) }),
                    forKey: Keys.deviceLastSeen)
            }
        }
    }

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    private static func data(hex: String) -> Data? {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var out = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        return out
    }

    /// Boot time of the Mac session in which the master password was last typed. "Require master password after
    /// restart" compares it with the boot time now (ADR 0005, amendment 2026-12-05).
    public var lastPasswordUnlockBoot: Date? {
        get {
            access(keyPath: \.lastPasswordUnlockBoot)
            return defaults.object(forKey: Keys.lastPasswordUnlockBoot) as? Date
        }
        set {
            withMutation(keyPath: \.lastPasswordUnlockBoot) { defaults.set(newValue, forKey: Keys.lastPasswordUnlockBoot) }
        }
    }

    /// After the Mac restarts, Touch ID, the PIN and "unlock when I unlock my Mac" wait until the master password
    /// has been typed once. Default off.
    public var requireMasterAfterRestart: Bool {
        get {
            access(keyPath: \.requireMasterAfterRestart)
            return defaults.bool(forKey: Keys.requireMasterAfterRestart)
        }
        set {
            withMutation(keyPath: \.requireMasterAfterRestart) { defaults.set(newValue, forKey: Keys.requireMasterAfterRestart) }
        }
    }

    // MARK: Browser extension preferences (Settings › Autofill)

    /// Called after either browser preference below changes, so the app can tell the connected extensions.
    @ObservationIgnored public var onExtensionPreferencesChange: (@MainActor () -> Void)?

    /// Websites where the extension never shows its icon or list and never offers to save. Normalised domains.
    public var blockedSites: [String] {
        get {
            access(keyPath: \.blockedSites)
            return BlockedSites.sanitized(defaults.stringArray(forKey: Keys.blockedSites) ?? [])
        }
        set {
            withMutation(keyPath: \.blockedSites) {
                defaults.set(BlockedSites.sanitized(newValue), forKey: Keys.blockedSites)
            }
            onExtensionPreferencesChange?()
        }
    }

    /// Open the extension's inline list when a login field is focused. Default on.
    public var showListOnFocus: Bool {
        get {
            access(keyPath: \.showListOnFocus)
            return defaults.object(forKey: Keys.showListOnFocus) as? Bool ?? true
        }
        set {
            withMutation(keyPath: \.showListOnFocus) { defaults.set(newValue, forKey: Keys.showListOnFocus) }
            onExtensionPreferencesChange?()
        }
    }

    public var extensionPreferences: ExtensionPreferences {
        ExtensionPreferences(blockedSites: blockedSites, showListOnFocus: showListOnFocus)
    }

    private enum Keys {
        static let deviceLastSeen = "keylet.deviceLastSeen"
        static let lastPasswordUnlockBoot = "keylet.lastPasswordUnlockBoot"
        static let requireMasterAfterRestart = "keylet.requireMasterAfterRestart"
        static let blockedSites = "keylet.ext.blockedSites"
        static let showListOnFocus = "keylet.ext.showListOnFocus"
        static let showSiteIcons = "keylet.showSiteIcons"
        static let lastPasswordUnlock = "keylet.lastPasswordUnlock"
        static let autoLock = "keylet.autoLockMinutes"
        static let stayUnlocked = "keylet.stayUnlocked"
        static let clipboardClear = "keylet.clipboardClearSeconds"
        static let lastUsed = "keylet.lastUsedItemID"
        static let newTypesNoticeShown = "keylet.newTypesNoticeShown"
    }
}
