import Foundation

/// Command-line options (--vault-path, --defaults-suite, --sync-server, --pair-dir, --pair-role, --add-login, --seed-logins FILE, --seed-demo, --seed-demo-devices, --seed-unfinished-join, --break-next-removal, --seed-previous-vault, --show-recovery-kit, --show-devices, --show-add-device, --pocket-open, --import-path PATH, --export-path PATH, --appearance light|dark, --ext-namespace NAME, --ext-auto-allow, --pocket-site URL, --pocket-site-browser NAME; KeyletUI also reads --pocket-sheet NAME), parsed in DEBUG builds only. Shared by the macOS and iOS apps.
struct LaunchOptions {
    var vaultURL: URL?
    var seedDemo = false
    /// `--seed-demo-devices`: after the demo unlock, add two demo devices that never join (they show "Waiting to sync").
    var seedDemoDevices = false
    /// `--seed-unfinished-join`: after the demo unlock, let a device in through the real "Add a device" flow, with a
    /// connection that breaks while the vault is being sent.
    var seedUnfinishedJoin = false
    /// `--break-next-removal` (with `--vault-path`): the next device removal can't be saved.
    var breakNextRemoval = false
    /// `--seed-previous-vault` (with `--vault-path`): after the demo unlock, keep one earlier vault to restore.
    var seedPreviousVault = false
    /// Open the real menu-bar Pocket panel at launch (macOS), so screenshots show the actual panel.
    var pocketOpen = false
    /// Create a fresh demo vault and open onboarding at the Recovery Kit step, for screenshots.
    var showRecoveryKit = false
    /// `--show-devices` / `--show-add-device`: after the demo unlock, open the vault window's Devices page (and its
    /// "Add a device" step), for screenshots.
    var showDevices = false
    var showAddDevice = false
    /// `--sync-server URL`: the Keylet Sync server to use.
    var syncServer: URL?
    /// `--pair-dir PATH --pair-role sponsor|joiner`: file-based device pairing for two local apps.
    var pairDir: URL?
    var pairRole: PairRole?
    /// `--add-login TITLE`: after the demo unlock, add one login with this title (sync tests).
    var addLogin: String?
    /// `--seed-logins FILE`: a JSON array of logins to add after the demo unlock (extension tests).
    var seedLoginsURL: URL?
    /// `--import-path PATH`: the Import screen reads this file instead of showing the file picker.
    var importURL: URL?
    /// `--export-path PATH`: the Export screen writes here instead of a temp file and the save panel.
    var exportURL: URL?
    /// Forces `NSApp.appearance` (macOS) or the root view's colour scheme (iOS).
    var appearance: Appearance?
    /// `--defaults-suite NAME`: keep settings in this defaults domain, wiped at launch, so UI tests never read or
    /// write the app's real settings (sync server, auto-lock).
    var defaultsSuite: String?
    /// `--ext-namespace NAME` ([a-z0-9-]{1,12}): the browser bridge's files get a `NAME-` prefix (end-to-end tests).
    var extNamespace: String?
    /// `--ext-auto-allow`: pairing requests are allowed without the alert (the code is logged).
    var extAutoAllow = false
    /// `--pocket-site URL` (+ `--pocket-site-browser NAME`): a current site for the Pocket when no browser reports one.
    var pocketSite: URL?
    var pocketSiteBrowser: String?

    /// The settings defaults for this launch: the `--defaults-suite` domain, emptied first, or the standard defaults.
    func settingsDefaults() -> UserDefaults {
        guard let name = defaultsSuite, let suite = UserDefaults(suiteName: name) else { return .standard }
        suite.removePersistentDomain(forName: name)
        return suite
    }

    enum Appearance: String { case light, dark }
    enum PairRole: String { case sponsor, joiner }

    static let current = LaunchOptions.parse(CommandLine.arguments)

    static func parse(_ args: [String]) -> LaunchOptions {
        var options = LaunchOptions()
        #if DEBUG
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--vault-path":
                if i + 1 < args.count { options.vaultURL = URL(fileURLWithPath: args[i + 1]); i += 1 }
            case "--seed-demo": options.seedDemo = true
            case "--seed-demo-devices": options.seedDemoDevices = true
            case "--seed-unfinished-join": options.seedUnfinishedJoin = true
            case "--break-next-removal": options.breakNextRemoval = true
            case "--seed-previous-vault": options.seedPreviousVault = true
            case "--pocket-open": options.pocketOpen = true
            case "--show-recovery-kit": options.showRecoveryKit = true
            case "--show-devices": options.showDevices = true
            case "--show-add-device": options.showDevices = true; options.showAddDevice = true
            case "--sync-server":
                if i + 1 < args.count { options.syncServer = URL(string: args[i + 1]); i += 1 }
            case "--pair-dir":
                if i + 1 < args.count { options.pairDir = URL(fileURLWithPath: args[i + 1], isDirectory: true); i += 1 }
            case "--seed-logins":
                if i + 1 < args.count { options.seedLoginsURL = URL(fileURLWithPath: args[i + 1]); i += 1 }
            case "--add-login":
                if i + 1 < args.count { options.addLogin = args[i + 1]; i += 1 }
            case "--pair-role":
                if i + 1 < args.count { options.pairRole = PairRole(rawValue: args[i + 1]); i += 1 }
            case "--import-path":
                if i + 1 < args.count { options.importURL = URL(fileURLWithPath: args[i + 1]); i += 1 }
            case "--export-path":
                if i + 1 < args.count { options.exportURL = URL(fileURLWithPath: args[i + 1]); i += 1 }
            case "--defaults-suite":
                if i + 1 < args.count { options.defaultsSuite = args[i + 1]; i += 1 }
            case "--ext-namespace":
                if i + 1 < args.count {
                    let n = args[i + 1]
                    if n.range(of: "^[a-z0-9-]{1,12}$", options: .regularExpression) != nil { options.extNamespace = n }
                    i += 1
                }
            case "--ext-auto-allow": options.extAutoAllow = true
            case "--pocket-site":
                if i + 1 < args.count { options.pocketSite = URL(string: args[i + 1]); i += 1 }
            case "--pocket-site-browser":
                if i + 1 < args.count { options.pocketSiteBrowser = args[i + 1]; i += 1 }
            case "--appearance":
                if i + 1 < args.count { options.appearance = Appearance(rawValue: args[i + 1]); i += 1 }
            default: break
            }
            i += 1
        }
        #endif
        return options
    }
}
