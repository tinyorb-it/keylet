import Foundation

/// Command-line options (--vault-path, --defaults-suite, --sync-server, --pair-dir, --pair-role, --add-login, --seed-demo, --seed-demo-devices, --show-recovery-kit, --pocket-open, --import-path PATH, --export-path PATH, --appearance light|dark; TuckUI also reads --pocket-sheet NAME), parsed in DEBUG builds only. Shared by the macOS and iOS apps.
struct LaunchOptions {
    var vaultURL: URL?
    var seedDemo = false
    /// `--seed-demo-devices`: after the demo unlock, add two demo devices that never join (they show "Waiting to sync").
    var seedDemoDevices = false
    /// Open the real menu-bar Pocket panel at launch (macOS), so screenshots show the actual panel.
    var pocketOpen = false
    /// Create a fresh demo vault and open onboarding at the Recovery Kit step, for screenshots.
    var showRecoveryKit = false
    /// `--sync-server URL`: the Keylet Sync server to use.
    var syncServer: URL?
    /// `--pair-dir PATH --pair-role sponsor|joiner`: file-based device pairing for two local apps.
    var pairDir: URL?
    var pairRole: PairRole?
    /// `--add-login TITLE`: after the demo unlock, add one login with this title (sync tests).
    var addLogin: String?
    /// `--import-path PATH`: the Import screen reads this file instead of showing the file picker.
    var importURL: URL?
    /// `--export-path PATH`: the Export screen writes here instead of a temp file and the save panel.
    var exportURL: URL?
    /// Forces `NSApp.appearance` (macOS) or the root view's colour scheme (iOS).
    var appearance: Appearance?
    /// `--defaults-suite NAME`: keep settings in this defaults domain, wiped at launch, so UI tests never read or
    /// write the app's real settings (sync server, auto-lock).
    var defaultsSuite: String?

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
            case "--pocket-open": options.pocketOpen = true
            case "--show-recovery-kit": options.showRecoveryKit = true
            case "--sync-server":
                if i + 1 < args.count { options.syncServer = URL(string: args[i + 1]); i += 1 }
            case "--pair-dir":
                if i + 1 < args.count { options.pairDir = URL(fileURLWithPath: args[i + 1], isDirectory: true); i += 1 }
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
