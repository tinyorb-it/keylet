import Foundation

/// Command-line options (--vault-path, --seed-demo, --show-recovery-kit, --pocket-open, --appearance light|dark), parsed in DEBUG builds only. Shared by the macOS and iOS apps.
struct LaunchOptions {
    var vaultURL: URL?
    var seedDemo = false
    /// Open the real menu-bar Pocket panel at launch (macOS), so screenshots show the actual panel.
    var pocketOpen = false
    /// Create a fresh demo vault and open onboarding at the Recovery Kit step, for screenshots.
    var showRecoveryKit = false
    /// Forces `NSApp.appearance` (macOS).
    var appearance: Appearance?

    enum Appearance: String { case light, dark }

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
            case "--pocket-open": options.pocketOpen = true
            case "--show-recovery-kit": options.showRecoveryKit = true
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
