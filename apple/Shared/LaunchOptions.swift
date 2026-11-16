import Foundation

/// Command-line options (--vault-path, --seed-demo, --pocket-window), parsed in DEBUG builds only. Shared by the macOS and iOS apps.
struct LaunchOptions {
    var vaultURL: URL?
    var seedDemo = false
    var pocketWindow = false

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
            case "--pocket-window": options.pocketWindow = true
            default: break
            }
            i += 1
        }
        #endif
        return options
    }
}
