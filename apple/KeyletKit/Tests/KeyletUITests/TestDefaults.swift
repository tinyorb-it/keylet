import Foundation

/// Throw-away `UserDefaults` suites for tests. Every suite made here is removed (domain and the
/// `~/Library/Preferences/<name>.plist` file) when the test process exits, so none are left behind.
enum TestDefaults {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var suites: [(name: String, defaults: UserDefaults)] = []
    nonisolated(unsafe) private static var registered = false

    static func make(_ prefix: String) -> UserDefaults {
        make(name: "\(prefix)-\(UUID().uuidString)")
    }

    static func make(name: String) -> UserDefaults {
        lock.lock()
        defer { lock.unlock() }
        let defaults = UserDefaults(suiteName: path(name))!
        suites.append((name, defaults))
        if !registered {
            registered = true
            atexit { TestDefaults.cleanUpAll() }
        }
        return defaults
    }

    /// An absolute path as the suite name keeps the plist under the temp folder, out of `~/Library/Preferences`.
    private static func path(_ name: String) -> String {
        FileManager.default.temporaryDirectory.appending(path: name).path
    }

    private static func cleanUpAll() {
        lock.lock()
        let all = suites
        lock.unlock()
        for (name, defaults) in all {
            defaults.removePersistentDomain(forName: path(name))
            CFPreferencesSynchronize(path(name) as CFString, kCFPreferencesCurrentUser, kCFPreferencesAnyHost)
        }
        // The preferences daemon writes asynchronously and can recreate a file; delete until it stays gone.
        let prefs = FileManager.default.temporaryDirectory
        for _ in 0..<10 {
            Thread.sleep(forTimeInterval: 0.05)
            for (name, _) in all { try? FileManager.default.removeItem(at: prefs.appending(path: "\(name).plist")) }
        }
    }
}
