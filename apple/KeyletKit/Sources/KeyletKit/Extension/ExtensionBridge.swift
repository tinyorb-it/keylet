import Foundation
import os

/// The app's side of the browser extension channel (ADR 0006): the protocol core plus, on the Mac,
/// the Unix-socket server in front of it.
public final class ExtensionBridge: Sendable {
    public let core: ExtensionBridgeCore
    private let socketPath: String
    /// The pairing files a remote wipe deletes (ADR 0008 §3): the paired list and the app's static key.
    public let pairingFiles: [URL]
    #if os(macOS)
    private let server: ExtensionSocketServer
    #endif
    private let log = Logger(subsystem: "app.keylet.Keylet", category: "extension")

    /// - Parameters:
    ///   - usage: Where fills, copies and passkey sign-ins are counted (§8).
    ///   - directory: Where `kx.sock`, `ext-key.bin` and `ext-paired.json` live. Defaults to Application Support.
    public init(
        service: VaultService, host: any ExtensionHost, appVersion: String, directory: URL? = nil,
        usage: ItemUsageStore = ItemUsageStore(), namespace: String? = nil
    ) throws {
        // DEBUG only (end-to-end tests): `NAME-kx.sock`, `NAME-ext-key.bin`, `NAME-ext-paired.json`. Release ignores it.
        var prefix = ""
        #if DEBUG
        if let namespace, !namespace.isEmpty { prefix = namespace + "-" }
        #endif
        let dir = try directory ?? FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let store = ExtensionStore(directory: dir, prefix: prefix)
        pairingFiles = [store.pairedURL, store.keyURL]
        core = ExtensionBridgeCore(
            service: service, store: store, host: host, appVersion: appVersion, usage: usage)
        socketPath = dir.appending(path: "\(prefix)kx.sock").path
        #if os(macOS)
        server = ExtensionSocketServer(core: core, path: socketPath)
        #endif
    }

    /// Starts listening. Logs and returns false when the bridge can't run (path too long, or another
    /// copy of the app already owns the socket); the app carries on without it.
    @discardableResult
    public func start() -> Bool {
        #if os(macOS)
        do {
            try server.start()
            return true
        } catch {
            log.error("browser bridge did not start: \(String(describing: error), privacy: .public)")
            return false
        }
        #else
        return false
        #endif
    }

    public func stop() {
        #if os(macOS)
        server.stop()
        #endif
    }

    /// Tell the bridge the vault locked (`true`) or unlocked (`false`).
    public func lockChanged(locked: Bool) {
        let core = core
        Task { await core.lockChanged(locked: locked) }
    }

    /// Tell the extension what Settings › Autofill now says (blocked sites, inline list).
    public func setPreferences(_ prefs: ExtensionPreferences) {
        let core = core
        Task { await core.setPreferences(prefs) }
    }

    public func pairedBrowsers() async -> [PairedBrowser] { await core.pairedBrowsers() }
    public func removePaired(pub: String) async { await core.removePaired(pub: pub) }
    public func browsersNeedingUpdate() async -> Set<String> { await core.browsersNeedingUpdate() }
}
