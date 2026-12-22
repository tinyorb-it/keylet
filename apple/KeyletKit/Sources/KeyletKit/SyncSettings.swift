import Foundation

/// The sync server this device uses, kept in `UserDefaults` (key `keylet.syncServer`).
public struct SyncSettings: @unchecked Sendable {
    static let key = "keylet.syncServer"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    public var serverURL: URL? {
        guard let s = defaults.string(forKey: Self.key), let url = URL(string: s), Self.isAllowed(url)
        else { return nil }
        return url
    }

    /// Shown when a server address is refused.
    public static let rejectionMessage = "Use https, or http only for a server on your own network."

    /// Only addresses `isAllowed` accepts are stored; nil clears the setting.
    public func setServerURL(_ url: URL?) throws {
        guard let url else { defaults.removeObject(forKey: Self.key); return }
        guard Self.isAllowed(url) else { throw VaultError.invalidInput(Self.rejectionMessage) }
        defaults.set(url.absoluteString, forKey: Self.key)
    }

    /// The standard-defaults setting. Setting an invalid URL is ignored.
    public static var serverURL: URL? {
        get { SyncSettings().serverURL }
        set { try? SyncSettings().setServerURL(newValue) }
    }

    /// `https` anywhere; `http` only for a server on the user's own network: `localhost`, `*.local`,
    /// loopback, private and link-local addresses. No user, password, query or fragment.
    public static func isAllowed(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host()?.lowercased(), !host.isEmpty,
              url.user() == nil, url.password() == nil, url.query() == nil, url.fragment() == nil
        else { return false }
        return scheme == "https" || isLocalHost(host)
    }

    private static func isLocalHost(_ host: String) -> Bool {
        if host == "localhost" || host.hasSuffix(".local") { return true }
        let bare = host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
        var v4 = in_addr()
        if inet_pton(AF_INET, bare, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            switch (b[0], b[1]) {
            case (127, _), (10, _), (192, 168), (169, 254): return true
            case (172, 16...31): return true
            default: return false
            }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, bare, &v6) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true }   // ::1
            if b[0] & 0xFE == 0xFC { return true }                                // fc00::/7
            if b[0] == 0xFE && b[1] & 0xC0 == 0x80 { return true }                // fe80::/10
        }
        return false
    }
}
