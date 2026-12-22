import Foundation
import KeyletCore

/// A web origin as the browser extension reports it (ADR 0006 §4): `http` or `https` only.
public struct ExtensionOrigin: Equatable, Sendable {
    public let scheme: String
    /// Lowercased, without brackets for IPv6.
    public let host: String
    public let port: Int?

    /// `scheme://host[:port]`, the form stored as a login's URL.
    public var string: String {
        let h = host.contains(":") ? "[\(host)]" : host
        return "\(scheme)://\(h)\(port.map { ":\($0)" } ?? "")"
    }

    public var isSecure: Bool { scheme == "https" }

    /// Same scheme and the same registrable domain (core public suffix list), never for IPs or single labels.
    public func isSameSite(as other: ExtensionOrigin) -> Bool {
        guard scheme == other.scheme, let a = registrableDomain(host: host) else { return false }
        return a == registrableDomain(host: other.host)
    }

    /// Nil unless `text` is an http or https URL with a host and no credentials. A path, query or
    /// fragment is dropped. The scheme's default port is dropped.
    public init?(_ text: String) {
        guard let c = URLComponents(string: text),
            let scheme = c.scheme?.lowercased(), scheme == "http" || scheme == "https",
            c.user == nil, c.password == nil,
            let host = c.host?.lowercased(), !host.isEmpty
        else { return nil }
        self.scheme = scheme
        self.host = host
        let defaultPort = scheme == "https" ? 443 : 80
        self.port = c.port.flatMap { $0 == defaultPort ? nil : $0 }
    }
}
