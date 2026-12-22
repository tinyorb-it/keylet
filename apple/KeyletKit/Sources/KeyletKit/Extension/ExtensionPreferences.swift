import Foundation

/// What the owner tells the browser extension to do on web pages (Settings › Autofill). The app owns these; the
/// extension asks for them over the sealed channel (`prefs`, ADR 0006 §4) and enforces them in the browser.
public struct ExtensionPreferences: Equatable, Sendable {
    /// Domains where Keylet never shows the field icon, the inline list or a save offer. Normalised: lowercase,
    /// no scheme, path, port or `www.`; each covers its subdomains too (see `BlockedSites`).
    public var blockedSites: [String]
    /// Open the inline list as soon as a login field is focused (default). Off: only the field icon shows.
    public var showListOnFocus: Bool

    public init(blockedSites: [String] = [], showListOnFocus: Bool = true) {
        self.blockedSites = blockedSites
        self.showListOnFocus = showListOnFocus
    }

    public static let `default` = ExtensionPreferences()
}

/// The list of websites where Keylet stays out of the way.
public enum BlockedSites {
    /// At most this many entries (the list travels in every session's first reply).
    public static let limit = 200

    /// A domain from what the owner typed or pasted: `https://www.Example.com/login?x=1` and `*.example.com` both
    /// become `example.com`. Nil when nothing usable is left (empty, no dot, spaces, odd characters).
    public static func normalize(_ input: String) -> String? {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let r = s.range(of: "://") { s = String(s[r.upperBound...]) }
        if let cut = s.firstIndex(where: { "/?#".contains($0) }) { s = String(s[..<cut]) }
        if let at = s.lastIndex(of: "@") { s = String(s[s.index(after: at)...]) }
        // A port, but not the colons of an IPv6 literal.
        if s.filter({ $0 == ":" }).count == 1, let colon = s.firstIndex(of: ":") { s = String(s[..<colon]) }
        while s.hasPrefix("*.") { s.removeFirst(2) }
        if s.hasPrefix("www.") { s.removeFirst(4) }
        while s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253, !s.hasPrefix("."), !s.contains("..") else { return nil }
        // Letters, digits, dash, underscore and dots. Non-ASCII letters pass (internationalised names).
        let ok = s.unicodeScalars.allSatisfy {
            $0 == "." || $0 == "-" || $0 == "_" || $0.properties.isAlphabetic || ("0"..."9").contains($0)
        }
        guard ok, s.contains(".") || s == "localhost" else { return nil }
        return s
    }

    /// Whether `host` is one of `list` or a subdomain of one.
    public static func isBlocked(host: String, in list: [String]) -> Bool {
        var h = host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        return list.contains { h == $0 || h.hasSuffix("." + $0) }
    }

    /// `list` with `input` added (sorted, no duplicates, none that a shorter entry already covers), or nil when
    /// `input` isn't a domain or the list is full.
    public static func adding(_ input: String, to list: [String]) -> [String]? {
        guard let domain = normalize(input), list.count < limit else { return nil }
        if isBlocked(host: domain, in: list) { return list }
        // The new entry swallows any narrower ones already there.
        let kept = list.filter { !($0 == domain || $0.hasSuffix("." + domain)) }
        return (kept + [domain]).sorted()
    }

    /// Cleans a stored list: normalised, de-duplicated, sorted, capped.
    public static func sanitized(_ list: [String]) -> [String] {
        var out: [String] = []
        for item in list { if let next = adding(item, to: out) { out = next } }
        return out
    }
}
