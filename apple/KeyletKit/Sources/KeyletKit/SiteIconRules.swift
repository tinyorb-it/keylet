import Foundation

/// The rules for asking a website for its own icon. A port of `web/desktop/src-tauri/src/icons.rs`, so the Mac
/// and the Windows app agree on who may be asked and what is accepted:
///
/// - Only the site's own pages are asked: its home page for `<link rel="icon">` / `apple-touch-icon`, then
///   `/favicon.ico`. Never a third-party favicon service, so no one else learns which sites are in the vault.
/// - HTTPS only, public host names only (no IP addresses, no `localhost`, no `.local` / `.lan` names), so opening
///   the vault never probes the local network.
/// - Answers are recognised by their first bytes and capped in size.
public enum SiteIconRules {
    /// Largest home page read.
    public static let maxHTML = 512 * 1024
    /// Largest icon accepted.
    public static let maxImage = 300 * 1024
    /// At most this many redirects are followed.
    public static let maxRedirects = 4
    /// At most this many candidate icon URLs are tried per site.
    public static let maxCandidates = 5
    /// A site with no icon (or a failed refresh) is asked again after this long.
    public static let missTTL: TimeInterval = 3 * 24 * 3600
    /// A found icon is fetched again after this long (the old one is kept if that fails).
    public static let hitTTL: TimeInterval = 30 * 24 * 3600

    private static let localSuffixes = [
        "localhost", "local", "lan", "home", "internal", "intranet", "corp", "home.arpa",
    ]

    /// A host name worth asking: lowercase, has a dot, not an IP address, not a local name. Nil otherwise.
    public static func publicHost(_ host: String) -> String? {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        guard !h.isEmpty, h.utf8.count <= 253, h.contains(".") else { return nil }
        // Letters, digits, dots and hyphens only (an international name must come as punycode).
        guard h.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2E || $0 == 0x2D })
        else { return nil }
        let labels = h.split(separator: ".", omittingEmptySubsequences: false)
        // A dotted number like 10.10.10 is not a public name either (nor is 10.10.10.136).
        if labels.allSatisfy({ $0.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 } }) { return nil }
        for s in localSuffixes where h == s || h.hasSuffix("." + s) { return nil }
        for l in labels where l.isEmpty || l.utf8.count > 63 || l.hasPrefix("-") || l.hasSuffix("-") { return nil }
        return h
    }

    /// True for an `https` URL on a public host name: the only kind that is ever requested or followed.
    public static func isAllowed(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https", let host = url.host(percentEncoded: false) else { return false }
        return publicHost(host) != nil
    }

    /// One icon URL a page names for itself. `full` is true for a touch icon (a full-bleed tile).
    public struct Candidate: Equatable, Sendable {
        public let url: URL
        public let full: Bool
    }

    /// Candidate icon URLs from a page's `<link>` tags, best first.
    public static func iconLinks(html: String, base: URL) -> [Candidate] {
        let bytes = Array(html.utf8)
        let lower = bytes.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }
        let needle = Array("<link".utf8)
        var found: [(score: Int, order: Int, url: URL, full: Bool)] = []
        var at = 0
        while let i = indexOf(needle, in: lower, from: at) {
            guard let len = lower[i...].firstIndex(of: 0x3E) else { break }
            let tag = Array(bytes[i..<len])
            at = len
            let rel = (attribute("rel", in: tag) ?? "").lowercased()
            let tokens = rel.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" || $0 == "\u{0C}" })
            let touch = tokens.contains { $0.hasPrefix("apple-touch-icon") }
            guard touch || tokens.contains("icon") else { continue }
            guard let rawHref = attribute("href", in: tag) else { continue }
            let href = rawHref.replacingOccurrences(of: "&amp;", with: "&").trimmingCharacters(in: .whitespacesAndNewlines)
            if href.lowercased().hasPrefix("data:") || href.isEmpty { continue }
            guard let url = URL(string: href, relativeTo: base)?.absoluteURL else { continue }
            let svg = (attribute("type", in: tag)?.contains("svg") ?? false) || url.path.lowercased().hasSuffix(".svg")
            let declared = attribute("sizes", in: tag).flatMap { sizes -> Int? in
                sizes.split(whereSeparator: { $0 == " " || $0 == "\t" }).compactMap { wh -> Int? in
                    wh.split(whereSeparator: { $0 == "x" || $0 == "X" }).first.flatMap { Int($0) }
                }.max()
            }
            let size = declared ?? (touch ? 180 : svg ? 256 : 32)
            // Sharp at 56 px on a 2x screen: prefer 96 to 256, then bigger, then the biggest small one.
            let score: Int
            if (96...256).contains(size) { score = 2000 + size }
            else if size > 256 { score = 1500 - size / 8 }
            else { score = size }
            found.append((score, found.count, url, touch))
        }
        found.sort { $0.score != $1.score ? $0.score > $1.score : $0.order < $1.order }
        return found.map { Candidate(url: $0.url, full: $0.full) }
    }

    private static func indexOf(_ needle: [UInt8], in hay: [UInt8], from: Int) -> Int? {
        guard !needle.isEmpty, hay.count >= needle.count, from <= hay.count - needle.count else { return nil }
        var i = from
        let last = hay.count - needle.count
        while i <= last {
            if hay[i] == needle[0], hay[i..<i + needle.count].elementsEqual(needle) { return i }
            i += 1
        }
        return nil
    }

    /// The value of attribute `name` in one tag (quoted or bare), or nil.
    static func attribute(_ name: String, in tag: [UInt8]) -> String? {
        let lower = tag.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 32 : $0 }
        let needle = Array(name.utf8)
        var from = 0
        func isSpace(_ b: UInt8) -> Bool { b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D || b == 0x0C }
        while let s = indexOf(needle, in: lower, from: from) {
            from = s + needle.count
            guard s > 0, isSpace(lower[s - 1]) else { continue }
            var p = s + needle.count
            while p < tag.count, isSpace(tag[p]) { p += 1 }
            guard p < tag.count, tag[p] == 0x3D else { continue }
            p += 1
            while p < tag.count, isSpace(tag[p]) { p += 1 }
            guard p < tag.count else { return nil }
            let value: ArraySlice<UInt8>
            if tag[p] == 0x22 || tag[p] == 0x27 {
                let quote = tag[p]
                let rest = tag[(p + 1)...]
                value = rest.prefix { $0 != quote }
            } else {
                value = tag[p...].prefix { !isSpace($0) && $0 != 0x3E }
            }
            return String(decoding: value, as: UTF8.self)
        }
        return nil
    }

    /// The image type from the first bytes, or nil when it isn't an image we show.
    public static func sniff(_ b: Data) -> String? {
        let b = [UInt8](b.prefix(1024))
        guard b.count >= 4 else { return nil }
        if b.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return "image/png" }
        if b.starts(with: [0xFF, 0xD8, 0xFF]) { return "image/jpeg" }
        if b.starts(with: Array("GIF8".utf8)) { return "image/gif" }
        if b.count > 12, b.starts(with: Array("RIFF".utf8)), Array(b[8..<12]) == Array("WEBP".utf8) { return "image/webp" }
        if b.starts(with: [0, 0, 1, 0]) { return "image/x-icon" }
        let head = String(decoding: b, as: UTF8.self).lowercased()
        if head.contains("<svg"), !head.contains("<html") { return "image/svg+xml" }
        return nil
    }
}
