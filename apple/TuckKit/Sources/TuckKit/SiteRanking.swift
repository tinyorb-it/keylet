import Foundation

/// What the ranking needs to know about one login beyond its summary.
public struct SiteCandidate: Equatable, Sendable {
    public let summary: ItemSummary
    public let urls: [String]
    public let hasPasskey: Bool

    public init(summary: ItemSummary, urls: [String], hasPasskey: Bool) {
        self.summary = summary
        self.urls = urls
        self.hasPasskey = hasPasskey
    }
}

/// One row of the Pocket's site section.
public struct SiteRow: Equatable, Sendable, Identifiable {
    public let item: ItemSummary
    public let hasPasskey: Bool
    public var id: String { item.id }
}

/// The Pocket's site section: exact host matches, then "Similar" logins (ADR 0006 §8).
public struct SiteSections: Equatable, Sendable {
    public var exact: [SiteRow]
    public var similar: [SiteRow]
    public var isEmpty: Bool { exact.isEmpty && similar.isEmpty }
    public static let empty = SiteSections(exact: [], similar: [])
    public init(exact: [SiteRow], similar: [SiteRow]) {
        self.exact = exact
        self.similar = similar
    }
}

public enum SiteRanking {
    /// "Similar" rows shown at most.
    public static let maxSimilar = 5
    /// Labels shorter than this never match by similarity ("x", "ft", ...).
    public static let minLabelLength = 3

    /// Multi-part public suffixes the label extraction knows. There is no public-suffix helper in the core
    /// FFI, so this is a deliberately small built-in list of the common ones; every other host falls back to
    /// "the last label is the suffix". A wrong guess only changes what counts as "similar", never what is filled.
    static let multiPartSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
        "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.hk", "com.tw", "com.sg", "com.my", "com.ph", "com.vn", "com.tr", "com.mx", "com.ar",
        "com.co", "com.pe", "com.ua", "com.pl", "com.eg", "com.sa", "com.pk", "com.ng", "com.bd",
        "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "gov.in",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        "co.za", "org.za", "net.za", "gov.za",
        "co.il", "org.il", "ac.il", "co.id", "or.id", "co.th", "in.th", "ac.th",
        "co.ke", "co.tz", "co.ug", "co.zw", "co.ve", "co.cr", "com.ec", "com.uy", "com.py",
        "github.io", "gitlab.io", "pages.dev", "netlify.app", "vercel.app", "herokuapp.com",
        "blogspot.com", "appspot.com", "web.app", "firebaseapp.com", "azurewebsites.net",
        "cloudfront.net", "s3.amazonaws.com",
    ]

    /// The registrable domain minus its public suffix, lowercased: `github` for `gist.github.com`,
    /// `amazon` for `amazon.de`, `bbc` for `news.bbc.co.uk`. Nil for IP addresses, single labels and
    /// anything with no label left.
    public static func mainLabel(host: String) -> String? {
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        if h.hasPrefix("[") || h.contains(":") { return nil }  // IPv6
        let labels = h.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.count >= 2, !labels.contains("") else { return nil }
        if labels.allSatisfy({ Int($0) != nil }) { return nil }  // IPv4
        // The longest known suffix wins; otherwise the last label.
        var suffixLen = 1
        for n in stride(from: min(3, labels.count - 1), through: 2, by: -1)
        where multiPartSuffixes.contains(labels.suffix(n).joined(separator: ".")) {
            suffixLen = n
            break
        }
        guard labels.count > suffixLen else { return nil }
        return labels[labels.count - suffixLen - 1]
    }

    /// Does the login mention `label` in its title or in any stored URL?
    static func mentions(_ c: SiteCandidate, label: String) -> Bool {
        if c.summary.title.lowercased().contains(label) { return true }
        return c.urls.contains { $0.lowercased().contains(label) }
    }

    /// Splits `candidates` into the site's sections.
    ///
    /// - Parameters:
    ///   - host: the site's host, from the extension.
    ///   - exactIDs: ids of the logins that match `host` (core `matches_for_host` plus the §4 scheme rule);
    ///     the caller computes them because they need the vault.
    ///   - candidates: every live login.
    ///
    /// Each section is ordered by frecency (higher first), then favourites, then title. "Similar" excludes
    /// the exact ones and is cut to `maxSimilar`.
    public static func sections(
        host: String, exactIDs: Set<String>, candidates: [SiteCandidate], usage: [String: ItemUsageStore.Entry],
        now: Date
    ) -> SiteSections {
        func order(_ a: SiteCandidate, _ b: SiteCandidate) -> Bool {
            let fa = ItemUsageStore.frecency(usage[a.summary.id], now: now)
            let fb = ItemUsageStore.frecency(usage[b.summary.id], now: now)
            if fa != fb { return fa > fb }
            if a.summary.favorite != b.summary.favorite { return a.summary.favorite }
            let t = a.summary.title.localizedCaseInsensitiveCompare(b.summary.title)
            if t != .orderedSame { return t == .orderedAscending }
            return a.summary.id < b.summary.id
        }
        let live = candidates.filter { !$0.summary.trashed }
        let exact = live.filter { exactIDs.contains($0.summary.id) }.sorted(by: order)
        var similar: [SiteCandidate] = []
        if let label = mainLabel(host: host), label.count >= minLabelLength {
            similar = live.filter { !exactIDs.contains($0.summary.id) && mentions($0, label: label) }
                .sorted(by: order)
            similar = Array(similar.prefix(maxSimilar))
        }
        func rows(_ l: [SiteCandidate]) -> [SiteRow] { l.map { SiteRow(item: $0.summary, hasPasskey: $0.hasPasskey) } }
        return SiteSections(exact: rows(exact), similar: rows(similar))
    }
}
