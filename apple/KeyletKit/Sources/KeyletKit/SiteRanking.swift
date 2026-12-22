import Foundation
import KeyletCore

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

    /// The registrable domain minus its public suffix, lowercased: `github` for `gist.github.com`,
    /// `amazon` for `amazon.de`, `bbc` for `news.bbc.co.uk`. Nil for IP addresses, single labels and
    /// anything with no label left.
    public static func mainLabel(host: String) -> String? {
        let h = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        // The core's public suffix list (private section too, so `alice.github.io` gives `alice`).
        guard let domain = registrableDomain(host: h), let label = domain.split(separator: ".").first else { return nil }
        return String(label)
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
