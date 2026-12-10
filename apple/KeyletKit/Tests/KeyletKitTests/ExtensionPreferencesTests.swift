import Foundation
import Testing
@testable import KeyletKit

@Suite struct BlockedSitesTests {
    @Test func normalizesWhatPeopleTypeOrPaste() {
        #expect(BlockedSites.normalize("example.com") == "example.com")
        #expect(BlockedSites.normalize("  Example.COM  ") == "example.com")
        #expect(BlockedSites.normalize("https://www.Example.com/login?next=/a#x") == "example.com")
        #expect(BlockedSites.normalize("http://user:pw@bank.example.co.uk:8443/") == "bank.example.co.uk")
        #expect(BlockedSites.normalize("*.example.com") == "example.com")
        #expect(BlockedSites.normalize("example.com.") == "example.com")
        #expect(BlockedSites.normalize("localhost") == "localhost")
        #expect(BlockedSites.normalize("192.168.1.1") == "192.168.1.1")
        #expect(BlockedSites.normalize("münchen.de") == "münchen.de")
    }

    /// The same table the extension's test (`web/extension/test/prefs.test.mjs`) reads.
    @Test func sharedVectorAgreesWithTheExtension() throws {
        let v = try SharedVectorTests.load("blocked-sites.json")
        for row in try #require(v["normalize"] as? [[Any]]) {
            let input = try #require(row[0] as? String)
            #expect(BlockedSites.normalize(input) == row[1] as? String, "\(input)")
        }
        let match = try #require(v["match"] as? [String: Any])
        let list = try #require(match["list"] as? [String])
        for row in try #require(match["cases"] as? [[Any]]) {
            let host = try #require(row[0] as? String)
            #expect(BlockedSites.isBlocked(host: host, in: list) == (row[1] as? Bool), "\(host)")
        }
    }

    @Test func rejectsWhatIsNotADomain() {
        for bad in ["", "   ", "nodot", "a b.com", "exa$mple.com", "..com", "a..com", "https://", "/path"] {
            #expect(BlockedSites.normalize(bad) == nil, "\(bad)")
        }
    }

    @Test func aBlockedDomainCoversItsSubdomainsOnly() {
        let list = ["example.com", "bank.co.uk"]
        #expect(BlockedSites.isBlocked(host: "example.com", in: list))
        #expect(BlockedSites.isBlocked(host: "www.example.com", in: list))
        #expect(BlockedSites.isBlocked(host: "login.eu.EXAMPLE.com", in: list))
        #expect(BlockedSites.isBlocked(host: "example.com.", in: list))
        // Not a substring match: notexample.com and example.com.evil.org are different sites.
        #expect(!BlockedSites.isBlocked(host: "notexample.com", in: list))
        #expect(!BlockedSites.isBlocked(host: "example.com.evil.org", in: list))
        #expect(!BlockedSites.isBlocked(host: "co.uk", in: list))
        #expect(!BlockedSites.isBlocked(host: "example.org", in: []))
    }

    @Test func addingSortsDeduplicatesAndFoldsNarrowerEntries() {
        var list = BlockedSites.adding("b.com", to: [])!
        list = BlockedSites.adding("https://www.a.com/x", to: list)!
        #expect(list == ["a.com", "b.com"])
        // Already covered: unchanged.
        #expect(BlockedSites.adding("login.a.com", to: list) == list)
        // A wider entry replaces the narrower ones it covers.
        let narrow = ["login.a.com", "pay.a.com", "b.com"]
        #expect(BlockedSites.adding("a.com", to: narrow) == ["a.com", "b.com"])
        #expect(BlockedSites.adding("nope", to: list) == nil)
    }

    @Test func theListIsCapped() {
        let full = (0..<BlockedSites.limit).map { "site\($0).com" }
        #expect(BlockedSites.adding("one-more.com", to: full) == nil)
        #expect(BlockedSites.sanitized(full + ["extra.com"]).count == BlockedSites.limit)
    }

    @Test func sanitizedCleansAStoredList() {
        #expect(BlockedSites.sanitized(["B.com", "https://www.a.com", "a.com", "junk", "sub.b.com"]) == ["a.com", "b.com"])
    }
}

@Suite struct RestartPolicyTests {
    private let boot = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func sameBootIsNotARestart() {
        #expect(!RestartPolicy.restarted(since: boot, current: boot))
        // The kernel's boot time drifts by a second or two when the clock is corrected.
        #expect(!RestartPolicy.restarted(since: boot, current: boot.addingTimeInterval(2.4)))
        #expect(!RestartPolicy.restarted(since: boot, current: boot.addingTimeInterval(-30)))
    }

    @Test func aLaterBootIsARestart() {
        #expect(RestartPolicy.restarted(since: boot, current: boot.addingTimeInterval(3600)))
        #expect(RestartPolicy.restarted(since: boot, current: boot.addingTimeInterval(RestartPolicy.tolerance + 1)))
    }

    @Test func failsClosedWithoutARecordOrABootTime() {
        #expect(RestartPolicy.restarted(since: nil, current: boot))
        #expect(RestartPolicy.restarted(since: boot, current: nil))
    }

    @Test func offMeansQuickUnlockIsNeverBlockedByARestart() {
        #expect(RestartPolicy.allowsQuickUnlock(required: false, stored: nil, current: nil))
        #expect(RestartPolicy.allowsQuickUnlock(required: false, stored: boot, current: boot.addingTimeInterval(9999)))
    }

    @Test func onBlocksQuickUnlockOnlyAfterARestart() {
        #expect(RestartPolicy.allowsQuickUnlock(required: true, stored: boot, current: boot))
        #expect(!RestartPolicy.allowsQuickUnlock(required: true, stored: boot, current: boot.addingTimeInterval(9999)))
        #expect(!RestartPolicy.allowsQuickUnlock(required: true, stored: nil, current: boot))
    }

    @Test func theRealBootTimeIsPastAndStable() throws {
        let first = try #require(BootClock.current())
        #expect(first < Date())
        #expect(!RestartPolicy.restarted(since: first, current: BootClock.current()))
    }
}

@Suite struct PreferencesBridgeTests {
    @Test func defaultsShowTheListAndBlockNothing() {
        #expect(ExtensionPreferences.default.blockedSites.isEmpty)
        #expect(ExtensionPreferences.default.showListOnFocus)
    }
}
