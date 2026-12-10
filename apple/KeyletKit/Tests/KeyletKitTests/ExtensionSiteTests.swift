import Foundation
import Testing
@testable import KeyletKit

// MARK: - Passkey ops (ADR 0006 §7)

@Suite struct ExtensionPasskeyTests {
    static let origin = "https://example.com"

    static func hash() -> String { TestInitiator.b64(TestInitiator.random(32)) }

    static func createArgs(origin: String = origin, top: String? = origin, rp: String = "example.com",
                           exclude: [String] = [], user: String = "alice") -> [String: Any] {
        var a: [String: Any] = [
            "origin": origin, "rp": ["id": rp, "name": "Example"],
            "user": ["id": TestInitiator.b64(Data(user.utf8)), "name": user, "display_name": "Alice A."],
            "algorithms": [-7, -257], "client_data_hash": hash(), "exclude_credentials": exclude,
            "uv_required": false,
        ]
        if let top { a["top_origin"] = top }
        return a
    }

    static func listArgs(origin: String = origin, top: String? = origin, rp: String = "example.com") -> [String: Any] {
        var a: [String: Any] = ["origin": origin, "rp_id": rp, "allow_credentials": [String]()]
        if let top { a["top_origin"] = top }
        return a
    }

    @Test func createThenCandidatesThenGet() async throws {
        let rig = try await Rig()
        let c = try await rig.client()

        let made = try await c.call("passkey_create", Self.createArgs())
        #expect(made["ok"] as? Bool == true)
        let itemID = try #require(made["item_id"] as? String)
        let credID = try #require(made["credential_id"] as? String)
        for k in ["authenticator_data", "attestation_object", "public_key_spki_der"] {
            #expect(!((made[k] as? String) ?? "").isEmpty)
        }
        #expect(made["algorithm"] as? Int == -7)

        let cands = try await c.call("passkey_candidates", Self.listArgs())
        let items = try #require(cands["items"] as? [[String: Any]])
        #expect(items.count == 1)
        #expect(items[0]["item_id"] as? String == itemID)
        #expect(items[0]["credential_id"] as? String == credID)
        #expect(items[0]["user_name"] as? String == "alice")
        #expect(items[0]["title"] is String)

        // Narrowed by allow_credentials: another credential id finds nothing.
        var other = Self.listArgs()
        other["allow_credentials"] = [TestInitiator.b64(TestInitiator.random(16))]
        #expect(((try await c.call("passkey_candidates", other))["items"] as? [Any])?.isEmpty == true)

        #expect(rig.usage.entry(itemID) == nil)
        let got = try await c.call("passkey_get", [
            "origin": Self.origin, "top_origin": Self.origin, "rp_id": "example.com", "item_id": itemID,
            "client_data_hash": Self.hash(), "uv_required": true,
        ])
        #expect(got["ok"] as? Bool == true)
        #expect(got["credential_id"] as? String == credID)
        for k in ["authenticator_data", "signature", "user_handle"] {
            #expect(!((got[k] as? String) ?? "").isEmpty)
        }
        #expect(TestInitiator.unb64(got["user_handle"] as! String) == Data("alice".utf8))
        // A successful sign-in counts as a use.
        #expect(rig.usage.entry(itemID)?.count == 1)
    }

    @Test func excludedCredentialIsExists() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        let made = try await c.call("passkey_create", Self.createArgs())
        let cred = try #require(made["credential_id"] as? String)
        #expect(try await c.err("passkey_create", Self.createArgs(exclude: [cred], user: "bob")) == "exists")
        // Nothing was stored for bob.
        #expect(((try await c.call("passkey_candidates", Self.listArgs()))["items"] as? [Any])?.count == 1)
    }

    @Test func wrongOriginIsASecurityError() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        let made = try await c.call("passkey_create", Self.createArgs())
        let itemID = try #require(made["item_id"] as? String)
        let evil = "https://evil.com"

        for (op, args) in [
            ("passkey_candidates", Self.listArgs(origin: evil, top: evil)),
            ("passkey_create", Self.createArgs(origin: evil, top: evil)),
            ("passkey_get", ["origin": evil, "top_origin": evil, "rp_id": "example.com", "item_id": itemID,
                             "client_data_hash": Self.hash()] as [String: Any]),
        ] {
            let r = try await c.call(op, args)
            #expect(r["ok"] as? Bool == false, "\(op)")
            #expect(r["err"] as? String == "bad_request", "\(op)")
            #expect(r["security"] as? Bool == true, "\(op)")
        }
        // A subdomain may use its parent's RP ID, and http is refused outside localhost.
        #expect((try await c.call("passkey_candidates", Self.listArgs(origin: "https://login.example.com", top: "https://login.example.com")))["ok"] as? Bool == true)
        let plain = try await c.call("passkey_candidates", Self.listArgs(origin: "http://example.com", top: "http://example.com"))
        #expect(plain["err"] as? String == "bad_request")
        #expect(plain["security"] as? Bool == true)
    }

    @Test func crossOriginIsRefused() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        let r = try await c.call("passkey_candidates", Self.listArgs(origin: Self.origin, top: "https://other.com"))
        #expect(r["ok"] as? Bool == false)
        #expect(r["err"] as? String == "bad_request")
        let create = try await c.call("passkey_create", Self.createArgs(origin: Self.origin, top: "https://other.com"))
        #expect(create["err"] as? String == "bad_request")
        // A top origin that is not http(s) is a plain bad request.
        #expect(try await c.err("passkey_candidates", Self.listArgs(top: "file:///x")) == "bad_request")
    }

    @Test func getNeedsTheItemAmongTheCandidates() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        _ = try await c.call("passkey_create", Self.createArgs())
        let plainLogin = try await rig.add("No passkey here", url: "https://example.com")
        let args: (String) -> [String: Any] = { id in
            ["origin": Self.origin, "top_origin": Self.origin, "rp_id": "example.com", "item_id": id,
             "client_data_hash": Self.hash()]
        }
        #expect(try await c.err("passkey_get", args(plainLogin)) == "no_match")
        #expect(try await c.err("passkey_get", args("00")) == "no_match")
        // A passkey for another site is not a candidate for this RP.
        let c2 = try await c.call("passkey_create", Self.createArgs(origin: "https://other.org", top: "https://other.org", rp: "other.org"))
        let otherItem = try #require(c2["item_id"] as? String)
        #expect(try await c.err("passkey_get", args(otherItem)) == "no_match")
        #expect(try await c.err("passkey_get", ["origin": Self.origin, "rp_id": "example.com"]) == "bad_request")
        #expect(rig.usage.all.isEmpty)
    }

    @Test func lockedAndMalformed() async throws {
        let locked = try await Rig(unlocked: false)
        let lc = try await locked.client()
        for op in ["passkey_candidates", "passkey_get", "passkey_create", "active_site"] {
            #expect(try await lc.err(op, ["origin": Self.origin]) == "locked", "\(op)")
        }
        let rig = try await Rig()
        let c = try await rig.client()
        #expect(try await c.err("passkey_create", ["origin": Self.origin]) == "bad_request")
        var bad = Self.createArgs()
        bad["client_data_hash"] = "AAAA"  // not 32 bytes
        #expect(try await c.err("passkey_create", bad) == "bad_request")
        var noAlgs = Self.createArgs()
        noAlgs["algorithms"] = [-999]
        #expect(try await c.err("passkey_create", noAlgs) == "bad_request")
    }
}

// MARK: - Usage on fill and copy (§8)

@Suite struct ExtensionUsageTests {
    @Test func fillAndCopyRecordUsage() async throws {
        let rig = try await Rig()
        let id = try await rig.add("Example", password: "hunter2", url: "https://example.com")
        let c = try await rig.client()
        let o = "https://example.com"
        // A refused fill is not a use.
        #expect(try await c.err("fill", ["item_id": id, "origin": "https://evil.test", "frame_origin": "https://evil.test"]) == "no_match")
        #expect(rig.usage.entry(id) == nil)
        _ = try await c.call("fill", ["item_id": id, "origin": o, "frame_origin": o])
        #expect(rig.usage.entry(id)?.count == 1)
        _ = try await c.call("copy", ["item_id": id, "field": "password"])
        #expect(rig.usage.entry(id)?.count == 2)
        #expect(rig.host.copies == ["password:\(id)"])
        #expect(try await c.err("copy", ["item_id": id, "field": "totp"]) == "not_found")
        #expect(rig.usage.entry(id)?.count == 2)
    }
}

// MARK: - The site you're on (§8)

@Suite struct ExtensionActiveSiteTests {
    static func report(_ c: Client, _ origin: Any, focused: Bool, title: String = "T") async throws {
        let r = try await c.call("active_site", ["origin": origin, "focused": focused, "title": title])
        #expect(r["ok"] as? Bool == true)
        #expect(r.keys.sorted() == ["id", "ok"])
    }

    @Test func reportsStoreAndResolve() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        #expect(await rig.core.currentSite() == nil)

        try await Self.report(c, "https://github.com/login?x=1", focused: true, title: String(repeating: "é", count: 300))
        let site = try #require(await rig.core.currentSite())
        #expect(site.host == "github.com")
        #expect(site.origin.string == "https://github.com")
        #expect(site.browserName == "Yab")
        #expect(site.title.count == 120)

        // Not http(s), null, or missing: no site.
        for origin: Any in ["chrome://settings", "about:blank", NSNull(), "garbage", "https://u:p@x.com"] {
            try await Self.report(c, origin, focused: true)
            #expect(await rig.core.currentSite() == nil)
        }
        _ = try await c.call("active_site", ["focused": true])
        #expect(await rig.core.currentSite() == nil)
        // Wrong types are ignored rather than trusted.
        let weird = try await c.call("active_site", ["origin": "https://a.com", "focused": "yes", "title": 5])
        #expect(weird["ok"] as? Bool == true)
        // `focused` that is not a Bool counts as not focused: the report only lasts the 2 s grace.
        #expect(await rig.core.currentSite()?.host == "a.com")
        rig.clock.advance(3)
        #expect(await rig.core.currentSite() == nil)
    }

    @Test func twoSecondRule() async throws {
        let rig = try await Rig()
        let c = try await rig.client()
        try await Self.report(c, "https://github.com", focused: true)
        rig.clock.advance(60)
        #expect(await rig.core.currentSite()?.host == "github.com")  // still focused

        try await Self.report(c, "https://github.com", focused: false)
        rig.clock.advance(1.9)
        #expect(await rig.core.currentSite()?.host == "github.com")  // lost focus under 2 s ago
        rig.clock.advance(0.2)
        #expect(await rig.core.currentSite() == nil)  // 2.1 s
    }

    @Test func mostRecentlyReportedConnectionWins() async throws {
        let rig = try await Rig()
        let yab = try await rig.session(try await rig.pairedBrowser(name: "Yab"))
        let chrome = try await rig.session(try await rig.pairedBrowser(name: "Chrome"))
        try await Self.report(yab, "https://a.example", focused: true)
        rig.clock.advance(1)
        try await Self.report(chrome, "https://b.example", focused: true)
        #expect(await rig.core.currentSite()?.browserName == "Chrome")
        rig.clock.advance(1)
        try await Self.report(yab, "https://c.example", focused: true)
        let s = try #require(await rig.core.currentSite())
        #expect(s.browserName == "Yab")
        #expect(s.host == "c.example")

        // An unfocused, expired report does not hide a focused one.
        rig.clock.advance(5)
        try await Self.report(chrome, "https://b.example", focused: false)
        #expect(await rig.core.currentSite()?.browserName == "Chrome")  // just lost focus: still the latest
        rig.clock.advance(3)
        #expect(await rig.core.currentSite()?.browserName == "Yab")

        // A closed connection takes its site with it.
        await rig.core.disconnect(yab.id)
        #expect(await rig.core.currentSite() == nil)
    }

    @Test func requestFillSendsASealedEvent() async throws {
        let rig = try await Rig()
        let id = try await rig.add("GitHub", url: "https://github.com")
        let c = try await rig.client()
        try await Self.report(c, "https://github.com/x", focused: true)
        let site = try #require(await rig.core.currentSite())
        #expect(await rig.core.requestFill(itemID: id, site: site))
        let ev = try c.ini.unframe(try #require(c.sink.next()))
        #expect(ev["ev"] as? String == "fill")
        #expect(ev["item_id"] as? String == id)
        #expect(ev["origin"] as? String == "https://github.com")
        #expect(ev["id"] == nil)

        await rig.core.disconnect(c.id)
        #expect(await rig.core.requestFill(itemID: id, site: site) == false)
    }

    @Test func siteSectionsFromTheVault() async throws {
        let rig = try await Rig()
        let gh = try await rig.add("GitHub", user: "me", url: "https://github.com/login")
        let amazonCom = try await rig.add("Amazon", user: "me", url: "https://www.amazon.com")
        _ = try await rig.add("Bank", user: "me", url: "https://bank.example")
        let c = try await rig.client()

        try await Self.report(c, "https://github.com", focused: true)
        var sections = try await rig.core.siteSections(for: try #require(await rig.core.currentSite()))
        #expect(sections.exact.map(\.id) == [gh])
        #expect(sections.similar.isEmpty)

        // amazon.de: core has no suffix matching, so Amazon (amazon.com) is "similar".
        try await Self.report(c, "https://www.amazon.de", focused: true)
        sections = try await rig.core.siteSections(for: try #require(await rig.core.currentSite()))
        #expect(sections.exact.isEmpty)
        #expect(sections.similar.map(\.id) == [amazonCom])

        // http origin: https-saved logins are neither exact nor hidden from "similar".
        try await Self.report(c, "http://github.com", focused: true)
        sections = try await rig.core.siteSections(for: try #require(await rig.core.currentSite()))
        #expect(sections.exact.isEmpty)
        #expect(sections.similar.map(\.id) == [gh])
    }
}

// MARK: - Ranking and usage (pure)

@Suite struct SiteRankingTests {
    static func item(_ id: String, _ title: String, favorite: Bool = false) -> ItemSummary {
        ItemSummary(
            id: id, kind: .login, title: title, subtitle: "u", username: "u", primaryHost: nil,
            hasTotp: false, favorite: favorite, modifiedMs: 0, trashed: false, collections: [])
    }

    static func cand(_ id: String, _ title: String, _ urls: [String] = [], favorite: Bool = false,
                     passkey: Bool = false) -> SiteCandidate {
        SiteCandidate(summary: item(id, title, favorite: favorite), urls: urls, hasPasskey: passkey)
    }

    @Test func mainLabels() {
        let cases: [(String, String?)] = [
            ("github.com", "github"), ("gist.github.com", "github"), ("amazon.de", "amazon"),
            ("www.amazon.co.uk", "amazon"), ("news.bbc.co.uk", "bbc"), ("shop.example.com.au", "example"),
            ("mysite.github.io", "mysite"), ("a.b.c.example.org", "example"), ("EXAMPLE.COM", "example"),
            ("localhost", nil), ("192.168.1.1", nil), ("[::1]", nil), ("", nil), ("co.uk", nil), ("web.facebook.com", "facebook"),
        ]
        for (host, label) in cases { #expect(SiteRanking.mainLabel(host: host) == label, "\(host)") }
    }

    @Test func exactThenSimilarExcludingExact() {
        let all = [
            Self.cand("1", "GitHub", ["https://github.com"]),
            Self.cand("2", "Work", ["https://gist.github.com/login"]),
            Self.cand("3", "Amazon", ["https://amazon.com"]),
            Self.cand("4", "Bank", ["https://bank.example"]),
            Self.cand("5", "My github token", []),
        ]
        // gist.github.com: core matched the item stored with that exact host.
        let s = SiteRanking.sections(
            host: "gist.github.com", exactIDs: ["2"], candidates: all, usage: [:], now: Date())
        #expect(s.exact.map(\.id) == ["2"])
        #expect(s.similar.map(\.id) == ["1", "5"])  // title order, exact one excluded

        let de = SiteRanking.sections(host: "amazon.de", exactIDs: [], candidates: all, usage: [:], now: Date())
        #expect(de.exact.isEmpty)
        #expect(de.similar.map(\.id) == ["3"])
    }

    @Test func shortLabelsAndTrashedAndLimit() {
        let short = [Self.cand("1", "X marks", ["https://x.com"]), Self.cand("2", "Fiction", ["https://ft.com"])]
        #expect(SiteRanking.sections(host: "x.com", exactIDs: [], candidates: short, usage: [:], now: Date()).similar.isEmpty)
        #expect(SiteRanking.sections(host: "ft.com", exactIDs: [], candidates: short, usage: [:], now: Date()).similar.isEmpty)

        var many = (0..<9).map { Self.cand("m\($0)", "Acme \($0)", []) }
        var gone = Self.item("t", "Acme trashed")
        gone.trashed = true
        many.append(SiteCandidate(summary: gone, urls: [], hasPasskey: false))
        let s = SiteRanking.sections(host: "acme.io", exactIDs: [], candidates: many, usage: [:], now: Date())
        #expect(s.similar.count == SiteRanking.maxSimilar)
        #expect(!s.similar.contains { $0.id == "t" })
    }

    @Test func orderIsFrecencyThenFavouriteThenTitle() {
        let now = Date()
        func ms(_ ago: TimeInterval) -> Int64 { Int64(now.addingTimeInterval(-ago).timeIntervalSince1970 * 1000) }
        let day: TimeInterval = 86_400
        let all = [
            Self.cand("a", "Alpha", ["https://s.test"]),
            Self.cand("b", "Bravo", ["https://s.test"], favorite: true),
            Self.cand("c", "Charlie", ["https://s.test"]),
            Self.cand("d", "Delta", ["https://s.test"]),
            Self.cand("e", "Echo", ["https://s.test"]),
        ]
        let usage: [String: ItemUsageStore.Entry] = [
            "c": .init(lastUsedMs: ms(0), count: 3),          // 3.0
            "d": .init(lastUsedMs: ms(28 * day), count: 24),  // 6.0 after two half-lives: old but frequent wins
            "e": .init(lastUsedMs: ms(0), count: 5),          // 5.0
        ]
        let s = SiteRanking.sections(host: "s.test", exactIDs: ["a", "b", "c", "d", "e"], candidates: all, usage: usage, now: now)
        #expect(s.exact.map(\.id) == ["d", "e", "c", "b", "a"])
        // Equal scores: favourite first, then title.
        let none = SiteRanking.sections(host: "s.test", exactIDs: ["a", "b", "c"], candidates: all, usage: [:], now: now)
        #expect(none.exact.map(\.id) == ["b", "a", "c"])
    }

    @Test func passkeyFlagTravels() {
        let s = SiteRanking.sections(
            host: "s.test", exactIDs: ["a"], candidates: [Self.cand("a", "A", [], passkey: true)], usage: [:], now: Date())
        #expect(s.exact.first?.hasPasskey == true)
    }
}

@Suite struct ItemUsageStoreTests {
    @Test func recordsCountAndRecency() {
        let store = ItemUsageStore()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        store.record("a", at: t0)
        store.record("a", at: t0.addingTimeInterval(10))
        store.record("b", at: t0)
        #expect(store.entry("a")?.count == 2)
        #expect(store.entry("a")?.lastUsedMs == Int64((t0.timeIntervalSince1970 + 10) * 1000))
        #expect(store.entry("zzz") == nil)
        // Prune forgets deleted items.
        store.prune(keeping: ["a"])
        #expect(store.all.keys.sorted() == ["a"])
    }

    @Test func frecencyHalvesEveryTwoWeeks() {
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let e = ItemUsageStore.Entry(lastUsedMs: Int64(t0.timeIntervalSince1970 * 1000), count: 8)
        #expect(ItemUsageStore.frecency(e, now: t0) == 8)
        #expect(abs(ItemUsageStore.frecency(e, now: t0.addingTimeInterval(14 * 86_400)) - 4) < 1e-9)
        #expect(abs(ItemUsageStore.frecency(e, now: t0.addingTimeInterval(28 * 86_400)) - 2) < 1e-9)
        #expect(ItemUsageStore.frecency(nil, now: t0) == 0)
        // A clock that went backwards doesn't boost past the count.
        #expect(ItemUsageStore.frecency(e, now: t0.addingTimeInterval(-1000)) == 8)
    }

    @Test func persistsIdsOnly() throws {
        let name = "keylet.usage.test.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        ItemUsageStore(defaults: defaults).record("item-123")
        let again = ItemUsageStore(defaults: defaults)
        #expect(again.entry("item-123")?.count == 1)
        let blob = try #require(defaults.data(forKey: "keylet.itemUsage"))
        let json = try #require(JSONSerialization.jsonObject(with: blob) as? [String: [String: Any]])
        #expect(json.keys.sorted() == ["item-123"])
        #expect(json["item-123"]?.keys.sorted() == ["count", "lastUsedMs"])
    }

    @Test func oldEntriesAndHugeCountsAreBounded() {
        let store = ItemUsageStore()
        let now = Date()
        store.record("old", at: now.addingTimeInterval(-400 * 86_400))
        store.record("new", at: now)  // writing drops entries unused for a year
        #expect(store.all.keys.sorted() == ["new"])
        for _ in 0..<(ItemUsageStore.countCap + 50) { store.record("new", at: now) }
        #expect(store.entry("new")?.count == ItemUsageStore.countCap)
    }
}
