import CryptoKit
import Foundation
import Testing
@testable import KeyletKit

// MARK: - Helpers

/// A 1x1 PNG.
private let tinyPNG = Data(base64Encoded:
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==")!

private func tempDir() -> URL {
    FileManager.default.temporaryDirectory.appending(path: "keylet-icons-\(UUID().uuidString)", directoryHint: .isDirectory)
}

/// Answers from a table and remembers every URL it was asked for.
private final class FakeTransport: SiteIconTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [URL: SiteIconResponse] = [:]
    private var log: [URL] = []

    func serve(_ url: String, _ data: Data, status: Int = 200, finalURL: String? = nil) {
        let u = URL(string: url)!
        lock.withLock { answers[u] = SiteIconResponse(data: data, finalURL: URL(string: finalURL ?? url)!, status: status) }
    }

    func clear() { lock.withLock { answers = [:] } }
    var requested: [URL] { lock.withLock { log } }
    var requestedStrings: [String] { requested.map(\.absoluteString) }
    func resetLog() { lock.withLock { log = [] } }

    func get(_ url: URL, accept: String, maxBytes: Int, truncating: Bool) async -> SiteIconResponse? {
        lock.withLock {
            log.append(url)
            guard let r = answers[url] else { return nil }
            if r.data.count > maxBytes {
                return truncating ? SiteIconResponse(data: r.data.prefix(maxBytes), finalURL: r.finalURL, status: r.status) : nil
            }
            return r
        }
    }
}

private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var t: Date
    init(_ t: Date = Date(timeIntervalSince1970: 1_800_000_000)) { self.t = t }
    var now: Date { lock.withLock { t } }
    func advance(days: Double) { lock.withLock { t = t.addingTimeInterval(days * 86_400) } }
}

private let secretA = Data(repeating: 0xA1, count: 32)
private let secretB = Data(repeating: 0xB2, count: 32)
private let vaultID = String(repeating: "ab", count: 16)

private func page(_ links: String) -> Data { Data("<html><head>\(links)</head></html>".utf8) }

// MARK: - Origin rule and parsing (port of web/desktop/src-tauri/src/icons.rs)

@Suite struct SiteIconRulesTests {
    @Test func onlyPublicNames() {
        #expect(SiteIconRules.publicHost("GitHub.com") == "github.com")
        #expect(SiteIconRules.publicHost("mail.example.co.uk.") == "mail.example.co.uk")
        for bad in ["10.10.10.136", "192.168.100.100", "localhost", "nas.local", "router.lan", "printer", "::1", "[::1]",
                    "a b.com", "x.internal", "10.10.10", "-a.com", "a..com", "", "münchen.de", "foo.home.arpa", "corp"] {
            #expect(SiteIconRules.publicHost(bad) == nil, "\(bad)")
        }
    }

    @Test(arguments: [
        ("https://example.com/i.png", true), ("https://cdn.example.com:8443/i.png", true),
        ("http://example.com/i.png", false), ("https://10.0.0.1/i.png", false), ("https://localhost/i.png", false),
        ("https://nas.local/i.png", false), ("ftp://example.com/i.png", false), ("data:image/png;base64,AAAA", false),
    ])
    func allowedURLs(url: String, allowed: Bool) {
        #expect(SiteIconRules.isAllowed(URL(string: url)!) == allowed)
    }

    @Test func picksTheSharpestLink() {
        let base = URL(string: "https://example.com/login")!
        let html = """
            <head><link rel="shortcut icon" href="/favicon.ico">
            <LINK REL='icon' sizes='32x32' href='/i32.png'><link rel="icon" sizes="192x192" href="https://cdn.example.com/i192.png?a=1&amp;b=2">
            <link rel="apple-touch-icon" href="touch.png"><link rel="mask-icon" href="/mask.svg"><link rel="stylesheet" href="/x.css"></head>
            """
        let found = SiteIconRules.iconLinks(html: html, base: base)
        let urls = found.map(\.url.absoluteString)
        #expect(urls[0] == "https://cdn.example.com/i192.png?a=1&b=2")
        #expect(urls[1] == "https://example.com/touch.png")
        #expect(urls.contains("https://example.com/i32.png"))
        #expect(!urls.contains { $0.contains("mask") || $0.contains("x.css") })
        #expect(found.contains { $0.url.path == "/touch.png" && $0.full })
        #expect(found.first { $0.url.path == "/i32.png" }?.full == false)
    }

    @Test func ignoresDataURLsAndLinksWithoutHref() {
        let base = URL(string: "https://example.com/")!
        let html = #"<link rel="icon" href="data:image/png;base64,AAAA"><link rel="icon"><link rel="icon" href="">"#
        #expect(SiteIconRules.iconLinks(html: html, base: base).isEmpty)
    }

    @Test func sameSizeKeepsPageOrder() {
        let base = URL(string: "https://example.com/")!
        let html = #"<link rel="icon" href="/a.png"><link rel="icon" href="/b.png"><link rel="icon" href="/c.png">"#
        #expect(SiteIconRules.iconLinks(html: html, base: base).map(\.url.path) == ["/a.png", "/b.png", "/c.png"])
    }

    @Test func resolvesRelativeAndProtocolRelativeLinks() {
        let base = URL(string: "https://www.example.com/a/b")!
        let html = #"<link rel="icon" sizes="128x128" href="//static.example.net/i.png"><link rel="icon" href="../up.png"><link rel="icon" href=bare.png>"#
        let urls = SiteIconRules.iconLinks(html: html, base: base).map(\.url.absoluteString)
        #expect(urls.contains("https://static.example.net/i.png"))
        #expect(urls.contains("https://www.example.com/up.png"))
        #expect(urls.contains("https://www.example.com/a/bare.png"))
    }

    @Test func sniffsImagesOnly() {
        #expect(SiteIconRules.sniff(Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2])) == "image/png")
        #expect(SiteIconRules.sniff(Data([0, 0, 1, 0, 1, 0])) == "image/x-icon")
        #expect(SiteIconRules.sniff(Data([0xFF, 0xD8, 0xFF, 0xE0])) == "image/jpeg")
        #expect(SiteIconRules.sniff(Data("<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'/>".utf8)) == "image/svg+xml")
        #expect(SiteIconRules.sniff(Data("<!doctype html><html><svg/></html>".utf8)) == nil)
        #expect(SiteIconRules.sniff(Data("hello world".utf8)) == nil)
        #expect(SiteIconRules.sniff(Data()) == nil)
    }

    @Test func normalizerMakesOurOwnPNGAndRefusesTheRest() throws {
        let png = try #require(IconNormalizer.normalize(tinyPNG, mime: "image/png"))
        #expect(SiteIconRules.sniff(png) == "image/png")
        #expect(IconNormalizer.normalize(Data("<svg xmlns='http://www.w3.org/2000/svg'/>".utf8), mime: "image/svg+xml") == nil)
        #expect(IconNormalizer.normalize(Data([0x89, 0x50, 0x4E, 0x47, 0, 0, 0, 0]), mime: "image/png") == nil)
    }
}

// MARK: - Fetcher: who is asked

@Suite struct SiteIconFetcherTests {
    private let identity: SiteIconFetcher.Normalize = { data, _ in data }

    @Test func asksTheHomePageThenItsOwnLinksThenFavicon() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/", page(#"<link rel="icon" sizes="192x192" href="/big.png"><link rel="apple-touch-icon" href="/touch.png">"#))
        net.serve("https://example.com/big.png", tinyPNG)
        let found = try #require(await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "Example.com"))
        #expect(found.png == tinyPNG)
        #expect(found.full == false)
        #expect(net.requestedStrings == ["https://example.com/", "https://example.com/big.png"])
    }

    @Test func aTouchIconIsFullBleed() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/", page(#"<link rel="apple-touch-icon" href="/touch.png">"#))
        net.serve("https://example.com/touch.png", tinyPNG)
        let found = try #require(await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com"))
        #expect(found.full)
    }

    @Test func fallsBackToFaviconIco() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/", page(""))
        net.serve("https://example.com/favicon.ico", Data([0, 0, 1, 0, 1, 0, 0, 0]))
        let found = try #require(await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com"))
        #expect(found.full == false)
        #expect(net.requestedStrings == ["https://example.com/", "https://example.com/favicon.ico"])
    }

    @Test func triesFaviconEvenWhenThePageFails() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/favicon.ico", tinyPNG)
        let found = await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com")
        #expect(found != nil)
        #expect(net.requestedStrings == ["https://example.com/", "https://example.com/favicon.ico"])
    }

    @Test func neverContactsAThirdPartyServiceOrALocalAddress() async {
        let net = FakeTransport()
        net.serve("https://example.com/", page("""
            <link rel="icon" sizes="256x256" href="http://example.com/insecure.png">
            <link rel="icon" sizes="250x250" href="https://192.168.1.10/router.png">
            <link rel="icon" sizes="240x240" href="https://printer.local/p.png">
            <link rel="icon" sizes="230x230" href="https://localhost/l.png">
            <link rel="icon" sizes="220x220" href="data:image/png;base64,AAAA">
            """))
        let found = await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com")
        #expect(found == nil)
        for u in net.requested {
            #expect(SiteIconRules.isAllowed(u), "\(u)")
            #expect(u.host == "example.com", "\(u)")
        }
    }

    @Test func aLinkedCDNOfTheSiteItselfIsAllowed() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/", page(#"<link rel="icon" sizes="192x192" href="https://cdn.example-static.net/i.png">"#))
        net.serve("https://cdn.example-static.net/i.png", tinyPNG)
        #expect(await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com") != nil)
    }

    @Test func nonPublicHostsAreNeverAsked() async {
        let net = FakeTransport()
        let fetcher = SiteIconFetcher(transport: net, normalize: identity)
        for h in ["10.0.0.1", "printer", "nas.local", "localhost", "::1", ""] {
            #expect(await fetcher.fetch(host: h) == nil)
        }
        #expect(net.requested.isEmpty)
    }

    @Test func atMostFiveIconURLsAreTried() async {
        let net = FakeTransport()
        let links = (1...12).map { #"<link rel="icon" sizes="\#(100 + $0)x\#(100 + $0)" href="/i\#($0).png">"# }.joined()
        net.serve("https://example.com/", page(links))
        _ = await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com")
        #expect(net.requested.count == 1 + SiteIconRules.maxCandidates)
    }

    @Test func skipsNonImagesAndUnusableImages() async throws {
        let net = FakeTransport()
        net.serve("https://example.com/", page(#"<link rel="icon" sizes="192x192" href="/html.png"><link rel="icon" sizes="128x128" href="/svg.png"><link rel="icon" sizes="64x64" href="/ok.png">"#))
        net.serve("https://example.com/html.png", Data("<!doctype html><html></html>".utf8))
        net.serve("https://example.com/svg.png", Data("<svg xmlns='http://www.w3.org/2000/svg'/>".utf8))
        net.serve("https://example.com/ok.png", tinyPNG)
        // The real normaliser refuses the SVG, so the next candidate is used.
        let found = try #require(await SiteIconFetcher(transport: net).fetch(host: "example.com"))
        #expect(SiteIconRules.sniff(found.png) == "image/png")
        #expect(net.requestedStrings.suffix(1) == ["https://example.com/ok.png"])
    }

    @Test func refusesNon2xxAndOversizedImages() async {
        let net = FakeTransport()
        net.serve("https://example.com/", page(#"<link rel="icon" sizes="192x192" href="/missing.png"><link rel="icon" sizes="128x128" href="/huge.png">"#))
        net.serve("https://example.com/missing.png", tinyPNG, status: 404)
        net.serve("https://example.com/huge.png", tinyPNG + Data(repeating: 0, count: SiteIconRules.maxImage))
        #expect(await SiteIconFetcher(transport: net, normalize: identity).fetch(host: "example.com") == nil)
    }
}

// MARK: - Real transport: redirects, size, cookies

private final class StubProtocol: URLProtocol, @unchecked Sendable {
    enum Route { case redirect(String), body(Data, cookie: Bool) }
    private static let lock = NSLock()
    nonisolated(unsafe) private static var routes: [String: Route] = [:]
    nonisolated(unsafe) private static var seen: [URLRequest] = []

    static func set(_ url: String, _ route: Route) { lock.withLock { routes[url] = route } }
    static var requests: [URLRequest] { lock.withLock { seen } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!
        let route: Route? = Self.lock.withLock { Self.seen.append(request); return Self.routes[url.absoluteString] }
        switch route {
        case .redirect(let to)?:
            let r = HTTPURLResponse(url: url, statusCode: 302, httpVersion: nil, headerFields: ["Location": to])!
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: to)!), redirectResponse: r)
            // A stopped redirect delivers the 3xx itself.
            client?.urlProtocol(self, didReceive: r, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
        case .body(let data, let cookie)?:
            var headers = ["Content-Type": "image/png"]
            if cookie { headers["Set-Cookie"] = "track=1; Path=/" }
            let r = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: headers)!
            client?.urlProtocol(self, didReceive: r, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        case nil:
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
        }
    }
}

@Suite struct SiteIconTransportTests {
    private let transport = URLSessionIconTransport(protocolClasses: [StubProtocol.self])

    @Test func followsAnAllowedRedirect() async throws {
        StubProtocol.set("https://t1.example.com/a", .redirect("https://t1.example.com/b"))
        StubProtocol.set("https://t1.example.com/b", .body(tinyPNG, cookie: false))
        let r = try #require(await transport.get(URL(string: "https://t1.example.com/a")!, accept: "image/*", maxBytes: 1000, truncating: false))
        #expect(r.status == 200)
        #expect(r.finalURL.absoluteString == "https://t1.example.com/b")
        #expect(r.data == tinyPNG)
    }

    @Test(arguments: ["http://t2.example.com/b", "https://192.168.1.1/b", "https://nas.local/b", "https://localhost/b"])
    func stopsRedirectsOutOfTheAllowedSet(target: String) async {
        StubProtocol.set("https://t2.example.com/a", .redirect(target))
        StubProtocol.set(target, .body(tinyPNG, cookie: false))
        let r = await transport.get(URL(string: "https://t2.example.com/a")!, accept: "image/*", maxBytes: 1000, truncating: false)
        #expect(r?.status != 200)
        #expect(!StubProtocol.requests.contains { $0.url?.absoluteString == target }, "\(target) was requested")
    }

    @Test func stopsAfterFourRedirects() async {
        for i in 0..<7 { StubProtocol.set("https://t3.example.com/\(i)", .redirect("https://t3.example.com/\(i + 1)")) }
        StubProtocol.set("https://t3.example.com/7", .body(tinyPNG, cookie: false))
        let r = await transport.get(URL(string: "https://t3.example.com/0")!, accept: "image/*", maxBytes: 1000, truncating: false)
        #expect(r?.status != 200)
        #expect(!StubProtocol.requests.contains { $0.url?.path == "/6" })
    }

    @Test func allowsFourRedirects() async {
        for i in 0..<4 { StubProtocol.set("https://t4.example.com/\(i)", .redirect("https://t4.example.com/\(i + 1)")) }
        StubProtocol.set("https://t4.example.com/4", .body(tinyPNG, cookie: false))
        let r = await transport.get(URL(string: "https://t4.example.com/0")!, accept: "image/*", maxBytes: 1000, truncating: false)
        #expect(r?.status == 200)
    }

    @Test func capsTheBody() async {
        let big = Data(repeating: 7, count: 5000)
        StubProtocol.set("https://t5.example.com/img", .body(big, cookie: false))
        #expect(await transport.get(URL(string: "https://t5.example.com/img")!, accept: "image/*", maxBytes: 1000, truncating: false) == nil)
        let cut = await transport.get(URL(string: "https://t5.example.com/img")!, accept: "text/html", maxBytes: 1000, truncating: true)
        #expect(cut?.data.count == 1000)
    }

    @Test func refusesAnythingButPublicHTTPS() async {
        #expect(await transport.get(URL(string: "http://t6.example.com/")!, accept: "*/*", maxBytes: 10, truncating: false) == nil)
        #expect(await transport.get(URL(string: "https://127.0.0.1/")!, accept: "*/*", maxBytes: 10, truncating: false) == nil)
    }

    @Test func sendsNoCookiesAndKeepsNone() async {
        StubProtocol.set("https://t7.example.com/img", .body(tinyPNG, cookie: true))
        _ = await transport.get(URL(string: "https://t7.example.com/img")!, accept: "image/*", maxBytes: 1000, truncating: false)
        _ = await transport.get(URL(string: "https://t7.example.com/img")!, accept: "image/*", maxBytes: 1000, truncating: false)
        let sent = StubProtocol.requests.filter { $0.url?.host == "t7.example.com" }
        #expect(sent.count == 2)
        for r in sent {
            #expect(r.value(forHTTPHeaderField: "Cookie") == nil)
            #expect(r.httpShouldHandleCookies == false)
            #expect(r.value(forHTTPHeaderField: "Authorization") == nil)
            #expect(r.value(forHTTPHeaderField: "Referer") == nil)
        }
    }
}

// MARK: - Cache

@Suite struct SiteIconCacheTests {
    private func make(
        net: FakeTransport, clock: Clock = Clock(), dir: URL = tempDir()
    ) -> (SiteIconService, URL, Clock) {
        let fetcher = SiteIconFetcher(transport: net, normalize: { data, _ in data })
        return (SiteIconService(directory: dir, fetcher: fetcher, now: { clock.now }), dir, clock)
    }

    private func served(_ host: String = "example.com", icon: Data = tinyPNG) -> FakeTransport {
        let net = FakeTransport()
        net.serve("https://\(host)/", page(#"<link rel="icon" sizes="128x128" href="/i.png">"#))
        net.serve("https://\(host)/i.png", icon)
        return net
    }

    private func files(_ dir: URL) -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == SiteIconService.fileExtension }
    }

    @Test func fetchesOnceThenServesFromTheCache() async {
        let net = served()
        let (svc, _, _) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        let a = await svc.icon(for: "example.com")
        let count = net.requested.count
        let b = await svc.icon(for: "EXAMPLE.com")
        #expect(a?.png == tinyPNG)
        #expect(b == a)
        #expect(net.requested.count == count, "second read must not touch the network")
    }

    @Test func survivesARestartWithTheSameSecret() async {
        let net = served()
        let (svc, dir, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        net.clear(); net.resetLog()
        let (svc2, _, _) = make(net: net, clock: clock, dir: dir)
        await svc2.unlock(secret: secretA, vaultID: vaultID)
        #expect(await svc2.icon(for: "example.com")?.png == tinyPNG)
        #expect(net.requested.isEmpty)
    }

    @Test func nothingReadableIsOnDisk() async throws {
        let net = served()
        let (svc, dir, _) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        let all = (try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))
        #expect(all.count == 1)
        let file = try #require(all.first)
        #expect(!file.lastPathComponent.contains("example"))
        let raw = try Data(contentsOf: file)
        #expect(raw.range(of: Data("example".utf8)) == nil)
        #expect(raw.range(of: tinyPNG.prefix(8)) == nil, "the PNG must not appear in the clear")
        #expect(raw.range(of: Data("PNG".utf8)) == nil)
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        let dirMode = try FileManager.default.attributesOfItem(atPath: dir.path)[.posixPermissions] as? Int
        #expect(dirMode == 0o700)
    }

    @Test func nothingHappensWhileLocked() async {
        let net = served()
        let (svc, dir, _) = make(net: net)
        #expect(await svc.icon(for: "example.com") == nil)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        await svc.lock()
        net.resetLog()
        #expect(await svc.icon(for: "example.com") == nil)
        #expect(net.requested.isEmpty)
        #expect(files(dir).count == 1)
    }

    @Test func aDifferentSecretCannotReadAndDropsTheEntry() async {
        let net = served()
        let (svc, dir, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        // After a password change the unlock secret is new.
        let (svc2, _, _) = make(net: net, clock: clock, dir: dir)
        await svc2.unlock(secret: secretB, vaultID: vaultID)
        net.resetLog()
        #expect(await svc2.icon(for: "example.com")?.png == tinyPNG)
        #expect(!net.requested.isEmpty, "unreadable entry is fetched again")
    }

    @Test func tamperedOrSwappedFilesAreRefused() async throws {
        let net = served()
        net.serve("https://other.com/", page(#"<link rel="icon" href="/o.png">"#))
        net.serve("https://other.com/o.png", Data(tinyPNG + [1, 2, 3]))
        let (svc, dir, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        _ = await svc.icon(for: "other.com")
        let both = files(dir)
        #expect(both.count == 2)
        // Put one host's file under the other's name: the associated data (the file name) must not match.
        let a = both[0], b = both[1]
        let aData = try Data(contentsOf: a)
        try aData.write(to: b)
        let (svc2, _, _) = make(net: net, clock: clock, dir: dir)
        await svc2.unlock(secret: secretA, vaultID: vaultID)
        net.resetLog()
        _ = await svc2.icon(for: "example.com")
        _ = await svc2.icon(for: "other.com")
        #expect(!net.requested.isEmpty, "the swapped file was refused and the host fetched again")
        // A flipped byte is refused too.
        var bytes = try Data(contentsOf: a)
        bytes[bytes.count - 1] ^= 0xFF
        try bytes.write(to: a)
        let (svc3, _, _) = make(net: net, clock: clock, dir: dir)
        await svc3.unlock(secret: secretA, vaultID: vaultID)
        net.resetLog()
        _ = await svc3.icon(for: "example.com")
        _ = await svc3.icon(for: "other.com")
        #expect(!net.requested.isEmpty)
    }

    @Test func aDifferentVaultCannotReadIt() async {
        let net = served()
        let (svc, dir, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        let (svc2, _, _) = make(net: net, clock: clock, dir: dir)
        await svc2.unlock(secret: secretA, vaultID: String(repeating: "cd", count: 16))
        net.resetLog()
        _ = await svc2.icon(for: "example.com")
        #expect(!net.requested.isEmpty)
    }

    @Test func refreshesInTheBackgroundAfter30Days() async throws {
        let net = served()
        let (svc, _, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        let first = await svc.icon(for: "example.com")
        clock.advance(days: 29)
        net.resetLog()
        _ = await svc.icon(for: "example.com")
        #expect(net.requested.isEmpty, "29 days: still fresh")

        // 31 days: the old icon comes back at once and a new one is fetched.
        let newer = Data(tinyPNG + [9, 9, 9])
        net.serve("https://example.com/i.png", newer)
        clock.advance(days: 2)
        let stale = await svc.icon(for: "example.com")
        #expect(stale == first, "the stale icon is shown while refreshing")
        for _ in 0..<50 where net.requested.isEmpty { try await Task.sleep(for: .milliseconds(20)) }
        #expect(!net.requested.isEmpty)
        try await Task.sleep(for: .milliseconds(200))
        #expect(await svc.icon(for: "example.com")?.png == newer)
    }

    @Test func aFailedRefreshKeepsTheIconAndWaitsBeforeRetrying() async throws {
        let net = served()
        let (svc, _, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        let first = await svc.icon(for: "example.com")
        net.clear()
        clock.advance(days: 31)
        #expect(await svc.icon(for: "example.com") == first)
        try await Task.sleep(for: .milliseconds(300))
        net.resetLog()
        #expect(await svc.icon(for: "example.com") == first, "still kept")
        #expect(net.requested.isEmpty, "not asked again within the retry delay")
        clock.advance(days: 4)
        _ = await svc.icon(for: "example.com")
        try await Task.sleep(for: .milliseconds(200))
        #expect(!net.requested.isEmpty, "asked again after the retry delay")
    }

    @Test func aMissIsRememberedThenRetried() async {
        let net = FakeTransport()
        let (svc, _, clock) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        #expect(await svc.icon(for: "example.com") == nil)
        let first = net.requested.count
        #expect(first > 0)
        clock.advance(days: 2)
        #expect(await svc.icon(for: "example.com") == nil)
        #expect(net.requested.count == first, "within 3 days: not asked again")
        clock.advance(days: 2)
        #expect(await svc.icon(for: "example.com") == nil)
        #expect(net.requested.count > first, "after 3 days: asked again")
    }

    @Test func aNewSiteForTheSameLoginIsFetchedAsItsOwnEntry() async {
        let net = served("old.example.com")
        net.serve("https://new.example.org/", page(#"<link rel="icon" href="/n.png">"#))
        net.serve("https://new.example.org/n.png", Data(tinyPNG + [5]))
        let (svc, dir, _) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "old.example.com")
        let changed = await svc.icon(for: "new.example.org")
        #expect(changed?.png == Data(tinyPNG + [5]))
        #expect(files(dir).count == 2)
        // The login now points at the new site only: the old entry goes.
        await svc.prune(keeping: ["new.example.org"])
        #expect(files(dir).count == 1)
        net.resetLog()
        #expect(await svc.icon(for: "new.example.org")?.png == Data(tinyPNG + [5]))
        #expect(net.requested.isEmpty)
    }

    @Test func pruneDropsOrphansAndUnreadableFiles() async throws {
        let net = served()
        let (svc, dir, _) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        try Data("junk".utf8).write(to: dir.appending(path: "ffffffffffffffffffffffffffffffff.icon"))
        await svc.prune(keeping: ["example.com", "10.0.0.1"])
        #expect(files(dir).count == 1)
        await svc.prune(keeping: [])
        #expect(files(dir).isEmpty)
    }

    @Test func removeAllDeletesTheFolder() async {
        let net = served()
        let (svc, dir, _) = make(net: net)
        await svc.unlock(secret: secretA, vaultID: vaultID)
        _ = await svc.icon(for: "example.com")
        await svc.removeAll()
        #expect(!FileManager.default.fileExists(atPath: dir.path))
    }

    @Test func recordFreshness() {
        let t0 = Date(timeIntervalSince1970: 1_000_000_000)
        let day = 86_400.0
        let hit = SiteIconRecord(fetchedAt: t0.timeIntervalSince1970, checkedAt: t0.timeIntervalSince1970, full: false, png: tinyPNG)
        #expect(hit.freshness(now: t0.addingTimeInterval(29 * day)) == .fresh)
        #expect(hit.freshness(now: t0.addingTimeInterval(30 * day + 1)) == .stale)
        var retried = hit
        retried.checkedAt = t0.addingTimeInterval(31 * day).timeIntervalSince1970
        #expect(retried.freshness(now: t0.addingTimeInterval(32 * day)) == .fresh)
        #expect(retried.freshness(now: t0.addingTimeInterval(35 * day)) == .stale)
        let miss = SiteIconRecord(fetchedAt: nil, checkedAt: t0.timeIntervalSince1970, full: false, png: nil)
        #expect(miss.freshness(now: t0.addingTimeInterval(2 * day)) == .fresh)
        #expect(miss.freshness(now: t0.addingTimeInterval(3 * day + 1)) == .missing)
    }
}
