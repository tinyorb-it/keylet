import Foundation
import ImageIO
import Testing
import KeyletKit
@testable import KeyletUI

private let png = Data(base64Encoded:
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==")!

private final class CountingTransport: SiteIconTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var requests: Int { lock.withLock { count } }
    func get(_ url: URL, accept: String, maxBytes: Int, truncating: Bool) async -> SiteIconResponse? {
        lock.withLock { count += 1 }
        switch url.path {
        case "/": return SiteIconResponse(data: Data(#"<link rel="icon" href="/i.png">"#.utf8), finalURL: url, status: 200)
        case "/i.png": return SiteIconResponse(data: png, finalURL: url, status: 200)
        default: return nil
        }
    }
}

@MainActor
@Suite struct SiteIconLoaderTests {
    private func make(enabled: Bool = true) -> (SiteIconLoader, KeyletSettings, CountingTransport, URL) {
        let settings = KeyletSettings(defaults: TestDefaults.make("icons"))
        settings.showSiteIcons = enabled
        let net = CountingTransport()
        let dir = FileManager.default.temporaryDirectory.appending(path: "keylet-loader-\(UUID().uuidString)")
        let loader = SiteIconLoader(directory: dir, settings: settings, fetcher: SiteIconFetcher(transport: net))
        return (loader, settings, net, dir)
    }

    private let secret = Data(repeating: 3, count: 32)
    private let vault = String(repeating: "ef", count: 16)

    @Test func settingDefaultsOn() {
        #expect(KeyletSettings(defaults: TestDefaults.make("icons-default")).showSiteIcons)
    }

    @Test func showsTheIconAfterUnlockAndDropsItOnLock() async {
        let (loader, _, _, _) = make()
        await loader.unlock(secret: secret, vaultID: vault)
        await loader.load(host: "example.com")
        let slot = loader.slot(for: "example.com")
        #expect(slot?.image != nil)
        loader.lock()
        #expect(loader.slot(for: "example.com")?.image == nil, "decoded icons are forgotten on lock")
    }

    @Test func asksNothingWhileLockedOrDisabled() async {
        let (locked, _, lockedNet, _) = make()
        await locked.load(host: "example.com")
        #expect(lockedNet.requests == 0)
        #expect(locked.slot(for: "example.com")?.image == nil)

        let (off, _, offNet, _) = make(enabled: false)
        await off.unlock(secret: secret, vaultID: vault)
        await off.load(host: "example.com")
        #expect(offNet.requests == 0)
    }

    @Test func neverAsksForANonPublicHost() async {
        let (loader, _, net, _) = make()
        await loader.unlock(secret: secret, vaultID: vault)
        for h in ["192.168.1.1", "nas.local", "localhost", "printer"] {
            #expect(loader.slot(for: h) == nil)
            await loader.load(host: h)
        }
        #expect(net.requests == 0)
    }

    @Test func turningTheSettingOffDeletesTheSavedIcons() async throws {
        let (loader, settings, _, dir) = make()
        await loader.unlock(secret: secret, vaultID: vault)
        await loader.load(host: "example.com")
        #expect(FileManager.default.fileExists(atPath: dir.path))
        settings.showSiteIcons = false
        loader.settingChanged()
        for _ in 0..<50 where FileManager.default.fileExists(atPath: dir.path) { try await Task.sleep(for: .milliseconds(20)) }
        #expect(!FileManager.default.fileExists(atPath: dir.path))
        #expect(loader.slot(for: "example.com")?.image == nil)
    }

    @Test func aChangedAddressGetsItsOwnIcon() async {
        let (loader, _, net, _) = make()
        await loader.unlock(secret: secret, vaultID: vault)
        await loader.load(host: "example.com")
        let before = net.requests
        await loader.load(host: "example.org")
        #expect(net.requests > before, "a new host is asked for its own icon")
        #expect(loader.slot(for: "example.org")?.image != nil)
    }
}

@MainActor
@Suite struct ItemRowLayoutTests {
    @Test func rowsAreOneLineAndAtLeastTheIconHigh() {
        #if os(macOS)
        #expect(ItemRowLayout.titleLines == 1 && ItemRowLayout.accountLines == 1)
        #expect(ItemRowLayout.minHeight >= KeyletMetrics.rowMonogram)
        #endif
        #expect(ItemRowLayout.metaSlot >= 14)
    }
}
