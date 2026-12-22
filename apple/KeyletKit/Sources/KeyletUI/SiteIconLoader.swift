import SwiftUI
import ImageIO
import KeyletKit

/// One host's icon as the views see it. Changing it redraws only the rows showing that host.
@MainActor @Observable
final class SiteIconSlot {
    fileprivate(set) var image: CGImage?
    fileprivate(set) var full = false
}

/// Gives rows each website's own icon, from the encrypted per-domain cache (`SiteIconService`), when Settings ›
/// Show website icons is on. Rows ask lazily (only rows on screen), so a long vault does not fetch everything.
/// Nothing is requested while the vault is locked or the setting is off.
@MainActor @Observable
public final class SiteIconLoader {
    private let service: SiteIconService
    private let settings: KeyletSettings
    @ObservationIgnored private var slots: [String: SiteIconSlot] = [:]
    /// The last lock still in flight, so a quick unlock never runs before the lock it follows (actors don't promise
    /// the order tasks arrive in).
    @ObservationIgnored private var pendingLock: Task<Void, Never>?
    /// The hosts of the logins, kept for a prune that arrives before the cache is unlocked.
    @ObservationIgnored private var knownHosts: [String]?
    /// Changes whenever the icons may now be available (unlock, setting turned on) or must go (lock, off), so
    /// rows that asked too early ask again.
    private(set) var epoch = 0

    public init(directory: URL, settings: KeyletSettings, fetcher: SiteIconFetcher = SiteIconFetcher()) {
        self.settings = settings
        self.service = SiteIconService(directory: directory, fetcher: fetcher)
    }

    /// For tests and previews that bring their own service.
    init(service: SiteIconService, settings: KeyletSettings) {
        self.settings = settings
        self.service = service
    }

    var isEnabled: Bool { settings.showSiteIcons }

    /// The slot a row for `host` draws from. Hosts that can never have an icon share no slot.
    func slot(for host: String) -> SiteIconSlot? {
        guard let host = SiteIconRules.publicHost(host) else { return nil }
        if let s = slots[host] { return s }
        let s = SiteIconSlot()
        slots[host] = s
        return s
    }

    /// Loads (from the cache, or the site) and shows the icon of `host`.
    func load(host: String) async {
        guard isEnabled, let host = SiteIconRules.publicHost(host), let slot = slot(for: host), slot.image == nil else { return }
        let started = epoch
        guard let icon = await service.icon(for: host), started == epoch, isEnabled else { return }
        // Decoded off the main thread, all the way to pixels: a lazily decoded image is decoded on first draw, on the
        // main thread, which made fast scrolling through new rows stutter (#11).
        let png = icon.png
        guard let image = await Self.decode(png), started == epoch, isEnabled else { return }
        slot.full = icon.full
        slot.image = image
    }

    @concurrent
    private static func decode(_ png: Data) async -> CGImage? {
        guard let source = CGImageSourceCreateWithData(png as CFData, nil) else { return nil }
        let options = [kCGImageSourceShouldCacheImmediately: true] as CFDictionary
        return CGImageSourceCreateImageAtIndex(source, 0, options)
    }

    // MARK: Session

    /// The vault was unlocked: the cache can be read.
    public func unlock(secret: Data, vaultID: String) async {
        await pendingLock?.value
        await service.unlock(secret: secret, vaultID: vaultID)
        if isEnabled, let knownHosts { await service.prune(keeping: knownHosts) }
        epoch += 1
    }

    /// The vault was locked: forget every decoded icon and the keys, at once.
    public func lock() {
        epoch += 1
        slots = [:]
        knownHosts = nil
        let service = service
        let previous = pendingLock
        pendingLock = Task {
            await previous?.value
            await service.lock()
        }
    }

    /// Deletes cached icons of logins that are gone or whose site changed.
    public func prune(hosts: [String]) {
        guard isEnabled else { return }
        knownHosts = hosts
        let service = service
        Task { await service.prune(keeping: hosts) }
    }

    /// Settings › Show website icons changed.
    public func settingChanged() {
        epoch += 1
        if isEnabled { return }
        slots = [:]
        let service = service
        Task { await service.removeAll() }
    }
}

private struct SiteIconLoaderKey: EnvironmentKey {
    static let defaultValue: SiteIconLoader? = nil
}

extension EnvironmentValues {
    /// The loader that gives monograms their website icon; nil where icons are not shown (iOS, previews).
    var siteIcons: SiteIconLoader? {
        get { self[SiteIconLoaderKey.self] }
        set { self[SiteIconLoaderKey.self] = newValue }
    }
}

/// The icon on its tile: full-bleed for a touch icon, otherwise inset on white (transparent icons stay legible in
/// dark mode), with a hairline so a white icon doesn't dissolve into the page.
struct SiteIconTile: View {
    let image: CGImage
    let full: Bool
    let side: CGFloat
    let radius: CGFloat

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius)
        shape.fill(Color.white)
            .frame(width: side, height: side)
            .overlay {
                Image(decorative: image, scale: 1)
                    .resizable()
                    .interpolation(.high)
                    .aspectRatio(contentMode: full ? .fill : .fit)
                    .frame(width: full ? side : side * 0.72, height: full ? side : side * 0.72)
            }
            .clipShape(shape)
            .overlay { shape.strokeBorder(Color.black.opacity(0.12), lineWidth: 1) }
            .accessibilityHidden(true)
    }
}
