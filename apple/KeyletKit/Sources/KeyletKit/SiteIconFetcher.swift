import Foundation
import ImageIO
import UniformTypeIdentifiers

/// One GET answered: the body (already cut off at the size limit), the URL it ended up at after redirects, the status.
public struct SiteIconResponse: Sendable {
    public let data: Data
    public let finalURL: URL
    public let status: Int

    public init(data: Data, finalURL: URL, status: Int) {
        self.data = data
        self.finalURL = finalURL
        self.status = status
    }
}

/// Carries icon requests over the network. The real one is `URLSessionIconTransport`; tests use a fake.
public protocol SiteIconTransport: Sendable {
    /// GETs `url`. Nil when the request fails, a redirect leaves the allowed set (see `SiteIconRules.isAllowed`),
    /// or too many redirects are followed. A body longer than `maxBytes` is cut off there when `truncating`
    /// (a home page: the links come early) and refused (nil) otherwise (an image).
    func get(_ url: URL, accept: String, maxBytes: Int, truncating: Bool) async -> SiteIconResponse?
}

/// `URLSession` transport with the icon privacy rules built in: ephemeral (no cookies, no cache, no stored
/// credentials), HTTPS and public host names only, at most four redirects, short timeouts, bodies capped as they
/// stream in.
public struct URLSessionIconTransport: SiteIconTransport {
    private let session: URLSession

    /// - Parameter protocolClasses: extra `URLProtocol`s, for tests.
    public init(protocolClasses: [AnyClass] = []) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 20
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.waitsForConnectivity = false
        if !protocolClasses.isEmpty { config.protocolClasses = protocolClasses }
        session = URLSession(configuration: config)
    }

    /// Follows a redirect only while it stays https on a public host and within the hop limit; answers every
    /// credential challenge except a server's certificate with "cancel", so a login prompt can never be answered.
    private final class Guard: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var hops = 0

        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) {
            let n = lock.withLock { hops += 1; return hops }
            guard n <= SiteIconRules.maxRedirects, let url = request.url, SiteIconRules.isAllowed(url) else {
                completionHandler(nil)
                return
            }
            var next = request
            next.httpShouldHandleCookies = false
            completionHandler(next)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
                completionHandler(.performDefaultHandling, nil)
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }

    public func get(_ url: URL, accept: String, maxBytes: Int, truncating: Bool) async -> SiteIconResponse? {
        guard SiteIconRules.isAllowed(url) else { return nil }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 8)
        request.httpShouldHandleCookies = false
        request.setValue(accept, forHTTPHeaderField: "Accept")
        request.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Keylet/1.0", forHTTPHeaderField: "User-Agent")
        do {
            let (bytes, response) = try await session.bytes(for: request, delegate: Guard())
            guard let http = response as? HTTPURLResponse, let finalURL = http.url,
                SiteIconRules.isAllowed(finalURL)
            else { return nil }
            var data = Data()
            for try await byte in bytes {
                if data.count >= maxBytes {
                    // Longer than the limit: keep the start of a page, refuse an image.
                    if truncating { break }
                    return nil
                }
                data.append(byte)
            }
            return SiteIconResponse(data: data, finalURL: finalURL, status: http.statusCode)
        } catch {
            return nil
        }
    }
}

/// An icon found on the network, already turned into a small PNG.
public struct FetchedSiteIcon: Equatable, Sendable {
    public let png: Data
    /// True for a touch icon, which is drawn full-bleed.
    public let full: Bool
}

/// Finds a site's own icon.
public struct SiteIconFetcher: Sendable {
    /// Decides whether the bytes are usable and returns what to keep (the cache stores this, not the raw download).
    public typealias Normalize = @Sendable (_ bytes: Data, _ mime: String) -> Data?

    private let transport: any SiteIconTransport
    private let normalize: Normalize

    public init(transport: any SiteIconTransport = URLSessionIconTransport(), normalize: @escaping Normalize = IconNormalizer.normalize) {
        self.transport = transport
        self.normalize = normalize
    }

    /// The icon of `host`, or nil (not a public name, no icon, offline).
    public func fetch(host rawHost: String) async -> FetchedSiteIcon? {
        guard let host = SiteIconRules.publicHost(rawHost), let home = URL(string: "https://\(host)/") else { return nil }
        var base = home
        var tries: [SiteIconRules.Candidate] = []
        if let page = await transport.get(home, accept: "text/html", maxBytes: SiteIconRules.maxHTML, truncating: true),
            (200..<300).contains(page.status)
        {
            base = page.finalURL
            tries += SiteIconRules.iconLinks(html: String(decoding: page.data, as: UTF8.self), base: base)
        }
        for fallback in [URL(string: "/favicon.ico", relativeTo: base)?.absoluteURL,
                         URL(string: "/favicon.ico", relativeTo: home)?.absoluteURL].compactMap({ $0 })
        where !tries.contains(where: { $0.url == fallback }) {
            tries.append(.init(url: fallback, full: false))
        }
        for candidate in tries.prefix(SiteIconRules.maxCandidates) {
            guard SiteIconRules.isAllowed(candidate.url),
                let response = await transport.get(candidate.url, accept: "image/*", maxBytes: SiteIconRules.maxImage, truncating: false),
                (200..<300).contains(response.status),
                response.data.count <= SiteIconRules.maxImage,
                let mime = SiteIconRules.sniff(response.data),
                let png = normalize(response.data, mime)
            else { continue }
            return FetchedSiteIcon(png: png, full: candidate.full)
        }
        return nil
    }
}

/// Turns a downloaded icon into a small PNG of our own making, so the app only ever keeps and shows an image it
/// re-encoded itself. Anything ImageIO can't read (SVG, a corrupt file) or that is absurdly large is refused.
public enum IconNormalizer {
    /// The longest side of what is kept, in pixels (a 28 pt row icon on a 3x screen is 84).
    public static let maxSide = 128
    /// Largest accepted source, in pixels per image: a small file can still expand to a huge bitmap.
    static let maxSourcePixels = 4096 * 4096

    public static func normalize(_ data: Data, mime: String) -> Data? {
        guard mime != "image/svg+xml",
            let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary)
        else { return nil }
        // An ICO holds several sizes: take the largest one that is not too big.
        var best: (index: Int, side: Int)?
        for i in 0..<CGImageSourceGetCount(source) {
            guard let props = CGImageSourceCopyPropertiesAtIndex(source, i, nil) as? [CFString: Any],
                let w = props[kCGImagePropertyPixelWidth] as? Int, let h = props[kCGImagePropertyPixelHeight] as? Int,
                w > 0, h > 0, w * h <= maxSourcePixels
            else { continue }
            if best == nil || max(w, h) > best!.side { best = (i, max(w, h)) }
        }
        guard let best else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxSide,
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, best.index, options as CFDictionary) else { return nil }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.png.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, image, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }
}
