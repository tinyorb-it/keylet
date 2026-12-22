import Foundation

/// Carries the sync core's sans-IO requests over the network. Implementations must never log
/// request headers or bodies: they carry proof-of-work tokens and encrypted vault segments.
public protocol HTTPTransport: Sendable {
    func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord
}

extension HttpHeader: @unchecked @retroactive Sendable {}
extension HttpRequestRecord: @unchecked @retroactive Sendable {}
extension HttpResponseRecord: @unchecked @retroactive Sendable {}

public enum HTTPTransportError: Error, Equatable, Sendable {
    case invalidRequest
    case notHTTP
}

/// Redirects are never followed: a 3xx reaches the core as that status.
private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) { completionHandler(nil) }
}

/// `URLSession`-backed transport: ephemeral (no cookies, no cache, no credential storage), 30 s timeout.
public struct URLSessionTransport: HTTPTransport {
    private let session: URLSession

    /// - Parameter protocolClasses: extra `URLProtocol`s, for tests.
    public init(protocolClasses: [AnyClass] = []) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 30
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if !protocolClasses.isEmpty { config.protocolClasses = protocolClasses }
        session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }

    public func send(_ request: HttpRequestRecord) async throws -> HttpResponseRecord {
        guard let url = URL(string: request.url) else { throw HTTPTransportError.invalidRequest }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 30)
        req.httpMethod = request.method
        for h in request.headers { req.setValue(h.value, forHTTPHeaderField: h.name) }
        if !request.body.isEmpty { req.httpBody = request.body }
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else { throw HTTPTransportError.notHTTP }
        let headers = http.allHeaderFields.compactMap { key, value -> HttpHeader? in
            guard let k = key as? String, let v = value as? String else { return nil }
            return HttpHeader(name: k.lowercased(), value: v)
        }
        return HttpResponseRecord(status: UInt16(clamping: http.statusCode), headers: headers, body: data)
    }
}
