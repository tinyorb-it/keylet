import Foundation
import Network
import dnssd

/// Bonjour discovery for pairing over the local network (ADR 0003 §9, "Bonjour for iOS").
///
/// A phone cannot broadcast without the multicast entitlement, but it can browse Bonjour and send
/// unicast UDP. The sponsor advertises this service while a pairing is open; the joiner browses
/// for it and gives the addresses to the core, which probes them directly.
public enum PairingDiscovery {
    /// The Bonjour service type; also listed in `NSBonjourServices`.
    public static let serviceType = "_keylet-pair._udp"
    /// The UDP port the core answers probes on (the core binds it, not Swift).
    public static let port: UInt16 = 47831
    /// The instance name. It says nothing about the code.
    public static let instanceName = "Keylet"
}

/// Advertises the pairing service on the local network until `stop()`. Sponsor side only.
///
/// This publishes a name and a port. It does not bind the port: the core's UDP socket does.
public final class PairingAdvertiser: @unchecked Sendable {
    private let lock = NSLock()
    private var service: DNSServiceRef?
    private let queue = DispatchQueue(label: "app.keylet.pairing-advertiser")

    public init() {}

    deinit { stop() }

    /// Starts advertising. Does nothing if already advertising; a failure is silent (the broadcast still works).
    public func start() {
        lock.lock()
        defer { lock.unlock() }
        guard service == nil else { return }
        var ref: DNSServiceRef?
        let err = DNSServiceRegister(
            &ref, 0, 0, PairingDiscovery.instanceName, PairingDiscovery.serviceType, nil, nil,
            PairingDiscovery.port.bigEndian, 0, nil, nil, nil)
        guard err == kDNSServiceErr_NoError, let ref else { return }
        DNSServiceSetDispatchQueue(ref, queue)
        service = ref
    }

    /// Stops advertising. Safe to call twice.
    public func stop() {
        lock.lock()
        let ref = service
        service = nil
        lock.unlock()
        if let ref { DNSServiceRefDeallocate(ref) }
    }

    public var isAdvertising: Bool {
        lock.lock()
        defer { lock.unlock() }
        return service != nil
    }
}

/// Joiner side: finds sponsors that advertise the pairing service and returns their IP addresses.
public enum PairingBrowser {
    public struct Outcome: Equatable, Sendable {
        /// IPv4 addresses of the sponsors found.
        public var hosts: [String]
        /// The system is not letting Keylet use the local network (refused, or not answered yet).
        public var blocked: Bool

        public init(hosts: [String], blocked: Bool = false) {
            self.hosts = hosts
            self.blocked = blocked
        }
    }

    /// Browses until a sponsor is found, for at most `limit` seconds. The first search on a phone makes
    /// iOS ask about the local network, and nothing is found until the person answers, so the search
    /// starts over every few seconds. Never blocks the caller's thread.
    public static func discover(limit: Double) async -> Outcome {
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(limit)
        var blocked = false
        while clock.now < deadline, !Task.isCancelled {
            let search = BrowseRound()
            search.start()
            let roundEnd = min(deadline, clock.now + .seconds(4))
            while clock.now < roundEnd, search.hosts.isEmpty, !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(100))
            }
            // Another Mac may be advertising too: give the rest a moment.
            if !search.hosts.isEmpty { try? await Task.sleep(for: .milliseconds(400)) }
            let hosts = search.stop()
            if !hosts.isEmpty { return Outcome(hosts: hosts) }
            blocked = search.blocked
        }
        return Outcome(hosts: [], blocked: blocked)
    }
}

/// One Bonjour browse, resolving what it finds to IPv4 addresses.
private final class BrowseRound: @unchecked Sendable {
    private let queue = DispatchQueue(label: "app.keylet.pairing-browser")
    private let browser = NWBrowser(for: .bonjour(type: PairingDiscovery.serviceType, domain: nil), using: .udp)
    private let lock = NSLock()
    private var found: [String] = []
    private var seen: Set<String> = []
    private var connections: [NWConnection] = []
    private var finished = false
    private var denied = false

    var hosts: [String] { lock.withLock { found } }
    var blocked: Bool { lock.withLock { denied } }

    func start() {
        browser.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .waiting(let error), .failed(let error):
                if case .dns(let code) = error, code == DNSServiceErrorType(kDNSServiceErr_PolicyDenied) {
                    self.lock.withLock { self.denied = true }
                }
            case .ready: self.lock.withLock { self.denied = false }
            default: break
            }
        }
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            for result in results { self?.resolve(result.endpoint) }
        }
        browser.start(queue: queue)
    }

    private func resolve(_ endpoint: NWEndpoint) {
        // The sponsor listens on IPv4 only, so an IPv6 address would never answer.
        let parameters = NWParameters.udp
        (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        lock.lock()
        guard !finished, seen.insert("\(endpoint)").inserted else { lock.unlock(); return }
        let connection = NWConnection(to: endpoint, using: parameters)
        connections.append(connection)
        lock.unlock()
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else { return }
            if case .ready = state {
                if case .hostPort(.ipv4(let address), _)? = connection.currentPath?.remoteEndpoint { self.add(address) }
                connection.cancel()
            } else if case .failed = state {
                connection.cancel()
            }
        }
        connection.start(queue: queue)
    }

    private func add(_ address: IPv4Address) {
        // "192.168.1.5%en0" -> "192.168.1.5"
        let text = "\(address)".split(separator: "%").first.map(String.init) ?? "\(address)"
        lock.withLock { if !finished, !found.contains(text) { found.append(text) } }
    }

    func stop() -> [String] {
        lock.lock()
        finished = true
        let (result, open) = (found, connections)
        connections = []
        lock.unlock()
        browser.cancel()
        for c in open { c.cancel() }
        return result
    }
}
