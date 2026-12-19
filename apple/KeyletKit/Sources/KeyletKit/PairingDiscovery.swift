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
    /// Browses for `seconds`, resolves each result to IP address strings, and returns them
    /// (IPv4 first, no duplicates). Returns an empty list when nothing is found or the network
    /// is not allowed. Never blocks the caller's thread.
    public static func discoverHosts(seconds: Double = 2) async -> [String] {
        let box = Collector()
        let browser = NWBrowser(for: .bonjour(type: PairingDiscovery.serviceType, domain: nil), using: .udp)
        browser.browseResultsChangedHandler = { results, _ in
            for result in results { box.resolve(result.endpoint) }
        }
        browser.start(queue: box.queue)
        try? await Task.sleep(for: .seconds(seconds))
        browser.cancel()
        return box.finish()
    }
}

private final class Collector: @unchecked Sendable {
    let queue = DispatchQueue(label: "app.keylet.pairing-browser")
    private let lock = NSLock()
    private var hosts: [String] = []
    private var seen: Set<String> = []
    private var connections: [NWConnection] = []
    private var finished = false

    func resolve(_ endpoint: NWEndpoint) {
        lock.lock()
        let key = "\(endpoint)"
        guard !finished, seen.insert(key).inserted else { lock.unlock(); return }
        let connection = NWConnection(to: endpoint, using: .udp)
        connections.append(connection)
        lock.unlock()
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else { return }
            if case .ready = state {
                if let remote = connection.currentPath?.remoteEndpoint, case .hostPort(let host, _) = remote {
                    self.add(host)
                }
                connection.cancel()
            } else if case .failed = state {
                connection.cancel()
            }
        }
        connection.start(queue: queue)
    }

    private func add(_ host: NWEndpoint.Host) {
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)".split(separator: "%").first.map(String.init) ?? "\(a)"
        case .ipv6(let a): text = "\(a)".split(separator: "%").first.map(String.init) ?? "\(a)"
        default: return
        }
        lock.lock()
        defer { lock.unlock() }
        if !finished, !hosts.contains(text) { hosts.append(text) }
    }

    func finish() -> [String] {
        lock.lock()
        finished = true
        let result = hosts
        let open = connections
        connections = []
        lock.unlock()
        for c in open { c.cancel() }
        let v4 = result.filter { !$0.contains(":") }
        return v4 + result.filter { $0.contains(":") }
    }
}
