import Foundation

/// What a screen needs to know about a running pairing. Plain values, so views and tests need no network.
public struct PairingState: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
        /// Sponsor: showing the code. Joiner: looking for the sponsor.
        case waiting
        /// The four pictures are on screen and each person compares them.
        case confirm
        case done
        case failed
    }

    public var phase: Phase
    /// The four pictures to compare, once known (empty before that).
    public var sas: [String]
    /// What the other device calls its platform ("macOS", "Windows"), once known.
    public var peer: String?
    /// A sentence for a person; set when `phase` is `.failed`.
    public var error: String?

    public init(phase: Phase, sas: [String] = [], peer: String? = nil, error: String? = nil) {
        self.phase = phase
        self.sas = sas
        self.peer = peer
        self.error = error
    }
}

/// One pairing with another device over the local network (CRYPTO §8.7, ADR 0003 §9): either side.
///
/// A protocol so the screens can be driven by a stand-in in tests; `CorePairingSession` is the real one.
public protocol PairingSession: AnyObject, Sendable {
    /// Sponsor: the six words to show. `nil` for a joiner.
    var code: String? { get }
    /// Sponsor: the text of the QR code to show next to the words. It changes about once a minute, so
    /// read it again with each poll. `nil` for a joiner, and once the other device has answered.
    var qr: String? { get }
    /// The current state. Cheap and never blocks; poll it.
    func state() -> PairingState
    /// Sponsor, once the pictures are shown: the other device's verified record, for `VaultService.sponsor`.
    func joinerRecord() -> Data?
    /// Sponsor: sends the Welcome and the vault to the other device after "They match" and the password.
    func deliver(welcome: Data, export: Data) async throws
    /// Joiner: waits for the sponsor's Welcome and vault after "They match".
    func takeArtifacts(waitSeconds: Int) async throws -> (welcome: Data, export: Data)
    /// Joiner: the vault was joined.
    func finish()
    /// Stops the pairing and closes the connection. Safe to call twice.
    func cancel()
}

extension PairingSession {
    /// Pairings without a QR code (stand-ins in tests) offer the words only.
    public var qr: String? { nil }
}

/// The core's pairing session behind `PairingSession`.
public final class CorePairingSession: PairingSession {
    private let session: PairSession
    /// Sponsor only: the Bonjour advertisement, live while the pairing is open.
    private let advertiser: PairingAdvertiser?

    init(_ session: PairSession, advertiser: PairingAdvertiser? = nil) {
        self.session = session
        self.advertiser = advertiser
        advertiser?.start()
    }

    deinit { advertiser?.stop() }

    public var code: String? { session.code() }
    public var qr: String? { session.qr() }

    public func state() -> PairingState {
        let s = session.status()
        if s.phase == .done || s.phase == .failed { advertiser?.stop() }
        let phase: PairingState.Phase =
            switch s.phase {
            case .waiting: .waiting
            case .confirm: .confirm
            case .done: .done
            case .failed: .failed
            }
        return PairingState(phase: phase, sas: s.sas, peer: s.peer, error: s.error)
    }

    public func joinerRecord() -> Data? { session.joinerRecord() }

    @concurrent
    public func deliver(welcome: Data, export: Data) async throws {
        defer { advertiser?.stop() }
        do { try session.deliver(bundle: SponsorBundle(welcome: welcome, export: export)) } catch { throw Self.map(error) }
    }

    @concurrent
    public func takeArtifacts(waitSeconds: Int) async throws -> (welcome: Data, export: Data) {
        do {
            let b = try session.takeArtifacts(waitMs: UInt64(max(0, waitSeconds)) * 1000)
            return (b.welcome, b.export)
        } catch { throw Self.map(error) }
    }

    public func finish() {
        advertiser?.stop()
        session.finish()
    }

    public func cancel() {
        advertiser?.stop()
        session.cancel()
    }

    /// Pairing failures come over the boundary as `InvalidInput` carrying a sentence meant for people.
    private static func map(_ error: any Error) -> VaultError {
        if case KeyletError.InvalidInput(let message) = error { return .pairing(message) }
        return VaultError(error)
    }
}
