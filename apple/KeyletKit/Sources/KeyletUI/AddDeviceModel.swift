import Foundation
import Observation
import KeyletKit

/// What "Add a device" needs from the app: a network to listen on, the master-password check that
/// admits the device, and a refresh afterwards. `AppModel` is the real one; tests pass a stand-in.
@MainActor
public protocol SponsorPairingHost: AnyObject {
    /// Opens this network for one new device and returns the pairing (its `code` is shown).
    func startSponsorPairing() async throws -> any PairingSession
    /// Checks the master password (with the unlock back-off) and admits the device behind
    /// `joinerRecord`. `nil`: refused, and the reason is the host's `errorMessage`.
    func admit(joinerRecord: Data, password: String) async -> (welcome: Data, export: Data)?
    /// A device was admitted (even if sending it the vault then failed): refresh the list, sync soon.
    func didPair() async
}

/// The steps of adding a device from this one: show a QR code (and six words), then one screen with four
/// pictures to compare and the master password, then send the vault. Kept out of the views so every path,
/// including the cancel and failure ones, can be tested without a network.
///
/// A wrong master password leaves the pairing open (the code is not used up). Anything that goes
/// wrong in the handshake ends it for good: a code gets one guess, so the person starts again with a
/// new one (`restart()`).
@MainActor @Observable
public final class AddDeviceModel {
    public enum Step: Equatable, Sendable {
        /// Opening the network.
        case starting
        /// Showing the six words and waiting for the new device.
        case code(String)
        /// Both screens show four pictures. Submitting the master password says that they match.
        case confirm(sas: [String], peer: String?)
        /// Admitting the device and sending it the vault.
        case sending
        case done
        /// Ended for good, with a sentence for a person. `restart()` makes a new code.
        case failed(String)
        /// The person closed it.
        case cancelled
    }

    public private(set) var step: Step = .starting
    /// The QR code's text while the code is shown. It is replaced about once a minute.
    public private(set) var qr: String?
    /// The other device's four pictures and kind, kept while the vault is being sent.
    public private(set) var pictures: [String] = []
    public private(set) var peer: String?

    /// Shown when the pictures didn't match: the one case where a person, not a bug, is the cause.
    public static let mismatchMessage =
        "Pairing stopped. If the pictures didn't match, someone else may know the code. Start again with a new code."

    @ObservationIgnored private let host: any SponsorPairingHost
    @ObservationIgnored private let pollInterval: Duration
    @ObservationIgnored private var session: (any PairingSession)?
    @ObservationIgnored private var poller: Task<Void, Never>?

    public init(host: any SponsorPairingHost, pollInterval: Duration = .milliseconds(250)) {
        self.host = host
        self.pollInterval = pollInterval
    }

    isolated deinit { poller?.cancel(); session?.cancel() }

    // MARK: Steps

    /// Opens the network and shows the code. Safe to call once per attempt.
    public func start() async {
        guard step == .starting, session == nil else { return }
        do {
            let s = try await host.startSponsorPairing()
            // Closed while the network was opening: close what was just opened.
            guard step == .starting else { s.cancel(); return }
            session = s
            qr = s.qr
            step = .code(s.code ?? "")
            poll(s)
        } catch {
            guard step == .starting else { return }
            step = .failed(Self.message(error))
        }
    }

    /// A new attempt with a new code, after a failure.
    public func restart() async {
        stop()
        session = nil
        step = .starting
        await start()
    }

    /// "They don't match": the pairing is thrown away. Someone who saw the code may be on the other side.
    public func theyDontMatch() {
        guard step != .done, step != .cancelled else { return }
        stop()
        step = .failed(Self.mismatchMessage)
    }

    /// "They match", with the master password: admits the device and sends it the vault. Only while the
    /// pictures are shown. `false` leaves the step where the
    /// person can try again (wrong password) or shows why it ended.
    @discardableResult
    public func submit(password: String) async -> Bool {
        guard case .confirm = step, let session, let record = session.joinerRecord() else { return false }
        let asking = step
        step = .sending
        guard let bundle = await host.admit(joinerRecord: record, password: password) else {
            if step == .sending { step = asking }
            return false
        }
        // Cancelled while Argon2 ran: nothing was sent, but the device is in the vault now.
        guard step == .sending else { await host.didPair(); return false }
        do {
            try await session.deliver(welcome: bundle.welcome, export: bundle.export)
            await host.didPair()
            step = .done
            stopPolling()
            return true
        } catch {
            // The device is already in the vault's list; show it, and say the handover didn't finish.
            await host.didPair()
            if step == .sending { step = .failed(Self.message(error)) }
            return false
        }
    }

    /// Closes the pairing (the Cancel button, the page going away, a lock).
    public func cancel() {
        guard step != .done, step != .cancelled else { return }
        stop()
        step = .cancelled
    }

    // MARK: Polling

    private func poll(_ s: any PairingSession) {
        poller?.cancel()
        let interval = pollInterval
        poller = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled, let self else { return }
                if self.apply(s.state()) { self.qr = nil; return }
                self.refreshQR(s)
            }
        }
    }

    private func refreshQR(_ s: any PairingSession) {
        let next: String? = if case .code = step { s.qr } else { nil }
        if next != qr { qr = next }
    }

    /// Returns true when polling should stop.
    private func apply(_ state: PairingState) -> Bool {
        switch step {
        case .done, .failed, .cancelled, .starting: return true
        case .sending: return false
        case .code, .confirm: break
        }
        switch state.phase {
        case .waiting, .done:
            return false
        case .confirm:
            if case .code = step, state.sas.count == 4 {
                pictures = state.sas
                peer = state.peer
                step = .confirm(sas: state.sas, peer: state.peer)
            }
            return false
        case .failed:
            step = .failed(state.error ?? "Pairing stopped. Start again with a new code.")
            return true
        }
    }

    private func stopPolling() {
        poller?.cancel()
        poller = nil
    }

    private func stop() {
        stopPolling()
        qr = nil
        session?.cancel()
    }

    private static func message(_ error: any Error) -> String {
        (error as? VaultError)?.errorDescription ?? error.localizedDescription
    }
}
