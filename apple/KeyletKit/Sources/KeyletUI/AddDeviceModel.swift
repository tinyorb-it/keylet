import Foundation
import Observation
import Synchronization
import KeyletKit

/// How asking the vault to let a device in ended (ADR 0003 §9).
public enum AdmitOutcome: Sendable {
    /// The device is in the vault and marked as unfinished until `finishedJoining`.
    case admitted(Admission)
    /// Nothing was added and the pairing stays open (a wrong password). The reason is the host's `errorMessage`.
    case refused
    /// Nothing was added and this pairing can't go on.
    case failed(String)
    /// The device may be in the vault. `marked`: it was found there and Devices marks it.
    case maybeAdded(marked: Bool)
    /// The pairing had ended before the vault was asked. Nothing was added.
    case stopped
}

/// What "Add a device" needs from the app: a network to listen on, the master-password check that
/// admits the device, and a refresh afterwards. `AppModel` is the real one; tests pass a stand-in.
@MainActor
public protocol SponsorPairingHost: AnyObject {
    /// Opens this network for one new device and returns the pairing (its `code` is shown).
    func startSponsorPairing() async throws -> any PairingSession
    /// Checks the master password (with the unlock back-off) and admits the device behind `joinerRecord`.
    /// `mayAdmit` is asked last, right before the vault changes. The host marks the device as unfinished
    /// before it answers, so nothing that happens to this flow afterwards can lose the mark.
    func admit(
        joinerRecord: Data, password: String, mayAdmit: @escaping @Sendable () -> Bool
    ) async -> AdmitOutcome
    /// These devices have the vault: take the mark away.
    func finishedJoining(_ ids: Set<Data>)
    /// A device was admitted (even if sending it the vault then failed): refresh the list, sync soon.
    func didPair() async
}

/// Set once, when the person stops an attempt; read by the vault right before it lets the device in.
nonisolated private final class StopSwitch: Sendable {
    private let state = Mutex(false)
    var isOn: Bool { state.withLock { $0 } }
    func turnOn() { state.withLock { $0 = true } }
}

/// The steps of adding a device from this one: show a QR code (and six words), then one screen with four
/// pictures to compare and the master password, then send the vault. Kept out of the views so every path,
/// including the cancel and failure ones, can be tested without a network.
///
/// A wrong master password leaves the pairing open (the code is not used up). Anything that goes
/// wrong in the handshake ends it for good: a code gets one guess, so the person starts again with a
/// new one (`restart()`). Once the vault may hold the new device, no path ends without saying so.
@MainActor @Observable
public final class AddDeviceModel {
    public enum Step: Equatable, Sendable {
        /// Opening the network.
        case starting
        /// Showing the six words and waiting for the new device.
        case code(String)
        /// Both screens show four pictures. Submitting the master password says that they match.
        case confirm(sas: [String], peer: String?)
        /// Checking the master password and adding the device to the vault.
        case adding
        /// Sending it the vault.
        case sending
        /// Cancel was pressed while the device was being added or sent the vault: waiting for how that ended.
        case stopping
        case done
        /// Ended for good with nothing added, with a sentence for a person. `restart()` makes a new code.
        case failed(String)
        /// The device is, or may be, in the vault but wasn't seen to finish joining.
        case unfinished(String)
        /// The person closed it and nothing was added.
        case cancelled
    }

    public private(set) var step: Step = .starting
    /// The QR code's text while the code is shown. It is replaced about once a minute.
    public private(set) var qr: String?
    /// The other device's four pictures and kind, kept while the vault is being sent.
    public private(set) var pictures: [String] = []
    public private(set) var peer: String?

    /// The device is being added or sent the vault: closing now has to wait for how that ends.
    public var isBusy: Bool { step == .adding || step == .sending || step == .stopping }

    /// Shown when the pictures didn't match: the one case where a person, not a bug, is the cause.
    public static let mismatchMessage =
        "Pairing stopped. If the pictures didn't match, someone else may know the code. Start again with a new code."
    public static let stoppedMessage = "Pairing stopped. Start again with a new code."
    public static let expiredMessage = "This took too long, so pairing stopped. Start again with a new code."
    public static let notSentMessage =
        "The new device was saved in your vault, but nothing was sent to it. Remove it under Devices, then start again."
    public static let maybeAddedMessage = "A device may have been added. Check Devices."
    public static let unconfirmedMessage =
        "We couldn't confirm that this device finished joining. It may have received your vault. If you don't recognize it, remove it, then change your master password and your most important passwords."

    /// How long the pictures wait for an answer.
    public static let picturesLimit: Duration = .seconds(5 * 60)
    /// How long sending the vault may take in all.
    public static let sendLimit: Duration = .seconds(2 * 60)

    @ObservationIgnored private let host: any SponsorPairingHost
    @ObservationIgnored private let pollInterval: Duration
    @ObservationIgnored private let picturesLimit: Duration
    @ObservationIgnored private let sendLimit: Duration
    @ObservationIgnored private var session: (any PairingSession)?
    @ObservationIgnored private var poller: Task<Void, Never>?
    /// This attempt's switch; a new attempt gets a new one.
    @ObservationIgnored private var stopSwitch = StopSwitch()
    /// The record that belongs to the pictures on screen, taken together with them.
    @ObservationIgnored private var record: Data?
    @ObservationIgnored private var picturesSince: ContinuousClock.Instant?

    public init(
        host: any SponsorPairingHost, pollInterval: Duration = .milliseconds(250),
        picturesLimit: Duration = AddDeviceModel.picturesLimit, sendLimit: Duration = AddDeviceModel.sendLimit
    ) {
        self.host = host
        self.pollInterval = pollInterval
        self.picturesLimit = picturesLimit
        self.sendLimit = sendLimit
    }

    isolated deinit { stopSwitch.turnOn(); poller?.cancel(); session?.cancel() }

    // MARK: Steps

    /// Opens the network and shows the code. Safe to call once per attempt.
    public func start() async {
        guard step == .starting, session == nil else { return }
        let attempt = stopSwitch
        do {
            let s = try await host.startSponsorPairing()
            // Closed, or started again, while the network was opening: close what was just opened.
            guard step == .starting, attempt === stopSwitch, session == nil else { s.cancel(); return }
            session = s
            qr = s.qr
            step = .code(s.code ?? "")
            poll(s)
        } catch {
            guard step == .starting, attempt === stopSwitch else { return }
            step = .failed(Self.message(error))
        }
    }

    /// A new attempt with a new code, after a failure. Not while a device is being added.
    public func restart() async {
        guard !isBusy else { return }
        stop()
        session = nil
        record = nil
        picturesSince = nil
        pictures = []
        peer = nil
        stopSwitch = StopSwitch()
        step = .starting
        await start()
    }

    /// "They don't match": the pairing is thrown away. Someone who saw the code may be on the other side.
    public func theyDontMatch() {
        guard case .confirm = step else { return }
        end(Self.mismatchMessage)
    }

    /// "They match", with the master password: admits the device and sends it the vault. Only while the
    /// pictures are shown. `false` leaves the step where the person can try again (wrong password) or shows
    /// how it ended.
    @discardableResult
    public func submit(password: String) async -> Bool {
        guard case .confirm = step, let session, let record else { return false }
        let asking = step
        let attempt = stopSwitch
        step = .adding
        let outcome = await host.admit(joinerRecord: record, password: password) {
            !attempt.isOn && session.state().phase == .confirm
        }
        switch outcome {
        case .refused:
            if attempt.isOn { step = .cancelled } else { step = asking }
            return false
        case .stopped:
            if attempt.isOn { step = .cancelled } else { end(session.state().error ?? Self.stoppedMessage) }
            return false
        case .failed(let message):
            if attempt.isOn { step = .cancelled } else { end(message) }
            return false
        case .maybeAdded(let marked):
            stop()
            step = .unfinished(marked ? Self.notSentMessage : Self.maybeAddedMessage)
            return false
        case .admitted(let admission):
            guard !attempt.isOn else {
                stop()
                step = .unfinished(Self.notSentMessage)
                await host.didPair()
                return false
            }
            return await send(admission, over: session)
        }
    }

    /// Hands the vault over. Only the new device's own "I have it" counts as finished.
    private func send(_ admission: Admission, over session: any PairingSession) async -> Bool {
        step = .sending
        let limit = sendLimit
        let watchdog = Task {
            try? await Task.sleep(for: limit)
            if !Task.isCancelled { session.cancel() }
        }
        let returned: Bool
        do {
            try await session.deliver(welcome: admission.welcome, export: admission.export)
            returned = true
        } catch {
            returned = false
        }
        watchdog.cancel()
        // Also when Cancel was pressed meanwhile: a device that finished did finish.
        let finished = returned && session.state().phase == .done
        if finished {
            host.finishedJoining(admission.ids)
            stopPolling()
            step = .done
        } else {
            stop()
            step = .unfinished(Self.unconfirmedMessage)
        }
        await host.didPair()
        return finished
    }

    /// Closes the pairing (the Cancel button, the page going away, a lock). While a device is being added it
    /// asks for that to stop and `submit` then says how it ended.
    public func cancel() {
        switch step {
        case .adding, .sending:
            stop()
            step = .stopping
        case .stopping, .done, .cancelled:
            return
        case .starting, .code, .confirm, .failed, .unfinished:
            stop()
            step = .cancelled
        }
    }

    // MARK: Polling

    private func poll(_ s: any PairingSession) {
        poller?.cancel()
        let interval = pollInterval
        poller = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled, let self else { return }
                if self.apply(s.state(), from: s) { self.qr = nil; return }
                self.refreshQR(s)
            }
        }
    }

    private func refreshQR(_ s: any PairingSession) {
        let next: String? = if case .code = step { s.qr } else { nil }
        if next != qr { qr = next }
    }

    /// Returns true when polling should stop.
    private func apply(_ state: PairingState, from s: any PairingSession) -> Bool {
        switch step {
        case .done, .failed, .unfinished, .cancelled, .starting: return true
        case .adding, .sending, .stopping: return false
        case .code:
            switch state.phase {
            case .waiting: return false
            case .confirm:
                guard state.sas.count == 4, let record = s.joinerRecord() else { return end(Self.stoppedMessage) }
                self.record = record
                pictures = state.sas
                peer = state.peer.flatMap(Self.clean)
                picturesSince = .now
                step = .confirm(sas: state.sas, peer: peer)
                return false
            case .done, .failed: return end(state.error ?? Self.stoppedMessage)
            }
        case .confirm:
            guard state.phase == .confirm else { return end(state.error ?? Self.stoppedMessage) }
            if let since = picturesSince, since.duration(to: .now) >= picturesLimit { return end(Self.expiredMessage) }
            return false
        }
    }

    /// Ends the attempt with nothing added.
    @discardableResult
    private func end(_ message: String) -> Bool {
        stop()
        step = .failed(message)
        return true
    }

    private func stopPolling() {
        poller?.cancel()
        poller = nil
    }

    private func stop() {
        stopSwitch.turnOn()
        stopPolling()
        qr = nil
        session?.cancel()
    }

    private static func message(_ error: any Error) -> String {
        (error as? VaultError)?.errorDescription ?? error.localizedDescription
    }

    /// The other device names itself, so its text is shown without anything that could rearrange the line.
    static func clean(_ text: String) -> String? {
        let kept = text.unicodeScalars.filter {
            switch $0.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate: false
            default: true
            }
        }
        let trimmed = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        let short = trimmed.prefix(40).trimmingCharacters(in: .whitespaces)
        return short.isEmpty ? nil : short
    }
}
