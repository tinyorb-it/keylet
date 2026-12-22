import Foundation
import Observation
import KeyletKit

/// What "I already use Keylet on another device" needs from the app: a join request and a network to
/// search, and the call that turns the sponsor's Welcome into a vault. `AppModel` is the real one;
/// tests pass a stand-in.
@MainActor
public protocol JoinerPairingHost: AnyObject {
    /// Makes this device's keys and looks for the sponsor showing `code` (six words, already
    /// cleaned, or the text of its QR code).
    /// The host keeps the join request for `join`. Each call starts a fresh attempt.
    func startJoinerPairing(code: String) async throws -> any PairingSession
    /// Creates the vault from the sponsor's Welcome. Throws `VaultError.wrongPassword` for a wrong
    /// master password (nothing is changed then, so the person can try again).
    func join(welcome: Data, password: String, export: Data) async throws
    /// The vault was joined: open it.
    func vaultJoined() async
}

/// The steps of joining an existing vault from this device: scan the sponsor's QR code (or type its
/// six words), then one screen with four pictures to compare and the vault's master password, then wait
/// for the vault. Kept out of the views so every path can be
/// tested without a network.
///
/// A wrong master password leaves the vault data in hand (the sponsor already sent it), so the person
/// retries with the password alone. Anything that goes wrong in the handshake ends it for good: a code gets
/// one try, so the person starts again from the code (`restart()`).
@MainActor @Observable
public final class JoinDeviceModel {
    public enum Step: Equatable, Sendable {
        /// Scanning the QR code or typing the six words.
        case enterCode
        /// Looking for the other device on this network.
        case searching
        /// Both screens show four pictures. Submitting the master password says that they match.
        case confirm(sas: [String], peer: String?)
        /// The person confirmed: waiting for the other device to send the vault (its owner types the password there).
        case waiting
        /// The vault is here, but the password was wrong: ask again.
        case password
        /// Checking the password and creating the vault.
        case joining
        case done
        /// Ended for good, with a sentence for a person. `restart()` goes back to the code.
        case failed(String)
        /// The person closed it.
        case cancelled
    }

    public private(set) var step: Step = .enterCode
    /// Shown on the password step after a wrong password.
    public private(set) var passwordError: String?

    public static let mismatchMessage =
        "Pairing stopped. If the pictures didn't match, someone else may know the code. Start again with a new code."
    public static let noAnswerMessage =
        "Your other device didn't answer. Keep Add a device open there, then scan its code again or check the six words."
    public static let waitSeconds = 300

    @ObservationIgnored private let host: any JoinerPairingHost
    @ObservationIgnored private let pollInterval: Duration
    /// How long the other device gets to answer before the person is told. A mistyped word looks like silence.
    @ObservationIgnored private let answerLimit: Duration
    @ObservationIgnored private var session: (any PairingSession)?
    @ObservationIgnored private var poller: Task<Void, Never>?
    @ObservationIgnored private var fetcher: Task<(welcome: Data, export: Data), any Error>?
    @ObservationIgnored private var artifacts: (welcome: Data, export: Data)?

    public init(host: any JoinerPairingHost, pollInterval: Duration = .milliseconds(250), answerLimit: Duration = .seconds(30)) {
        self.host = host
        self.answerLimit = answerLimit
        self.pollInterval = pollInterval
    }

    isolated deinit { poller?.cancel(); fetcher?.cancel(); session?.cancel() }

    // MARK: Code

    /// What starts the text of a pairing QR code.
    nonisolated static let qrPrefix = "KEYLET1:"

    /// The text to look for the other device with: a scanned QR code as it is, or six typed words, cleaned.
    public static func pairingCode(_ text: String) -> String? {
        let scanned = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return scanned.hasPrefix(qrPrefix) ? scanned : normalizedCode(text)
    }

    /// The six words as the pairing wants them: lower case, single spaces. Accepts spaces, dashes,
    /// commas and line breaks between words. `nil` unless there are exactly six.
    public static func normalizedCode(_ text: String) -> String? {
        let words = text.lowercased()
            .split(whereSeparator: { $0.isWhitespace || $0 == "-" || $0 == "," || $0 == "." || $0 == "_" })
            .map(String.init)
        return words.count == 6 ? words.joined(separator: " ") : nil
    }

    // MARK: Steps

    /// A code was scanned or typed: look for the other device. `false` when the text isn't a pairing code.
    @discardableResult
    public func submit(code text: String) async -> Bool {
        guard step == .enterCode, let code = Self.pairingCode(text) else { return false }
        step = .searching
        do {
            let s = try await host.startJoinerPairing(code: code)
            // Closed while searching: close what was just opened.
            guard step == .searching else { s.cancel(); return false }
            session = s
            poll(s)
            return true
        } catch {
            if step == .searching { step = .failed(Self.message(error)) }
            return false
        }
    }

    /// A new attempt after a failure.
    public func restart() {
        stop()
        session = nil
        artifacts = nil
        passwordError = nil
        step = .enterCode
    }

    /// Waits for the vault. The other device sends it once its owner has typed the password there.
    private func fetchVault() async -> Bool {
        guard case .confirm = step, let session else { return false }
        step = .waiting
        stopPolling()
        let fetch = Task { try await session.takeArtifacts(waitSeconds: Self.waitSeconds) }
        fetcher = fetch
        do {
            let vault = try await fetch.value
            // Closed, or a new attempt was started, while waiting.
            guard step == .waiting, self.session === session else { return false }
            artifacts = vault
            return true
        } catch {
            guard step == .waiting, self.session === session else { return false }
            stop()
            step = .failed(Self.message(error))
            return false
        }
    }

    /// "They don't match": the pairing is thrown away. Someone who saw the code may be on the other side.
    public func theyDontMatch() {
        guard step != .done, step != .cancelled else { return }
        stop()
        step = .failed(Self.mismatchMessage)
    }

    /// The vault's master password. With the pictures on screen this also says "They match", and the
    /// password waits here, in memory only, until the vault arrives. `false` asks for the password again
    /// (it was wrong) or shows why it ended.
    @discardableResult
    public func submit(password: String) async -> Bool {
        if case .confirm = step {
            guard await fetchVault() else { return false }
        } else if step != .password {
            return false
        }
        guard let artifacts, let session else { return false }
        step = .joining
        passwordError = nil
        do {
            try await host.join(welcome: artifacts.welcome, password: password, export: artifacts.export)
        } catch VaultError.wrongPassword {
            if step == .joining {
                passwordError = VaultError.wrongPassword.errorDescription
                step = .password
            }
            return false
        } catch {
            if step == .joining { stop(); step = .failed(Self.message(error)) }
            return false
        }
        session.finish()
        step = .done
        self.artifacts = nil
        await host.vaultJoined()
        return true
    }

    /// Closes the pairing (the Cancel button, the page going away).
    public func cancel() {
        guard step != .done, step != .cancelled else { return }
        stop()
        step = .cancelled
    }

    // MARK: Polling

    private func poll(_ s: any PairingSession) {
        poller?.cancel()
        let interval = pollInterval
        let deadline = ContinuousClock.now + answerLimit
        poller = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled, let self else { return }
                if self.apply(s.state()) { return }
                if self.step == .searching, ContinuousClock.now > deadline {
                    self.step = .failed(Self.noAnswerMessage)
                    self.stop()
                    return
                }
            }
        }
    }

    /// Returns true when polling should stop.
    private func apply(_ state: PairingState) -> Bool {
        switch step {
        case .searching, .confirm: break
        default: return true
        }
        switch state.phase {
        case .waiting, .done:
            return false
        case .confirm:
            if case .searching = step, state.sas.count == 4 { step = .confirm(sas: state.sas, peer: state.peer) }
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
        fetcher?.cancel()
        fetcher = nil
        session?.cancel()
    }

    private static func message(_ error: any Error) -> String {
        (error as? VaultError)?.errorDescription ?? error.localizedDescription
    }
}

// MARK: - AppModel as the host

extension AppModel: JoinerPairingHost {
    public func startJoinerPairing(code: String) async throws -> any PairingSession {
        let request = try VaultService.makeJoinRequest()
        joinRequest = request
        return try await VaultService.startJoinerPairing(code: code, request: request)
    }

    public func join(welcome: Data, password: String, export: Data) async throws {
        guard let request = joinRequest else { throw VaultError.pairing("Pairing stopped. Start again with a new code.") }
        try await service.join(request, welcome: welcome, password: password, export: export)
        joinRequest = nil
    }
}
