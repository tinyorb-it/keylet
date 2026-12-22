import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

private final class FakeJoinSession: PairingSession, @unchecked Sendable {
    private let lock = NSLock()
    private var current = PairingState(phase: .waiting)
    private(set) var cancelled = false
    private(set) var finished = false
    var artifactsError: (any Error)?
    var artifactsDelay: Duration = .zero
    var code: String? { nil }

    func set(_ s: PairingState) { lock.withLock { current = s } }
    func state() -> PairingState { lock.withLock { current } }
    func joinerRecord() -> Data? { nil }
    func deliver(welcome: Data, export: Data) async throws {}
    func takeArtifacts(waitSeconds: Int) async throws -> (welcome: Data, export: Data) {
        if artifactsDelay > .zero { try await Task.sleep(for: artifactsDelay) }
        if let artifactsError { throw artifactsError }
        return (Data([1]), Data([2]))
    }
    func finish() { lock.withLock { finished = true } }
    func cancel() { lock.withLock { cancelled = true; current = PairingState(phase: .failed, error: "cancelled") } }
}

@MainActor
private final class FakeJoinHost: JoinerPairingHost {
    var sessions: [FakeJoinSession] = []
    var startError: (any Error)?
    var goodPassword = "correct horse"
    private(set) var codes: [String] = []
    private(set) var joinAttempts: [String] = []
    private(set) var joinedCount = 0
    var onStart: ((FakeJoinSession) -> Void)?

    func startJoinerPairing(code: String) async throws -> any PairingSession {
        codes.append(code)
        if let startError { throw startError }
        let s = FakeJoinSession()
        sessions.append(s)
        onStart?(s)
        return s
    }
    func join(welcome: Data, password: String, export: Data) async throws {
        joinAttempts.append(password)
        guard password == goodPassword else { throw VaultError.wrongPassword }
    }
    func vaultJoined() async { joinedCount += 1 }
}

@MainActor
@Suite struct JoinDeviceModelTests {
    private let poll = Duration.milliseconds(5)
    private let words = "acid acorn acre acts afar affix"

    private func make(_ host: FakeJoinHost) -> JoinDeviceModel { JoinDeviceModel(host: host, pollInterval: poll) }

    private func eventually(_ condition: @MainActor () -> Bool) async -> Bool {
        for _ in 0..<400 {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return condition()
    }

    private func toConfirm(_ m: JoinDeviceModel, _ host: FakeJoinHost) async {
        await m.submit(code: words)
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🚗", "🌵", "🎈"], peer: "macOS"))
        _ = await eventually { if case .confirm = m.step { true } else { false } }
    }

    @Test func silenceFromTheOtherDeviceEndsTheSearch() async {
        let host = FakeJoinHost()
        let m = JoinDeviceModel(host: host, pollInterval: poll, answerLimit: .milliseconds(40))
        await m.submit(code: words)
        #expect(await eventually { m.step == .failed(JoinDeviceModel.noAnswerMessage) })
        #expect(host.sessions[0].cancelled)
    }

    @Test func codeIsCleaned() {
        #expect(JoinDeviceModel.normalizedCode("  Acid-ACORN acre,acts\nafar   affix ") == words)
        #expect(JoinDeviceModel.normalizedCode("acid acorn acre") == nil)
        #expect(JoinDeviceModel.normalizedCode("a b c d e f g") == nil)
    }

    @Test func aScannedCodeIsPassedOnUntouched() async {
        let qr = "KEYLET1:ABCDEFGHIJKLMNOPQRSTUVWXYZ23456"
        let host = FakeJoinHost(), m = make(host)
        #expect(await m.submit(code: qr + "\n"))
        #expect(host.codes == [qr])
        #expect(m.step == .searching)
        #expect(JoinDeviceModel.pairingCode("https://example.com") == nil)
        #expect(JoinDeviceModel.pairingCode(words) == words)
        m.cancel()
    }

    @Test func aPasswordBeforeThePicturesIsIgnored() async {
        let host = FakeJoinHost(), m = make(host)
        #expect(await m.submit(password: "correct horse") == false)
        await m.submit(code: words)
        #expect(await m.submit(password: "correct horse") == false)
        #expect(m.step == .searching)
        #expect(host.joinAttempts.isEmpty)
        m.cancel()
    }

    @Test func aVaultThatArrivesAfterStartingAgainIsNotUsed() async {
        let host = FakeJoinHost()
        host.onStart = { $0.artifactsDelay = .milliseconds(60) }
        let m = make(host)
        await toConfirm(m, host)
        let submitted = Task { await m.submit(password: "correct horse") }
        #expect(await eventually { m.step == .waiting })
        m.theyDontMatch()
        m.restart()
        #expect(await submitted.value == false)
        #expect(m.step == .enterCode)
        #expect(host.joinAttempts.isEmpty)
    }

    @Test func badCodeDoesNotStart() async {
        let host = FakeJoinHost(), m = make(host)
        #expect(await m.submit(code: "one two") == false)
        #expect(m.step == .enterCode)
        #expect(host.codes.isEmpty)
    }

    @Test func happyPath() async {
        let host = FakeJoinHost(), m = make(host)
        await toConfirm(m, host)
        #expect(m.step == .confirm(sas: ["🐶", "🚗", "🌵", "🎈"], peer: "macOS"))
        #expect(host.codes == [words])
        #expect(await m.submit(password: "correct horse"))
        #expect(m.step == .done)
        #expect(host.sessions[0].finished)
        #expect(host.joinedCount == 1)
    }

    @Test func mismatchCancelsAndFails() async {
        let host = FakeJoinHost(), m = make(host)
        await toConfirm(m, host)
        m.theyDontMatch()
        #expect(m.step == .failed(JoinDeviceModel.mismatchMessage))
        #expect(host.sessions[0].cancelled)
        #expect(host.joinedCount == 0)
    }

    @Test func wrongPasswordStaysAndRetries() async {
        let host = FakeJoinHost(), m = make(host)
        await toConfirm(m, host)
        #expect(await m.submit(password: "nope") == false)
        #expect(m.step == .password)
        #expect(m.passwordError == VaultError.wrongPassword.errorDescription)
        #expect(host.sessions[0].cancelled == false)
        #expect(await m.submit(password: "correct horse"))
        #expect(m.step == .done)
        #expect(m.passwordError == nil)
        #expect(host.joinAttempts == ["nope", "correct horse"])
    }

    @Test func cancelClosesSessionInEveryStep() async {
        // While searching.
        var host = FakeJoinHost()
        var m = make(host)
        await m.submit(code: words)
        m.cancel()
        #expect(m.step == .cancelled)
        #expect(host.sessions[0].cancelled)
        // While the pictures are shown.
        host = FakeJoinHost(); m = make(host)
        await toConfirm(m, host)
        m.cancel()
        #expect(m.step == .cancelled)
        #expect(host.sessions[0].cancelled)
        // While waiting for the vault.
        host = FakeJoinHost()
        host.onStart = { $0.artifactsDelay = .seconds(30) }
        m = make(host)
        await toConfirm(m, host)
        let submitted = Task { await m.submit(password: "correct horse") }
        #expect(await eventually { m.step == .waiting })
        m.cancel()
        #expect(await submitted.value == false)
        #expect(host.joinAttempts.isEmpty)
        #expect(m.step == .cancelled)
        #expect(host.sessions[0].cancelled)
        // At the password, after a wrong one.
        host = FakeJoinHost(); m = make(host)
        await toConfirm(m, host)
        #expect(await m.submit(password: "nope") == false)
        #expect(m.step == .password)
        m.cancel()
        #expect(m.step == .cancelled)
        #expect(host.sessions[0].cancelled)
        #expect(host.joinedCount == 0)
    }

    @Test func startFailureThenRestart() async {
        let host = FakeJoinHost(), m = make(host)
        host.startError = VaultError.pairing("No device with that code was found.")
        await m.submit(code: words)
        #expect(m.step == .failed("No device with that code was found."))
        host.startError = nil
        m.restart()
        #expect(m.step == .enterCode)
        await toConfirm(m, host)
        #expect(host.codes.count == 2)
        #expect(m.step == .confirm(sas: ["🐶", "🚗", "🌵", "🎈"], peer: "macOS"))
    }

    @Test func sponsorFailureWhileSearchingFails() async {
        let host = FakeJoinHost(), m = make(host)
        await m.submit(code: words)
        host.sessions[0].set(PairingState(phase: .failed, error: "Pairing timed out."))
        #expect(await eventually { m.step == .failed("Pairing timed out.") })
        m.restart()
        #expect(m.step == .enterCode)
    }

    @Test func artifactsFailureFails() async {
        let host = FakeJoinHost(), m = make(host)
        host.onStart = { $0.artifactsError = VaultError.pairing("The other device stopped.") }
        await toConfirm(m, host)
        #expect(await m.submit(password: "correct horse") == false)
        #expect(m.step == .failed("The other device stopped."))
        #expect(host.joinAttempts.isEmpty)
        #expect(host.sessions[0].cancelled)
    }
}
