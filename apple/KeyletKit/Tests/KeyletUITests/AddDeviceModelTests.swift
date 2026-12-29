import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

/// A pairing that the test steers by hand: it holds a state and records what the model asked of it.
private final class FakePairing: PairingSession, @unchecked Sendable {
    private let lock = NSLock()
    private var current: PairingState
    private(set) var cancelled = false
    private(set) var delivered: (welcome: Data, export: Data)?
    var deliverError: (any Error)?
    /// The other device says "I have it" after a delivery.
    var confirms = true
    /// Sending goes on until the session is cancelled.
    var hangs = false
    let code: String?
    let record: Data?

    init(code: String = "acid acorn acre acts afar affix", record: Data? = nil) {
        self.code = code
        self.record = record
        current = PairingState(phase: .waiting)
    }

    func set(_ state: PairingState) { lock.withLock { current = state } }
    private var currentQR: String? = "KEYLET1:ONE"
    var qr: String? { lock.withLock { currentQR } }
    func setQR(_ text: String?) { lock.withLock { currentQR = text } }
    func state() -> PairingState { lock.withLock { current } }
    func joinerRecord() -> Data? { record }
    func deliver(welcome: Data, export: Data) async throws {
        if let deliverError { throw deliverError }
        lock.withLock { delivered = (welcome, export) }
        if hangs { while !cancelled { try await Task.sleep(for: .milliseconds(5)) }; throw VaultError.pairing("cancelled") }
        if confirms { set(PairingState(phase: .done)) }
    }
    func takeArtifacts(waitSeconds: Int) async throws -> (welcome: Data, export: Data) {
        throw VaultError.pairing("not a joiner")
    }
    func finish() {}
    func cancel() {
        lock.withLock {
            cancelled = true
            current = PairingState(phase: .failed, error: "Pairing was cancelled.")
        }
    }
}

@MainActor
private final class FakeHost: SponsorPairingHost {
    var sessions: [FakePairing] = []
    var startError: (any Error)?
    /// Passwords the host accepts; anything else is refused like a wrong master password.
    var goodPassword = "correct horse"
    private(set) var admitted: [(record: Data, password: String)] = []
    private(set) var pairedCount = 0
    var errorMessage: String?

    func startSponsorPairing() async throws -> any PairingSession {
        if let startError { throw startError }
        let s = FakePairing(record: Data([1, 2, 3]))
        sessions.append(s)
        return s
    }

    /// What the vault says to a good password; nil admits the device.
    var outcome: AdmitOutcome?
    /// Runs while the password is being checked: before the vault is asked, and after it let the device in.
    var beforeAsking: () -> Void = {}
    var afterAdmitting: () -> Void = {}
    private(set) var finished: Set<Data> = []

    func admit(
        joinerRecord: Data, password: String, mayAdmit: @escaping @Sendable () -> Bool
    ) async -> AdmitOutcome {
        guard password == goodPassword else {
            admitted.append((joinerRecord, password))
            errorMessage = VaultError.wrongPassword.errorDescription
            beforeAsking()
            return .refused
        }
        errorMessage = nil
        beforeAsking()
        guard mayAdmit() else { return .stopped }
        admitted.append((joinerRecord, password))
        afterAdmitting()
        return outcome ?? .admitted(Admission(ids: [Data([7])], welcome: Data([9]), export: Data([8, 8])))
    }

    func finishedJoining(_ ids: Set<Data>) { finished.formUnion(ids) }
    func didPair() async { pairedCount += 1 }
}

@MainActor
@Suite struct AddDeviceModelTests {
    private let poll = Duration.milliseconds(5)

    private func make(_ host: FakeHost) -> AddDeviceModel { AddDeviceModel(host: host, pollInterval: poll) }

    /// Waits until `condition` holds (polling, so no fixed sleeps decide the outcome).
    private func eventually(_ condition: @MainActor () -> Bool) async -> Bool {
        for _ in 0..<400 {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return condition()
    }

    @Test func startShowsTheCodeAndWaits() async {
        let host = FakeHost()
        let model = make(host)
        #expect(model.step == .starting)
        await model.start()
        #expect(model.step == .code("acid acorn acre acts afar affix"))
        model.cancel()
    }

    @Test func theOtherDeviceArrivingShowsThePicturesToCompare() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: "Windows"))
        #expect(await eventually { model.step == .confirm(sas: ["🐶", "🔑", "🌵", "🚀"], peer: "Windows") })
        model.cancel()
    }

    @Test func thePasswordAdmitsTheDeviceAndSendsTheVault() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })
        let ok = await model.submit(password: "correct horse")
        #expect(ok)
        #expect(model.step == .done)
        #expect(host.admitted.count == 1)
        #expect(host.admitted[0].record == Data([1, 2, 3]))
        #expect(host.sessions[0].delivered?.welcome == Data([9]))
        #expect(host.sessions[0].delivered?.export == Data([8, 8]))
        #expect(host.finished == [Data([7])])
        #expect(host.pairedCount == 1)
    }

    @Test func aWrongPasswordLeavesThePairingOpenForAnotherTry() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })

        #expect(await model.submit(password: "nope") == false)
        #expect(model.step == .confirm(sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil), "still asking, the code is not burned")
        #expect(host.sessions[0].delivered == nil)
        #expect(!host.sessions[0].cancelled)
        #expect(host.pairedCount == 0)

        #expect(await model.submit(password: "correct horse"))
        #expect(model.step == .done)
    }

    @Test func theyDontMatchStopsTheCodeAndSaysWhyItMatters() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })
        model.theyDontMatch()
        #expect(host.sessions[0].cancelled)
        guard case .failed(let message) = model.step else {
            Issue.record("expected a failure, got \(model.step)")
            return
        }
        #expect(message.contains("new code"))
        #expect(host.admitted.isEmpty, "nobody was admitted")
    }

    @Test func aFailedHandshakeShowsItsReasonAndCanStartAgainWithANewCode() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(
            PairingState(phase: .failed, error: "The code didn't match, or the connection was lost. Start again with a new code."))
        #expect(await eventually { if case .failed = model.step { true } else { false } })
        #expect(model.step == .failed("The code didn't match, or the connection was lost. Start again with a new code."))

        await model.restart()
        #expect(host.sessions.count == 2, "a new session, so a new code")
        #expect(model.step == .code("acid acorn acre acts afar affix"))
        model.cancel()
    }

    @Test func aSendThatFailsSaysTheDeviceMayHaveTheVault() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].deliverError = VaultError.pairing("The connection was lost.")
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .unfinished(AddDeviceModel.unconfirmedMessage))
        #expect(host.finished.isEmpty)
        #expect(host.pairedCount == 1, "the device was admitted before the send, so the list must refresh")
    }

    @Test func startingCanFailBeforeAnyNetworkIsOpened() async {
        let host = FakeHost()
        host.startError = VaultError.pairing("Couldn't open this network for pairing.")
        let model = make(host)
        await model.start()
        #expect(model.step == .failed("Couldn't open this network for pairing."))
    }

    @Test func cancelClosesTheSessionAndIgnoresLaterNews() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        model.cancel()
        #expect(host.sessions[0].cancelled)
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        try await Task.sleep(for: .milliseconds(40))
        #expect(model.step == .cancelled)
    }

    @Test func aPasswordBeforeThePicturesAdmitsNobody() async {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .code("acid acorn acre acts afar affix"))
        #expect(host.admitted.isEmpty)
        model.cancel()
    }

    @Test func theQRCodeFollowsTheSessionAndGoesAwayWithTheCode() async {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        #expect(model.qr == "KEYLET1:ONE")
        host.sessions[0].setQR("KEYLET1:TWO")
        #expect(await eventually { model.qr == "KEYLET1:TWO" })
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: "iOS"))
        #expect(await eventually { model.qr == nil })
        #expect(model.pictures == ["🐶", "🔑", "🌵", "🚀"])
        #expect(model.peer == "iOS")
        await model.restart()
        #expect(model.qr == "KEYLET1:ONE")
        model.cancel()
        #expect(model.qr == nil)
    }

    @Test func thePicturesEndIfTheOtherSideDropsOut() async throws {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: nil))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })
        host.sessions[0].set(PairingState(phase: .failed, error: "Pairing took too long."))
        #expect(await eventually { if case .failed = model.step { true } else { false } })
    }

    // MARK: ADR 0003 §9

    /// A flow that shows the pictures.
    private func atThePictures(
        _ host: FakeHost, picturesLimit: Duration = .seconds(60), sendLimit: Duration = .seconds(60), peer: String? = nil
    ) async -> AddDeviceModel {
        let model = AddDeviceModel(host: host, pollInterval: poll, picturesLimit: picturesLimit, sendLimit: sendLimit)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: peer))
        #expect(await eventually { if case .confirm = model.step { true } else { false } })
        return model
    }

    @Test func cancelBeforeTheVaultIsAskedAddsNobody() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.beforeAsking = {
            #expect(model.step == .adding)
            model.cancel()
            #expect(model.step == .stopping)
        }
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .cancelled)
        #expect(host.admitted.isEmpty && host.pairedCount == 0)
        #expect(host.sessions[0].cancelled)
    }

    @Test func cancelAfterTheDeviceWasLetInSaysSoAndSendsNothing() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.afterAdmitting = { model.cancel() }
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .unfinished(AddDeviceModel.notSentMessage))
        #expect(host.sessions[0].delivered == nil)
        #expect(host.finished.isEmpty)
        #expect(host.pairedCount == 1)
    }

    @Test func cancelWithAWrongPasswordJustCloses() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.beforeAsking = { model.cancel() }
        #expect(await model.submit(password: "nope") == false)
        #expect(model.step == .cancelled)
    }

    @Test func cancelWhileSendingSaysItMayHaveArrived() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.sessions[0].hangs = true
        let sending = Task { await model.submit(password: "correct horse") }
        #expect(await eventually { host.sessions[0].delivered != nil })
        #expect(model.step == .sending)
        model.cancel()
        #expect(model.step == .stopping)
        #expect(await sending.value == false)
        #expect(model.step == .unfinished(AddDeviceModel.unconfirmedMessage))
        #expect(host.finished.isEmpty)
    }

    @Test func sendingHasAnOverallLimit() async {
        let host = FakeHost()
        let model = await atThePictures(host, sendLimit: .milliseconds(40))
        host.sessions[0].hangs = true
        #expect(await model.submit(password: "correct horse") == false)
        #expect(host.sessions[0].cancelled)
        #expect(model.step == .unfinished(AddDeviceModel.unconfirmedMessage))
    }

    @Test func thePicturesDontWaitForever() async {
        let host = FakeHost()
        let model = await atThePictures(host, picturesLimit: .milliseconds(40))
        #expect(await eventually { model.step == .failed(AddDeviceModel.expiredMessage) })
        #expect(host.sessions[0].cancelled)
        #expect(await model.submit(password: "correct horse") == false)
        #expect(host.admitted.isEmpty)
    }

    @Test func aDeliveryTheDeviceNeverConfirmedIsntDone() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.sessions[0].confirms = false
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .unfinished(AddDeviceModel.unconfirmedMessage))
        #expect(host.finished.isEmpty)
    }

    @Test(arguments: [true, false])
    func anAddThatBrokeOffPointsToDevices(marked: Bool) async {
        let host = FakeHost()
        host.outcome = .maybeAdded(marked: marked)
        let model = await atThePictures(host)
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .unfinished(marked ? AddDeviceModel.notSentMessage : AddDeviceModel.maybeAddedMessage))
        #expect(host.sessions[0].delivered == nil)
    }

    @Test func anErrorBeforeAnythingChangedCanStartAgain() async {
        let host = FakeHost()
        host.outcome = .failed("The disk is full.")
        let model = await atThePictures(host)
        #expect(await model.submit(password: "correct horse") == false)
        #expect(model.step == .failed("The disk is full."))
        await model.restart()
        #expect(host.sessions.count == 2)
        model.cancel()
    }

    @Test func aBusyFlowCantStartAgainOrBeSubmittedTwice() async {
        let host = FakeHost()
        let model = await atThePictures(host)
        host.sessions[0].hangs = true
        let sending = Task { await model.submit(password: "correct horse") }
        #expect(await eventually { model.step == .sending })
        #expect(await model.submit(password: "correct horse") == false)
        await model.restart()
        #expect(host.sessions.count == 1 && host.admitted.count == 1)
        model.cancel()
        _ = await sending.value
    }

    @Test func anythingButFourPicturesStops() async {
        let host = FakeHost()
        let model = make(host)
        await model.start()
        host.sessions[0].set(PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵"], peer: nil))
        #expect(await eventually { model.step == .failed(AddDeviceModel.stoppedMessage) })
    }

    @Test func theOtherDevicesNameCantRearrangeTheLine() async {
        #expect(AddDeviceModel.clean("Win\u{202E}dows\n") == "Windows")
        #expect(AddDeviceModel.clean(" \u{200B}\t ") == nil)
        #expect(AddDeviceModel.clean(String(repeating: "a", count: 90))?.count == 40)
        let model = await atThePictures(FakeHost(), peer: "\u{2066}Linux")
        #expect(model.peer == "Linux")
        model.cancel()
    }

    @Test func theButtonSaysWhatIsHappening() {
        #expect(AddDeviceCopy.progress(.adding) == AddDeviceCopy.addingTitle)
        #expect(AddDeviceCopy.progress(.sending) == AddDeviceCopy.sendingTitle)
        #expect(AddDeviceCopy.progress(.stopping) == AddDeviceCopy.stoppingTitle)
        #expect(AddDeviceCopy.progress(.confirm(sas: [], peer: nil)) == nil)
    }
}
