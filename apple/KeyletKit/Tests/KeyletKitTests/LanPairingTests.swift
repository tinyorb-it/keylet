import Foundation
import Testing
@testable import KeyletKit

/// A real pairing between two throwaway vaults on this machine: real sockets, the real core, no mocks.
/// Off by default because it opens the discovery port (UDP 47831) and sends a broadcast probe, which the
/// Mac may ask the person to allow. Run with `KEYLET_NET_TESTS=1 swift test --filter LanPairing`.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["KEYLET_NET_TESTS"] != nil,
                             "needs the local network; set KEYLET_NET_TESTS=1"))
struct LanPairingTests {
    private let password = "correct horse battery staple"

    private func tempDir() -> URL {
        FileManager.default.temporaryDirectory
            .appending(path: "keylet-lan-\(UUID().uuidString)", directoryHint: .isDirectory)
    }

    private func waitFor(_ s: any PairingSession, _ phase: PairingState.Phase) async throws -> PairingState {
        for _ in 0..<2000 {
            let st = s.state()
            if st.phase == phase || st.phase == .failed { return st }
            try await Task.sleep(for: .milliseconds(10))
        }
        Issue.record("timed out waiting for \(phase)")
        return s.state()
    }

    @Test func twoVaultsPairAndTheJoinerGetsTheItems() async throws {
        let (dirA, dirB) = (tempDir(), tempDir())
        defer { try? FileManager.default.removeItem(at: dirA); try? FileManager.default.removeItem(at: dirB) }
        let sponsor = try VaultService(pqKeys: .memory(), url: dirA.appending(path: "a.keyletdb"), kdfClass: .constrained)
        _ = try await sponsor.create(password: password, meta: DeviceMeta(name: "Sponsor Mac", platform: "macOS", model: "Mac"))
        _ = try await sponsor.add(LoginInput(title: "Shared", username: "me", password: "pw-pw-pw-pw", urls: [], notes: "", totp: nil, favorite: false))

        let sponsoring = try await sponsor.startSponsorPairing(platform: "macOS")
        defer { sponsoring.cancel() }
        let code = try #require(sponsoring.code)
        #expect(code.split(separator: " ").count == 6)

        let request = try VaultService.makeJoinRequest(pqKeys: .memory(),
            kdfClass: .constrained, meta: DeviceMeta(name: "Joiner Mac", platform: "macOS", model: "Mac"))
        let joining = try await VaultService.startJoinerPairing(code: code, request: request, platform: "macOS", hosts: [])
        defer { joining.cancel() }

        let (s, j) = (try await waitFor(sponsoring, .confirm), try await waitFor(joining, .confirm))
        #expect(s.phase == .confirm && j.phase == .confirm)
        #expect(s.sas.count == 4 && s.sas == j.sas)

        let record = try #require(sponsoring.joinerRecord())
        await #expect(throws: VaultError.wrongPassword) {
            _ = try await sponsor.sponsor(password: "nope", joinerRecord: record)
        }
        let bundle = try await sponsor.sponsor(password: password, joinerRecord: record)
        try await sponsoring.deliver(welcome: bundle.welcome, export: bundle.export)

        let artifacts = try await joining.takeArtifacts(waitSeconds: 20)
        let joiner = try VaultService(pqKeys: .memory(), url: dirB.appending(path: "b.keyletdb"), kdfClass: .constrained)
        try await joiner.join(request, welcome: artifacts.welcome, password: password, export: artifacts.export)
        joining.finish()

        #expect(try await joiner.items().map(\.title) == ["Shared"])
        #expect(try await joiner.devices().count == 2)
        #expect(try await sponsor.devices().contains { $0.name == "Joiner Mac" })
        #expect(sponsoring.state().phase == .done && joining.state().phase == .done)
    }

    /// Manual harness: joins a running Keylet app that shows a code (Add a device). Prints the four pictures,
    /// then waits for the person at the app to press "They match", type the master password and send.
    /// `KEYLET_NET_TESTS=1 KEYLET_JOIN_CODE="six words here" [KEYLET_JOIN_SECONDS=120] swift test --filter joinARunningApp`
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYLET_JOIN_CODE"] != nil, "set KEYLET_JOIN_CODE"))
    func joinARunningApp() async throws {
        let env = ProcessInfo.processInfo.environment
        let code = try #require(env["KEYLET_JOIN_CODE"])
        let seconds = Int(env["KEYLET_JOIN_SECONDS"] ?? "") ?? 120
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(),
            kdfClass: .constrained, meta: DeviceMeta(name: "Harness Mac", platform: "macOS", model: "Mac"))
        let joining = try await VaultService.startJoinerPairing(code: code, request: request, platform: "macOS", hosts: [])
        defer { joining.cancel() }
        let st = try await waitFor(joining, .confirm)
        print("HARNESS pictures: \(st.sas.joined(separator: " ")) phase=\(st.phase) error=\(st.error ?? "-")")
        let artifacts = try await joining.takeArtifacts(waitSeconds: seconds)
        let joiner = try VaultService(pqKeys: .memory(), url: dir.appending(path: "h.keyletdb"), kdfClass: .constrained)
        try await joiner.join(request, welcome: artifacts.welcome, password: "correct horse battery staple", export: artifacts.export)
        joining.finish()
        print("HARNESS joined: \(try await joiner.items().count) items, \(try await joiner.devices().count) devices")
    }

    /// Manual harness: shows a code from a throwaway vault and pairs whichever device types it, over the real
    /// discovery (Bonjour included). Also prints each QR text, to show to a camera.
    /// Confirms by itself, so compare nothing: it holds only a made-up login.
    /// `KEYLET_NET_TESTS=1 KEYLET_SPONSOR_SECONDS=120 swift test --filter sponsorARealDevice`
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYLET_SPONSOR_SECONDS"] != nil, "set KEYLET_SPONSOR_SECONDS"))
    func sponsorARealDevice() async throws {
        let seconds = Int(ProcessInfo.processInfo.environment["KEYLET_SPONSOR_SECONDS"] ?? "") ?? 120
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let sponsor = try VaultService(pqKeys: .memory(), url: dir.appending(path: "s.keyletdb"), kdfClass: .constrained)
        _ = try await sponsor.create(password: password, meta: DeviceMeta(name: "Harness", platform: "macOS", model: "Mac"))
        _ = try await sponsor.add(LoginInput(title: "Shared", username: "me", password: "pw-pw-pw-pw", urls: [], notes: "", totp: nil, favorite: false))
        let pairing = try await sponsor.startSponsorPairing(platform: "macOS")
        defer { pairing.cancel() }
        FileHandle.standardError.write(Data("HARNESS code: \(pairing.code ?? "-")\n".utf8))
        var state = pairing.state()
        var qr: String?
        for _ in 0..<(seconds * 10) where state.phase == .waiting {
            if let next = pairing.qr, next != qr {
                qr = next
                FileHandle.standardError.write(Data("HARNESS qr: \(next)\n".utf8))
            }
            try await Task.sleep(for: .milliseconds(100))
            state = pairing.state()
        }
        FileHandle.standardError.write(Data("HARNESS phase=\(state.phase) pictures=\(state.sas.joined(separator: " ")) peer=\(state.peer ?? "-") error=\(state.error ?? "-")\n".utf8))
        let record = try #require(pairing.joinerRecord())
        let bundle = try await sponsor.sponsor(password: password, joinerRecord: record)
        try await pairing.deliver(welcome: bundle.welcome, export: bundle.export)
        FileHandle.standardError.write(Data("HARNESS delivered\n".utf8))
        try await Task.sleep(for: .seconds(3))
    }

    /// Manual harness: what the iPhone's search finds while another device shows a code. No code needed.
    /// `KEYLET_NET_TESTS=1 KEYLET_BROWSE_SECONDS=30 swift test --filter browseForARealDevice`
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KEYLET_BROWSE_SECONDS"] != nil, "set KEYLET_BROWSE_SECONDS"))
    func browseForARealDevice() async throws {
        let seconds = Double(ProcessInfo.processInfo.environment["KEYLET_BROWSE_SECONDS"] ?? "") ?? 30
        let found = await PairingBrowser.discover(limit: seconds)
        print("HARNESS bonjour hosts: \(found.hosts) blocked: \(found.blocked)")
        #expect(!found.hosts.isEmpty)
    }
}
