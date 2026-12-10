import Foundation
import Testing
@testable import KeyletKit

@Suite struct SshPrivateKeyAccessTests {
    private let password = "correct horse battery staple"

    private func makeService() async throws -> (VaultService, URL, String) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-ssh-tests-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        _ = try await service.create(password: password)
        let id = try await service.generateSshKey(title: "deploy", comment: nil)
        return (service, dir, id)
    }

    @Test func approvedTouchIDReturnsTheKey() async throws {
        let (service, dir, id) = try await makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let auth = FixedAuthenticator(.approved)
        let outcome = try await SshPrivateKeyAccess(service: service, authenticator: auth).requestPrivateKey(id: id)
        guard case .key(let pem) = outcome else { Issue.record("expected the key"); return }
        #expect(pem.contains("BEGIN OPENSSH PRIVATE KEY"))
        #expect(auth.timesAsked == 1)
    }

    @Test func aCancelledCheckNeverReachesTheCore() async throws {
        let (service, dir, id) = try await makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        // A key that does not exist: if the gate let the call through, the core would throw `notFound`.
        let access = SshPrivateKeyAccess(service: service, authenticator: FixedAuthenticator(.cancelled))
        let outcome = try await access.requestPrivateKey(id: "00000000000000000000000000000000")
        #expect(outcome == .cancelled)
        #expect(try await access.requestPrivateKey(id: id) == .cancelled)
    }

    @Test func noBiometricsAsksForThePasswordInstead() async throws {
        let (service, dir, id) = try await makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let access = SshPrivateKeyAccess(service: service, authenticator: FixedAuthenticator(.unavailable))
        #expect(try await access.requestPrivateKey(id: id) == .needsPassword)
        let pem = try await access.privateKey(id: id, masterPassword: password)
        #expect(pem.contains("BEGIN OPENSSH PRIVATE KEY"))
        await #expect(throws: VaultError.wrongPassword) {
            try await access.privateKey(id: id, masterPassword: "not the password")
        }
    }

    @Test func everyRequestAsksAgain() async throws {
        let (service, dir, id) = try await makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let auth = FixedAuthenticator(.approved)
        let access = SshPrivateKeyAccess(service: service, authenticator: auth)
        _ = try await access.requestPrivateKey(id: id)
        _ = try await access.requestPrivateKey(id: id)
        #expect(auth.timesAsked == 2)
        auth.set(.cancelled)
        #expect(try await access.requestPrivateKey(id: id) == .cancelled)
        #expect(auth.timesAsked == 3)
    }

    @Test func theVaultsPublicViewNeverHoldsThePrivateKey() async throws {
        let (service, dir, id) = try await makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let record = try await service.sshKey(id: id)
        #expect(record.keyType == "ED25519")
        #expect(record.fingerprint.hasPrefix("SHA256:"))
        #expect(record.publicKey.hasPrefix("ssh-ed25519 "))
        #expect(!String(describing: record).contains("PRIVATE KEY"))
    }
}
