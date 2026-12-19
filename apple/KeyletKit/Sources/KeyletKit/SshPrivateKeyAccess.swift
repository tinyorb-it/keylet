import Foundation

/// The one way an app gets an SSH private key out of the vault (ADR 0011 §11, owner answer 2): only after a fresh
/// Touch ID, or after a fresh check of the master password when biometrics can't be used.
///
/// The core's `ssh_key_private_after_local_auth` trusts its caller, so nothing else in the apps may call it: the
/// gate lives here, where a test can answer for the authenticator and see the core never asked on a "no".
public struct SshPrivateKeyAccess: Sendable {
    public enum Outcome: Equatable, Sendable {
        /// The check passed; this is the OpenSSH PEM. Treat it like a password: concealed clipboard, never logged.
        case key(String)
        /// The person cancelled or failed the check. Nothing was read.
        case cancelled
        /// Touch ID can't be used on this Mac: ask for the master password and call `privateKey(id:masterPassword:)`.
        case needsPassword
    }

    let service: VaultService
    let authenticator: any LocalAuthenticator

    public init(service: VaultService, authenticator: any LocalAuthenticator) {
        self.service = service
        self.authenticator = authenticator
    }

    /// Asks Touch ID, then (and only then) reads the key.
    public func requestPrivateKey(id: String, reason: String = "Copy this SSH private key") async throws -> Outcome {
        switch await authenticator.authenticate(reason: reason) {
        case .approved: .key(try await service.sshPrivateKeyAfterLocalAuth(id: id))
        case .cancelled: .cancelled
        case .unavailable: .needsPassword
        }
    }

    /// The master-password path: the core checks the password (throttled) and returns the key, or throws
    /// `VaultError.wrongPassword` / `.tooManyAttempts`.
    public func privateKey(id: String, masterPassword: String) async throws -> String {
        try await service.sshPrivateKey(id: id, masterPassword: masterPassword)
    }
}
