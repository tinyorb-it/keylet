import Foundation
@_exported import TuckCore

/// Errors from `VaultService`, with plain-English messages that are safe to show to people.
public enum VaultError: Error, Equatable, LocalizedError, Sendable {
    case wrongPassword
    /// Too many wrong passwords on the unlocked vault; the next check is refused for a while.
    case tooManyAttempts(retryAfterMs: UInt64)
    case locked
    case notFound
    case corrupt
    case invalidInput(String)
    case storage(String)
    case internalFailure(String)
    /// There is no vault file at the expected location.
    case noVault
    /// A vault already exists at the expected location.
    case vaultAlreadyExists
    /// The Recovery Kit is well-formed but belongs to a different vault.
    case wrongRecoveryKey
    /// The Recovery Kit text is malformed (a character is wrong or missing).
    case invalidRecoveryKey
    /// This vault has no Recovery Kit yet.
    case noRecovery
    /// A new Recovery Kit was being made but is no longer pending (the vault locked in between).
    case noPendingRecovery
    /// Starting a new Recovery Kit needs the master password, and none was given.
    case passwordRequired
    /// This device's keys are missing or don't match the vault: items can be read, edits fail.
    case readOnly
    /// The sync server could not be reached or sent something unusable.
    case network
    case syncFailed(String)
    /// The site or origin may not use this passkey request.
    case passkeyNotAllowed
    /// None of the site's passkey algorithms is supported.
    case passkeyUnsupported
    /// The site requires user verification and it was not performed.
    case passkeyUserVerificationRequired
    /// A passkey for this account already exists.
    case passkeyExcluded
    /// The chosen login already holds a passkey for another account.
    case passkeyOccupied

    public var errorDescription: String? {
        switch self {
        case .wrongPassword: "That password didn't unlock this vault."
        case .tooManyAttempts(let ms): Self.tooManyMessage(retryAfterMs: ms)
        case .locked: "The vault is locked. Unlock it to continue."
        case .notFound: "That item couldn't be found. It may have been deleted."
        case .corrupt: "This vault's data looks damaged and can't be read."
        case .invalidInput(let message): message.isEmpty ? "Something you entered isn't valid." : "Something you entered isn't valid: \(message)."
        case .storage: "Tuck couldn't read or write the vault file."
        case .internalFailure: "Something went wrong inside Tuck. Please try again."
        case .noVault: "There's no vault on this device yet."
        case .vaultAlreadyExists: "A vault already exists on this device."
        case .wrongRecoveryKey: "That Recovery Kit doesn't match this vault."
        case .invalidRecoveryKey: "Check the Recovery Kit — a character looks wrong."
        case .noRecovery: "This vault has no Recovery Kit yet."
        case .noPendingRecovery: "That new Recovery Kit was never saved. Your current kit still works. Please start again."
        case .passwordRequired: "Enter your master password to make a new Recovery Kit."
        case .network: "Tuck couldn't reach the sync server."
        case .syncFailed: "Syncing didn't complete. Please try again."
        case .passkeyNotAllowed: "This site isn't allowed to use that passkey."
        case .passkeyUnsupported: "Tuck can't make a passkey of the kind this site asks for."
        case .passkeyUserVerificationRequired: "This site needs you to verify it's you first."
        case .passkeyExcluded: "A passkey for this account already exists."
        case .passkeyOccupied: "That login already has a passkey for another account."
        case .readOnly: "This device can't make changes to this vault because its device keys are missing or don't match. You can still view and copy items."
        }
    }

    private static func tooManyMessage(retryAfterMs ms: UInt64) -> String {
        let s = max(1, (ms + 999) / 1000)
        return "Too many wrong passwords. Try again in \(s) \(s == 1 ? "second" : "seconds")."
    }

    init(_ error: any Error) {
        if let e = error as? VaultError {
            self = e
        } else if let e = error as? TuckError {
            switch e {
            case .WrongPassword: self = .wrongPassword
            case .TooManyAttempts(let ms): self = .tooManyAttempts(retryAfterMs: ms)
            case .Locked: self = .locked
            case .NotFound: self = .notFound
            case .Corrupt: self = .corrupt
            case .InvalidInput(let message): self = .invalidInput(message)
            case .Io(let message): self = .storage(message)
            case .Internal(let message): self = .internalFailure(message)
            case .WrongRecoveryKey: self = .wrongRecoveryKey
            case .InvalidRecoveryKey: self = .invalidRecoveryKey
            case .NoRecovery: self = .noRecovery
            case .NoPendingRecovery: self = .noPendingRecovery
            case .PasswordRequired: self = .passwordRequired
            case .ReadOnly: self = .readOnly
            case .PasskeyNotAllowed: self = .passkeyNotAllowed
            case .PasskeyUnsupported: self = .passkeyUnsupported
            case .PasskeyUserVerificationRequired: self = .passkeyUserVerificationRequired
            case .PasskeyExcluded: self = .passkeyExcluded
            case .PasskeyOccupied: self = .passkeyOccupied
            }
        } else {
            self = .internalFailure(String(describing: type(of: error)))
        }
    }
}
