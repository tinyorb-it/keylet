import Foundation
@_exported import TuckCore

/// Errors from `VaultService`, with plain-English messages that are safe to show to people.
public enum VaultError: Error, Equatable, LocalizedError, Sendable {
    case wrongPassword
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

    public var errorDescription: String? {
        switch self {
        case .wrongPassword: "That password didn't unlock this vault."
        case .locked: "The vault is locked. Unlock it to continue."
        case .notFound: "That item couldn't be found. It may have been deleted."
        case .corrupt: "This vault's data looks damaged and can't be read."
        case .invalidInput(let message): message.isEmpty ? "Something you entered isn't valid." : "Something you entered isn't valid: \(message)."
        case .storage: "Tuck couldn't read or write the vault file."
        case .internalFailure: "Something went wrong inside Tuck. Please try again."
        case .noVault: "There's no vault on this device yet."
        case .vaultAlreadyExists: "A vault already exists on this device."
        }
    }

    init(_ error: any Error) {
        if let e = error as? VaultError {
            self = e
        } else if let e = error as? TuckError {
            switch e {
            case .WrongPassword: self = .wrongPassword
            case .Locked: self = .locked
            case .NotFound: self = .notFound
            case .Corrupt: self = .corrupt
            case .InvalidInput(let message): self = .invalidInput(message)
            case .Io(let message): self = .storage(message)
            case .Internal(let message): self = .internalFailure(message)
            }
        } else {
            self = .internalFailure(String(describing: type(of: error)))
        }
    }
}
