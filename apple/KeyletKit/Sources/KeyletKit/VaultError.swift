import Foundation
@_exported import KeyletCore

/// Errors from `VaultService`, with plain-English messages that are safe to show to people.
public enum VaultError: Error, Equatable, LocalizedError, Sendable {
    case wrongPassword
    /// Too many wrong passwords on the unlocked vault; the next check is refused for a while.
    case tooManyAttempts(retryAfterMs: UInt64)
    case locked
    case notFound
    case corrupt
    case invalidInput(String)
    /// An item is over a limit or breaks a rule of its kind (a card number that is not 8 to 19
    /// digits, an SSH key that does not parse, a note over 64 KiB). The text is fixed by the core.
    case invalidItem(String)
    /// The call is for another kind of item.
    case wrongItemKind
    /// The vault already holds the most collections it allows (500).
    case tooManyCollections
    /// An item is already in the most collections it may be in (100).
    case tooManyMemberships
    /// The SSH key file is protected by a passphrase.
    case sshPassphraseRequired
    /// The passphrase does not open the SSH key.
    case sshWrongPassphrase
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
    /// Another device removed this one and ordered it wiped; the vault is gone from this device.
    case deviceRemoved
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
    case importTooLarge
    case importUnrecognized
    case importMalformed
    /// A Bitwarden export Keylet can't read: password-protected, or locked to the Bitwarden account.
    case importEncryptedBitwarden(passwordProtected: Bool)
    /// The `.keylet` archive needs the password it was exported with, and none was given.
    case archivePasswordRequired
    /// The archive password is wrong or the file is damaged. Never an unlock failure: it must not feed the back-off.
    case archiveWrongPassword
    case weakExportPassword
    case fileExists
    /// Adding a device over the network didn't work; the text is a sentence for people.
    case pairing(String)
    /// The core refused an upgrade step; the text is a sentence for people.
    case refused(String)
    /// The vault being restored held a wipe order, so it was erased. This says nothing about the
    /// vault in use: it is deliberately not `deviceRemoved`.
    case previousVaultErased
    /// As `previousVaultErased`, but the vault that was in use could not be moved back into place: it is
    /// whole, in the kept slot, and no vault is in use.
    case previousVaultErasedOtherKept
    /// No kept vault has that id.
    case previousVaultNotFound
    /// The kept vault is the one this device already uses.
    case previousVaultInUse
    /// A restore stopped before the two vaults changed places.
    case restoreFailed
    /// A restore stopped after the two vaults changed places and they could not be changed back:
    /// the restored vault is in place, locked, and the other one is kept.
    case restoreLeftInPlace

    public var errorDescription: String? {
        switch self {
        case .wrongPassword: "That password didn't unlock this vault."
        case .tooManyAttempts(let ms): Self.tooManyMessage(retryAfterMs: ms)
        case .locked: "The vault is locked. Unlock it to continue."
        case .notFound: "That item couldn't be found. It may have been deleted."
        case .corrupt: "This vault's data looks damaged and can't be read."
        case .invalidInput(let message): message.isEmpty ? "Something you entered isn't valid." : "Something you entered isn't valid: \(message)."
        case .invalidItem(let message): message.isEmpty ? "That item isn't valid." : "That item isn't valid: \(message)."
        case .wrongItemKind: "That item is of another kind."
        case .tooManyCollections: "A vault can hold up to 500 collections."
        case .tooManyMemberships: "An item can be in up to 100 collections."
        case .sshPassphraseRequired: "This SSH key is protected by a passphrase. Enter it to import the key."
        case .sshWrongPassphrase: "That passphrase doesn't open this SSH key."
        case .storage: "Keylet couldn't read or write the vault file."
        case .internalFailure: "Something went wrong inside Keylet. Please try again."
        case .noVault: "There's no vault on this device yet."
        case .vaultAlreadyExists: "A vault already exists on this device."
        case .wrongRecoveryKey: "That Recovery Kit doesn't match this vault."
        case .invalidRecoveryKey: "Check the Recovery Kit — a character looks wrong."
        case .noRecovery: "This vault has no Recovery Kit yet."
        case .noPendingRecovery: "That new Recovery Kit was never saved. Your current kit still works. Please start again."
        case .passwordRequired: "Enter your master password to make a new Recovery Kit."
        case .network: "Keylet couldn't reach the sync server."
        case .syncFailed: "Syncing didn't complete. Please try again."
        case .passkeyNotAllowed: "This site isn't allowed to use that passkey."
        case .passkeyUnsupported: "Keylet can't make a passkey of the kind this site asks for."
        case .passkeyUserVerificationRequired: "This site needs you to verify it's you first."
        case .passkeyExcluded: "A passkey for this account already exists."
        case .passkeyOccupied: "That login already has a passkey for another account."
        case .importTooLarge: "That file is too big to import. The limit is 64 MB."
        case .importUnrecognized: "Keylet doesn't recognize this file. Export a CSV or JSON file from your other password manager and choose that."
        case .importMalformed: "This file looks damaged, so nothing was imported."
        case .importEncryptedBitwarden(let protected):
            protected
                ? "This Bitwarden export is password-protected, which Keylet can't read yet. In Bitwarden, export again as JSON without encryption."
                : "This Bitwarden export is locked to your Bitwarden account. In Bitwarden, export again as JSON without encryption."
        case .archivePasswordRequired: "Enter the password this file was exported with."
        case .archiveWrongPassword: "That password doesn't open this file, or the file is damaged."
        case .weakExportPassword: "Choose a stronger export password: at least 10 characters that are hard to guess."
        case .fileExists: "A file with that name already exists."
        case .pairing(let message): message
        case .refused(let message): message
        case .deviceRemoved: "This device was removed from the vault, and its copy was erased."
        case .readOnly: "This device can't make changes to this vault because its device keys are missing or don't match. You can still view and copy items."
        case .previousVaultErased: "Another device had removed this one from that earlier vault, so it has been erased. Your current vault is still here."
        case .previousVaultErasedOtherKept: "Another device had removed this one from that earlier vault, so it has been erased. The vault you were using is still on this device, but Keylet couldn't put it back in place. Don't delete the app. To get it back, close and reopen Keylet, create a new vault, then go to Devices and choose “Restore a previous vault”."
        case .previousVaultNotFound: "That earlier vault couldn't be found."
        case .previousVaultInUse: "This device already uses that vault, so there's nothing to restore."
        case .restoreFailed: "Keylet couldn't restore that vault. Both vaults are still on this device."
        case .restoreLeftInPlace: "Restoring didn't finish. The restored vault is in place and locked, and the vault you were using is kept in the list of earlier vaults."
        }
    }

    private static func tooManyMessage(retryAfterMs ms: UInt64) -> String {
        let s = max(1, (ms + 999) / 1000)
        return "Too many wrong passwords. Try again in \(s) \(s == 1 ? "second" : "seconds")."
    }

    init(_ error: any Error) {
        if let e = error as? VaultError {
            self = e
        } else if let e = error as? KeyletError {
            switch e {
            case .WrongPassword: self = .wrongPassword
            case .TooManyAttempts(let ms): self = .tooManyAttempts(retryAfterMs: ms)
            case .Locked: self = .locked
            case .NotFound: self = .notFound
            case .Corrupt: self = .corrupt
            case .InvalidInput(let message): self = .invalidInput(message)
            case .InvalidItem(let message): self = .invalidItem(message)
            case .WrongItemKind: self = .wrongItemKind
            case .TooManyCollections: self = .tooManyCollections
            case .TooManyMemberships: self = .tooManyMemberships
            case .SshPassphraseRequired: self = .sshPassphraseRequired
            case .SshWrongPassphrase: self = .sshWrongPassphrase
            case .Io(let message): self = .storage(message)
            case .Internal(let message): self = .internalFailure(message)
            case .WrongRecoveryKey: self = .wrongRecoveryKey
            case .InvalidRecoveryKey: self = .invalidRecoveryKey
            case .NoRecovery: self = .noRecovery
            case .NoPendingRecovery: self = .noPendingRecovery
            case .PasswordRequired: self = .passwordRequired
            case .ReadOnly: self = .readOnly
            case .DeviceRemoved: self = .deviceRemoved
            case .PasskeyNotAllowed: self = .passkeyNotAllowed
            case .PasskeyUnsupported: self = .passkeyUnsupported
            case .PasskeyUserVerificationRequired: self = .passkeyUserVerificationRequired
            case .PasskeyExcluded: self = .passkeyExcluded
            case .PasskeyOccupied: self = .passkeyOccupied
            case .ImportTooLarge: self = .importTooLarge
            case .ImportUnrecognized: self = .importUnrecognized
            case .ImportMalformed: self = .importMalformed
            case .ImportEncryptedBitwarden(let p): self = .importEncryptedBitwarden(passwordProtected: p)
            case .ArchivePasswordRequired: self = .archivePasswordRequired
            case .ArchiveWrongPassword: self = .archiveWrongPassword
            case .WeakExportPassword: self = .weakExportPassword
            case .FileExists: self = .fileExists
            case .ExtChannel: self = .internalFailure("extension channel")
            }
        } else {
            self = .internalFailure(String(describing: type(of: error)))
        }
    }
}
