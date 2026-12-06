import Foundation
@_exported import KeyletCore

/// A parsed import file waiting for the person to confirm. The decrypted entries live inside the core
/// handle; `discard()` zeroizes them.
public struct ImportPreview: Sendable, Identifiable {
    public let id = UUID()
    public let format: ImportFormat
    public let loginCount: UInt32
    public let passkeyCount: UInt32
    public let skipped: ImportSkipped
    // PendingImport is declared Sendable by the generated bindings and is only touched through the
    // thread-safe FFI (the actor or `discard()`).
    public let pending: PendingImport

    init(_ pending: PendingImport) {
        self.pending = pending
        format = pending.format()
        loginCount = pending.loginCount()
        passkeyCount = pending.passkeyCount()
        skipped = pending.skipped()
    }

    /// Zeroizes the parsed entries. Safe to call more than once.
    public func discard() { pending.discard() }
}

extension ImportFormat {
    public var displayName: String {
        switch self {
        case .bitwardenJson: "Bitwarden (JSON)"
        case .bitwardenCsv: "Bitwarden (CSV)"
        case .chromeCsv: "Chrome, Edge or Brave (CSV)"
        case .firefoxCsv: "Firefox (CSV)"
        case .appleCsv: "Apple Passwords (CSV)"
        case .keyletArchive: "Keylet archive"
        case .bitwardenJsonProtected: "Bitwarden (password-protected JSON)"
        }
    }
}

extension ExportFormat {
    public var fileExtension: String {
        switch self {
        case .keyletArchive: "keylet"
        case .bitwardenJson: "json"
        case .csv: "csv"
        }
    }

    /// Only the archive is encrypted; the other formats are plain text.
    public var isEncrypted: Bool { self == .keyletArchive }
}

/// Plain sentences for what an import left out.
public enum ImportSkipNotes {
    public static func lines(_ s: ImportSkipped) -> [String] {
        var out: [String] = []
        func n(_ c: UInt32, _ one: String, _ many: String) -> String { c == 1 ? one : "\(c) \(many)" }
        if s.notes > 0 {
            out.append("\(n(s.notes, "1 secure note", "secure notes")) \(s.notes == 1 ? "wasn't" : "weren't") imported. Keylet can't import notes from this kind of file.")
        }
        if s.cards > 0 {
            out.append("\(n(s.cards, "1 card", "cards")) \(s.cards == 1 ? "wasn't" : "weren't") imported. Keylet can't import cards from this kind of file.")
        }
        if s.identities > 0 {
            out.append("\(n(s.identities, "1 identity", "identities")) \(s.identities == 1 ? "wasn't" : "weren't") imported. Keylet can't import identities from this kind of file.")
        }
        if s.sshKeys > 0 {
            out.append("\(n(s.sshKeys, "1 SSH key", "SSH keys")) \(s.sshKeys == 1 ? "wasn't" : "weren't") imported. Keylet can't import SSH keys from this kind of file.")
        }
        if s.otherTypes > 0 {
            out.append("\(n(s.otherTypes, "1 other item", "other items")) of a kind Keylet doesn't know \(s.otherTypes == 1 ? "wasn't" : "weren't") imported.")
        }
        if s.empty > 0 {
            out.append("\(n(s.empty, "1 empty entry", "empty entries")) \(s.empty == 1 ? "was" : "were") skipped.")
        }
        if s.tooLarge > 0 {
            out.append("\(n(s.tooLarge, "1 entry", "entries")) \(s.tooLarge == 1 ? "was" : "were") too large to import.")
        }
        if s.passkeysUnsupported > 0 {
            out.append(s.passkeysUnsupported == 1
                ? "1 passkey couldn't be imported because its key wasn't usable. Its login was still imported."
                : "\(s.passkeysUnsupported) passkeys couldn't be imported because their keys weren't usable. Their logins were still imported.")
        }
        if s.invalid > 0 {
            out.append("\(n(s.invalid, "1 item", "items")) \(s.invalid == 1 ? "wasn't" : "weren't") imported because \(s.invalid == 1 ? "its" : "their") details weren't usable (for example a card number or an SSH key).")
        }
        if s.fieldsDropped > 0 {
            out.append(s.fieldsDropped == 1
                ? "1 value, such as a card expiry date, couldn't be read and was left empty."
                : "\(s.fieldsDropped) values, such as card expiry dates, couldn't be read and were left empty.")
        }
        return out
    }
}
