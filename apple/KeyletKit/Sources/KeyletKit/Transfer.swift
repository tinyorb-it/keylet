import Foundation
@_exported import KeyletCore

/// A parsed import file waiting for the person to confirm. The decrypted entries live inside the core
/// handle; `discard()` zeroizes them.
public struct ImportPreview: Sendable, Identifiable {
    public let id = UUID()
    public let format: ImportFormat
    public let loginCount: UInt32
    public let passkeyCount: UInt32
    public let noteCount: UInt32
    public let cardCount: UInt32
    public let identityCount: UInt32
    public let sshKeyCount: UInt32
    /// Folders and collections in the file, which become collections here.
    public let collectionCount: UInt32
    public let skipped: ImportSkipped
    // PendingImport is declared Sendable by the generated bindings and is only touched through the
    // thread-safe FFI (the actor or `discard()`).
    public let pending: PendingImport

    init(_ pending: PendingImport) {
        self.pending = pending
        format = pending.format()
        loginCount = pending.loginCount()
        passkeyCount = pending.passkeyCount()
        noteCount = pending.noteCount()
        cardCount = pending.cardCount()
        identityCount = pending.identityCount()
        sshKeyCount = pending.sshKeyCount()
        collectionCount = pending.collectionCount()
        skipped = pending.skipped()
    }

    /// What the file holds, by kind (a snapshot taken when the file was read).
    public var counts: TransferCounts {
        TransferCounts(
            logins: Int(loginCount), passkeys: Int(passkeyCount), notes: Int(noteCount), cards: Int(cardCount),
            identities: Int(identityCount), sshKeys: Int(sshKeyCount), collections: Int(collectionCount))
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

/// How many of each kind a file holds or a transfer moved, and the plain sentences that say so.
public struct TransferCounts: Equatable, Sendable {
    public var logins = 0
    /// Passkeys among the logins.
    public var passkeys = 0
    public var notes = 0
    public var cards = 0
    public var identities = 0
    public var sshKeys = 0
    public var collections = 0

    public init(logins: Int = 0, passkeys: Int = 0, notes: Int = 0, cards: Int = 0, identities: Int = 0,
                sshKeys: Int = 0, collections: Int = 0) {
        self.logins = logins; self.passkeys = passkeys; self.notes = notes; self.cards = cards
        self.identities = identities; self.sshKeys = sshKeys; self.collections = collections
    }

    /// Items of every kind (collections are not items).
    public var items: Int { logins + notes + cards + identities + sshKeys }
    /// Items that are not logins.
    public var otherItems: Int { notes + cards + identities + sshKeys }

    /// "12 logins, 3 secure notes, 2 cards, 1 identity, 1 SSH key and 4 collections"; "nothing" when empty. A passkey
    /// count follows the logins: "12 logins (2 with a passkey)".
    public var sentence: String {
        var parts: [String] = []
        func add(_ n: Int, _ one: String, _ many: String) { if n > 0 { parts.append(n == 1 ? "1 \(one)" : "\(n) \(many)") } }
        if logins > 0 {
            var text = logins == 1 ? "1 login" : "\(logins) logins"
            if passkeys > 0 { text += passkeys == 1 ? " (1 with a passkey)" : " (\(passkeys) with a passkey)" }
            parts.append(text)
        }
        add(notes, "secure note", "secure notes")
        add(cards, "card", "cards")
        add(identities, "identity", "identities")
        add(sshKeys, "SSH key", "SSH keys")
        add(collections, "collection", "collections")
        return Self.list(parts)
    }

    static func list(_ parts: [String]) -> String {
        switch parts.count {
        case 0: "nothing"
        case 1: parts[0]
        default: parts.dropLast().joined(separator: ", ") + " and " + parts[parts.count - 1]
        }
    }
}

/// Plain sentences for what an import added and what an export wrote or left out.
public enum TransferSentences {
    /// "Added 12 logins, 3 secure notes and 4 collections." Uses the file's per-kind counts when every entry was added;
    /// otherwise says how many items came in without guessing which kinds.
    public static func added(_ result: ImportResult, file: TransferCounts) -> String {
        let logins = Int(result.added), others = Int(result.otherItemsAdded), colls = Int(result.collectionsAdded)
        var counts = TransferCounts(logins: logins, collections: colls)
        if others == file.otherItems {
            counts.notes = file.notes; counts.cards = file.cards; counts.identities = file.identities; counts.sshKeys = file.sshKeys
        } else if others > 0 {
            // Some entries were refused: the per-kind split is not known, so the total stands for them.
            return "Added \(counts.sentence == "nothing" ? "" : counts.sentence + " and ")\(others == 1 ? "1 other item" : "\(others) other items")."
        }
        return counts.items == 0 && colls == 0 ? "Nothing new was added." : "Added \(counts.sentence)."
    }

    /// Lines for what an import didn't bring in: duplicates, refused entries, unnamed collections.
    public static func addedNotes(_ r: ImportResult) -> [String] {
        var out: [String] = []
        if r.duplicatesSkipped > 0 {
            out.append(r.duplicatesSkipped == 1
                ? "1 login was already in your vault, so it wasn't added again."
                : "\(r.duplicatesSkipped) logins were already in your vault, so they weren't added again.")
        }
        if r.invalidSkipped > 0 {
            out.append(r.invalidSkipped == 1
                ? "1 item broke a rule of its kind (a note that is too long, for example), so it wasn't added."
                : "\(r.invalidSkipped) items broke a rule of their kind (a note that is too long, for example), so they weren't added.")
        }
        if r.collectionsSkipped > 0 {
            out.append(r.collectionsSkipped == 1
                ? "1 collection wasn't created (a vault holds 500), so its items came in without it."
                : "\(r.collectionsSkipped) collections weren't created (a vault holds 500), so their items came in without them.")
        }
        return out
    }

    /// What an export wrote: "Exported 12 logins (2 with a passkey), 3 secure notes and 4 collections."
    public static func exported(_ s: ExportSummary) -> String {
        let counts = TransferCounts(
            logins: Int(s.logins), passkeys: Int(s.passkeys), notes: Int(s.notes), cards: Int(s.cards),
            identities: Int(s.identities), sshKeys: Int(s.sshKeys), collections: Int(s.collections))
        return counts.items == 0 && counts.collections == 0 ? "Exported nothing." : "Exported \(counts.sentence)."
    }

    /// One plain sentence for everything the format left out, or nil when it left nothing out:
    /// "Left out: 2 items this format can't hold, 3 collection memberships (Bitwarden keeps one folder per item) and
    /// 1 passkey." Trashed items are mentioned only when there were some.
    public static func leftOut(_ s: ExportSummary, format: ExportFormat) -> String? {
        var parts: [String] = []
        func add(_ n: UInt32, _ one: String, _ many: String) { if n > 0 { parts.append(n == 1 ? "1 \(one)" : "\(n) \(many)") } }
        add(s.itemsLeftOut, "item the format can't hold (cards, identities and SSH keys don't fit in CSV)",
            "items the format can't hold (cards, identities and SSH keys don't fit in CSV)")
        add(s.membershipsLeftOut, "collection membership (Bitwarden keeps one folder per item)",
            "collection memberships (Bitwarden keeps one folder per item)")
        add(s.passkeysLeftOut, "passkey (CSV can't hold passkeys)", "passkeys (CSV can't hold passkeys)")
        add(s.unknownFieldsLeftOut, "item with fields this version of Keylet doesn't know",
            "items with fields this version of Keylet doesn't know")
        add(s.trashedLeftOut, "item or collection in the Trash", "items and collections in the Trash")
        guard !parts.isEmpty else { return nil }
        return "Left out: " + TransferCounts.list(parts) + "."
    }
}
