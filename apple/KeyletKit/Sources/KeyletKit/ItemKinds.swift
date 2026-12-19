import Foundation
@_exported import KeyletCore

// What the apps know about the five kinds of item (ADR 0011): names, symbols, the sidebar's type filters and
// the one line under a row's title. Pure values, so every platform and every test agrees on them.

extension ItemKind {
    /// Singular, as in "New secure note" and the detail header.
    public var singular: String {
        switch self {
        case .login: "Login"
        case .note: "Secure note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH key"
        }
    }

    /// Plural, as in the sidebar.
    public var plural: String {
        switch self {
        case .login: "Logins"
        case .note: "Secure notes"
        case .card: "Cards"
        case .identity: "Identities"
        case .sshKey: "SSH keys"
        }
    }

    /// The SF Symbol of the kind. A login's own icon in lists is its site's, with the letter tile as the fallback.
    public var symbolName: String {
        switch self {
        case .login: "key"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.crop.rectangle"
        case .sshKey: "terminal"
        }
    }

    /// Every kind, in the order the "+" menu offers them.
    public static let creatable: [ItemKind] = [.login, .note, .card, .identity, .sshKey]
}

/// A sidebar entry that narrows the list by kind.
public enum ItemFilter: String, CaseIterable, Sendable, Identifiable, Hashable {
    case all, logins, notes, cards, identities, sshKeys

    public var id: String { rawValue }

    /// The kind this filter keeps, or nil for All Items.
    public var kind: ItemKind? {
        switch self {
        case .all: nil
        case .logins: .login
        case .notes: .note
        case .cards: .card
        case .identities: .identity
        case .sshKeys: .sshKey
        }
    }

    public init(_ kind: ItemKind) {
        switch kind {
        case .login: self = .logins
        case .note: self = .notes
        case .card: self = .cards
        case .identity: self = .identities
        case .sshKey: self = .sshKeys
        }
    }

    public var title: String { kind?.plural ?? "All Items" }

    public var symbolName: String { kind?.symbolName ?? "tray.full" }

    public func matches(_ item: ItemSummary) -> Bool { kind.map { $0 == item.kind } ?? true }

    public func apply(to items: [ItemSummary]) -> [ItemSummary] { kind == nil ? items : items.filter(matches) }

    public func count(in items: [ItemSummary]) -> Int { kind == nil ? items.count : items.reduce(0) { $0 + (matches($1) ? 1 : 0) } }

    /// What the list says when this filter shows nothing (and nothing was searched).
    public var emptyTitle: String {
        switch self {
        case .all: "No items yet"
        case .logins: "No logins yet"
        case .notes: "No secure notes yet"
        case .cards: "No cards yet"
        case .identities: "No identities yet"
        case .sshKeys: "No SSH keys yet"
        }
    }

    public var emptyHint: String { "Add one with the + button." }
}

extension ItemSummary {
    /// The line under the title: the core's own per-kind line ("Visa •••• 4242", an identity's name, "ED25519 ·
    /// SHA256:…"), else a login's username. Never a secret.
    public var rowSubtitle: String { subtitle.isEmpty ? username : subtitle }
}

/// Which items a section of the window lists. The window and the tests share this.
public enum ListScope: Equatable, Hashable, Sendable {
    case filter(ItemFilter)
    /// Logins that have a one-time code.
    case codes
    /// The items of one collection (its id), of every kind.
    case collection(String)
    case trash

    /// The items to list for this scope from the live and trashed lists; `hits` (search results, live ones only)
    /// replaces the live list when a search is on, so a search stays inside the scope.
    public func items(live: [ItemSummary], trashed: [ItemSummary], hits: [ItemSummary]? = nil) -> [ItemSummary] {
        let pool = hits ?? live
        switch self {
        case .filter(let f): return f.apply(to: pool)
        case .codes: return pool.filter { $0.kind == .login && $0.hasTotp && !$0.trashed }
        case .collection(let id): return pool.filter { $0.collections.contains(id) }
        case .trash: return trashed
        }
    }
}
