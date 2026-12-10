import Foundation
@_exported import KeyletCore

/// The fixed sets of icon and colour keys a collection may use (ADR 0011 §5.1). The keys are what is stored and
/// synced; each platform maps them to its own symbols and tokens, and an unknown key shows the default.
public enum CollectionStyle {
    public struct Icon: Equatable, Sendable {
        public let key: String
        /// The SF Symbol on Apple platforms.
        public let symbol: String
        public let label: String
    }

    public struct Hue: Equatable, Sendable {
        public let key: String
        public let label: String
    }

    public static let defaultIcon = "folder"
    public static let defaultColor = "graphite"

    public static let icons: [Icon] = [
        Icon(key: "folder", symbol: "folder", label: "Folder"),
        Icon(key: "briefcase", symbol: "briefcase", label: "Briefcase"),
        Icon(key: "house", symbol: "house", label: "House"),
        Icon(key: "creditcard", symbol: "creditcard", label: "Card"),
        Icon(key: "key", symbol: "key", label: "Key"),
        Icon(key: "person", symbol: "person", label: "Person"),
        Icon(key: "heart", symbol: "heart", label: "Heart"),
        Icon(key: "star", symbol: "star", label: "Star"),
        Icon(key: "cart", symbol: "cart", label: "Shopping"),
        Icon(key: "airplane", symbol: "airplane", label: "Travel"),
        Icon(key: "book", symbol: "book.closed", label: "Book"),
        Icon(key: "banknote", symbol: "banknote", label: "Money"),
        Icon(key: "laptop", symbol: "laptopcomputer", label: "Computer"),
        Icon(key: "gamecontroller", symbol: "gamecontroller", label: "Games"),
        Icon(key: "gift", symbol: "gift", label: "Gift"),
        Icon(key: "wrench", symbol: "wrench.and.screwdriver", label: "Tools"),
    ]

    public static let colors: [Hue] = [
        Hue(key: "graphite", label: "Graphite"),
        Hue(key: "red", label: "Red"),
        Hue(key: "orange", label: "Orange"),
        Hue(key: "yellow", label: "Yellow"),
        Hue(key: "green", label: "Green"),
        Hue(key: "teal", label: "Teal"),
        Hue(key: "blue", label: "Blue"),
        Hue(key: "indigo", label: "Indigo"),
        Hue(key: "purple", label: "Purple"),
    ]

    /// The icon for a stored key; an unknown or empty key is the folder.
    public static func icon(for key: String) -> Icon {
        icons.first { $0.key == key } ?? icons[0]
    }

    /// The colour key to show for a stored key; unknown or empty is graphite.
    public static func colorKey(for key: String) -> String {
        colors.contains { $0.key == key } ? key : defaultColor
    }

    public static func colorLabel(for key: String) -> String {
        colors.first { $0.key == colorKey(for: key) }?.label ?? "Graphite"
    }
}

extension CollectionRecord {
    public var isTrashed: Bool { trashedMs != nil }
}

/// A collection name as the form checks it: 1 to 64 characters, not only spaces.
public enum CollectionName {
    public static let maxLength = 64

    public static func trimmed(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

    public static func isValid(_ s: String) -> Bool {
        let t = trimmed(s)
        return !t.isEmpty && t.count <= maxLength
    }
}

/// Where an item or a selection stands with one collection.
public enum MembershipState: Equatable, Sendable {
    case none, some, all
}

/// The arithmetic behind "Add to…" and the chips in an item's detail, apart from any view.
public enum CollectionMembership {
    /// Whether none, some or all of `items` are in `collectionID`.
    public static func state(of collectionID: String, in items: [ItemSummary]) -> MembershipState {
        guard !items.isEmpty else { return .none }
        let n = items.reduce(0) { $0 + ($1.collections.contains(collectionID) ? 1 : 0) }
        return n == 0 ? .none : (n == items.count ? .all : .some)
    }

    /// What clicking a collection in "Add to…" does: a collection every selected item is in is removed from all of
    /// them; anything else (none or some) adds the rest. Returns the `add` and `remove` lists for `setCollections`.
    public static func toggle(_ collectionID: String, for items: [ItemSummary]) -> (add: [String], remove: [String]) {
        state(of: collectionID, in: items) == .all ? ([], [collectionID]) : ([collectionID], [])
    }
}

/// Sidebar order arithmetic for `moveCollection(id:after:)`.
public enum CollectionOrder {
    /// The id the moved collection goes after (nil: the top) so that it lands where `target` is now. `ordered` is
    /// the sidebar order of the live collections. Returns nil as "no move" through `Move.none`.
    public enum Move: Equatable, Sendable {
        case none
        case after(String?)
    }

    public static func move(_ id: String, onto target: String, in ordered: [String]) -> Move {
        guard id != target, let from = ordered.firstIndex(of: id), let to = ordered.firstIndex(of: target) else { return .none }
        if from < to { return .after(target) }
        return .after(to == 0 ? nil : ordered[to - 1])
    }

    /// One step up (`-1`) or down (`+1`); `.none` at the ends.
    public static func step(_ id: String, by delta: Int, in ordered: [String]) -> Move {
        guard let from = ordered.firstIndex(of: id) else { return .none }
        let to = from + delta
        guard ordered.indices.contains(to) else { return .none }
        return move(id, onto: ordered[to], in: ordered)
    }
}
