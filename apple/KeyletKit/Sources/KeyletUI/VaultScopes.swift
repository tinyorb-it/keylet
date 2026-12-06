import SwiftUI
import KeyletKit

/// What the vault window's sidebar offers, and what each entry is called.
enum VaultScopes {
    /// The fixed entries at the top of the sidebar: every kind, then the Codes view.
    static let library: [ListScope] = ItemFilter.allCases.map { .filter($0) } + [.codes]

    /// The entries the View menu lists with their shortcuts, in order.
    static let menu: [ListScope] = library + [.trash]
}

extension ListScope {
    /// The sidebar's name for the entry. A collection's name comes from the model.
    func title(in model: AppModel) -> String {
        switch self {
        case .filter(let f): f.title
        case .codes: "Codes"
        case .collection(let id): model.collection(id: id)?.name ?? "Collection"
        case .trash: "Trash"
        }
    }

    var symbolName: String {
        switch self {
        case .filter(let f): f.symbolName
        case .codes: "clock"
        case .collection: "folder"
        case .trash: "trash"
        }
    }

    /// How many items the sidebar shows next to the entry.
    func count(in model: AppModel) -> Int {
        switch self {
        case .collection(let id): Int(model.collection(id: id)?.itemCount ?? 0)
        case .trash: model.trashedItems.count + model.trashedCollections.count
        default: items(live: model.items, trashed: model.trashedItems).count
        }
    }

    /// Whether the list of this scope can be put in checkbox mode (bulk actions): live items only.
    var allowsBulk: Bool {
        switch self {
        case .filter, .collection: true
        case .codes, .trash: false
        }
    }
}

#if os(macOS)
public extension FocusedValues {
    /// The vault window's scope, so the View menu can switch it (⌘1 onward).
    @Entry var vaultScope: Binding<ListScope>?
}

public extension ListScope {
    /// The name the View menu gives a fixed entry (a collection never appears there).
    var menuTitle: String {
        switch self {
        case .filter(let f): f.title
        case .codes: "Codes"
        case .collection: "Collection"
        case .trash: "Trash"
        }
    }

    /// The scopes the View menu lists with ⌘1 onward.
    static var menuScopes: [ListScope] { VaultScopes.menu }
}
#endif
