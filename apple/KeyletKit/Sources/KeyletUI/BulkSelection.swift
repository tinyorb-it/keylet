import Foundation

/// The multi-select mode of the vault list (#29). Clicking a row's icon turns it on and checks that row; the icon of
/// every row then toggles it. Pure value type: the list passes its current display order where a range or "all" needs it.
nonisolated public struct BulkSelection: Equatable, Sendable {
    /// Whether the checkbox mode is on. It stays on with nothing checked until "Done" or Esc.
    public private(set) var isActive = false
    public private(set) var ids: Set<String> = []
    /// The row a Shift-click range starts from: the one checked last by a plain click.
    public private(set) var anchor: String?

    public init() {}

    public var count: Int { ids.count }
    public func contains(_ id: String) -> Bool { ids.contains(id) }

    /// A click on a row's icon: turns the mode on (checking that row) or flips that row.
    public mutating func toggle(_ id: String) {
        isActive = true
        if ids.remove(id) == nil { ids.insert(id) }
        anchor = id
    }

    /// Shift-click on an icon: checks every row from the anchor to `id` in `order`. Without an anchor (or one that
    /// is no longer listed) it behaves like a plain click.
    public mutating func extend(to id: String, in order: [String]) {
        guard isActive, let anchor, let a = order.firstIndex(of: anchor), let b = order.firstIndex(of: id) else {
            return toggle(id)
        }
        ids.formUnion(order[min(a, b)...max(a, b)])
    }

    /// ⌘A while the mode is on.
    public mutating func selectAll(_ order: [String]) {
        guard isActive else { return }
        ids = Set(order)
        if anchor == nil { anchor = order.first }
    }

    /// Done, Esc, a section change or the end of the action.
    public mutating func exit() { self = BulkSelection() }

    /// Drops checked rows that are no longer listed (trashed, deleted by a sync, filtered out by a search).
    public mutating func prune(keeping order: [String]) {
        guard isActive else { return }
        let live = Set(order)
        ids.formIntersection(live)
        if let anchor, !live.contains(anchor) { self.anchor = nil }
    }
}
