import Foundation

/// How often and how recently each login was used (ADR 0006 §8): filled, copied, or its passkey signed in.
///
/// Kept in `UserDefaults` as item id to `{lastUsedMs, count}` (key `keylet.itemUsage`). No titles, usernames
/// or URLs are stored, only the opaque item id. With no `defaults` the store lives in memory (tests, previews).
/// Thread-safe: the bridge (an actor) and the app model (main actor) share one instance.
public final class ItemUsageStore: @unchecked Sendable {
    public struct Entry: Codable, Equatable, Sendable {
        public var lastUsedMs: Int64
        public var count: Int
    }

    private static let key = "keylet.itemUsage"
    /// Counts stop growing here, so one old favourite cannot outrank everything forever.
    static let countCap = 200
    /// Entries unused for this long are dropped on write.
    static let maxAge: TimeInterval = 365 * 24 * 3600

    private let defaults: UserDefaults?
    private let lock = NSLock()
    private var memory: [String: Entry] = [:]

    public init(defaults: UserDefaults? = nil) {
        self.defaults = defaults
        if let defaults, let data = defaults.data(forKey: Self.key),
            let decoded = try? JSONDecoder().decode([String: Entry].self, from: data)
        {
            memory = decoded
        }
    }

    /// Notes one use of `id` at `date`.
    public func record(_ id: String, at date: Date = Date()) {
        lock.withLock {
            var e = memory[id] ?? Entry(lastUsedMs: 0, count: 0)
            e.count = min(Self.countCap, e.count + 1)
            e.lastUsedMs = max(e.lastUsedMs, Int64(date.timeIntervalSince1970 * 1000))
            memory[id] = e
            let cutoff = Int64((date.timeIntervalSince1970 - Self.maxAge) * 1000)
            memory = memory.filter { $0.value.lastUsedMs >= cutoff }
            persist()
        }
    }

    public func entry(_ id: String) -> Entry? { lock.withLock { memory[id] } }

    public var all: [String: Entry] { lock.withLock { memory } }

    /// Forgets ids that are no longer in the vault.
    public func prune(keeping ids: Set<String>) {
        lock.withLock {
            let kept = memory.filter { ids.contains($0.key) }
            guard kept.count != memory.count else { return }
            memory = kept
            persist()
        }
    }

    /// Half-life of the recency weight.
    public static let halfLife: TimeInterval = 14 * 24 * 3600

    /// Frecency: the use count times `0.5^(age / halfLife)`, age counted from the last use. So an item used
    /// ten times a month ago ranks like one used five times now, and an item never used scores 0.
    /// Simple on purpose: it needs only the two stored numbers.
    public static func frecency(_ e: Entry?, now: Date) -> Double {
        guard let e else { return 0 }
        let age = max(0, now.timeIntervalSince1970 - Double(e.lastUsedMs) / 1000)
        return Double(e.count) * pow(0.5, age / halfLife)
    }

    public func frecency(_ id: String, now: Date = Date()) -> Double {
        Self.frecency(entry(id), now: now)
    }

    private func persist() {
        guard let defaults else { return }
        if let data = try? JSONEncoder().encode(memory) { defaults.set(data, forKey: Self.key) }
    }
}
