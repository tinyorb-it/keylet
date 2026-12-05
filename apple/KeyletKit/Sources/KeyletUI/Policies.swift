import Foundation
import KeyletKit

/// Master-password policy from CRYPTO.md §5.1: at least 10 characters and a zxcvbn score of 3 or more.
nonisolated public struct MasterPasswordCheck: Equatable, Sendable {
    public static let minimumLength = 10
    public static let minimumScore: UInt8 = 3

    public let length: Int
    public let score: UInt8
    public let crackTime: String
    public let matchesConfirmation: Bool
    public let confirmationLength: Int

    public var isLongEnough: Bool { length >= Self.minimumLength }
    public var isStrongEnough: Bool { score >= Self.minimumScore }
    public var isAcceptable: Bool { isLongEnough && isStrongEnough && matchesConfirmation }

    public init(password: String, confirmation: String) {
        let strength = password.isEmpty ? nil : Generator.strength(of: password)
        length = password.count
        score = strength?.score ?? 0
        crackTime = strength?.crackTime ?? ""
        matchesConfirmation = password == confirmation
        confirmationLength = confirmation.count
    }

    /// Whether to say the two passwords differ: not while the confirmation is still shorter than the password
    /// (it is probably unfinished), so typing never warns after the first character.
    public var showsMismatch: Bool {
        confirmationLength > 0 && confirmationLength >= length && !matchesConfirmation
    }

    /// The first thing that blocks creation, in plain words; `nil` when the password is fine.
    public func blockingMessage(confirming: Bool) -> String? {
        if !isLongEnough { return "Use at least \(Self.minimumLength) characters." }
        if !isStrongEnough { return "That one is easy to guess. Try a few unrelated words, or tap Suggest." }
        if confirming && !matchesConfirmation { return "The two passwords don't match." }
        return nil
    }
}

/// Exponential back-off after repeated wrong master passwords (CRYPTO.md §5.1).
nonisolated public struct UnlockBackoff: Equatable, Sendable {
    public static let freeAttempts = 4
    public static let baseDelay: TimeInterval = 5
    public static let maxDelay: TimeInterval = 15 * 60

    public private(set) var failures = 0
    public private(set) var lockedUntil: Date?

    public init() {}

    /// Delay applied after the n-th consecutive failure (0 for the first four, then 5 s, 10 s, 20 s ... capped).
    public static func delay(afterFailure n: Int) -> TimeInterval {
        guard n > freeAttempts else { return 0 }
        return min(maxDelay, baseDelay * pow(2, Double(n - freeAttempts - 1)))
    }

    public func remaining(at now: Date) -> TimeInterval {
        guard let lockedUntil else { return 0 }
        return max(0, lockedUntil.timeIntervalSince(now))
    }

    public mutating func recordFailure(at now: Date) {
        failures += 1
        let d = Self.delay(afterFailure: failures)
        lockedUntil = d > 0 ? now.addingTimeInterval(d) : nil
    }

    /// The core refused an attempt for `retryAfter`: keep the lock-out at least that long. Never shortens it.
    public mutating func recordThrottle(retryAfter: TimeInterval, at now: Date) {
        let until = now.addingTimeInterval(retryAfter)
        if let lockedUntil, lockedUntil >= until { return }
        lockedUntil = until
    }

    public mutating func recordSuccess() {
        failures = 0
        lockedUntil = nil
    }
}

/// Which item the Pocket leads with: the last one copied, else the first favourite, else the first item.
nonisolated public enum HeroSelection {
    public enum Reason: Equatable, Sendable { case recent, favourite, first }

    /// `items` must already be in display order and exclude trashed items.
    public static func pick(from items: [ItemSummary], lastUsedID: String?) -> (item: ItemSummary, reason: Reason)? {
        if let lastUsedID, let hit = items.first(where: { $0.id == lastUsedID }) { return (hit, .recent) }
        if let fav = items.first(where: \.favorite) { return (fav, .favourite) }
        if let first = items.first { return (first, .first) }
        return nil
    }

    /// Favourites first, then by title.
    public static func displayOrder(_ items: [ItemSummary]) -> [ItemSummary] {
        items.sorted {
            if $0.favorite != $1.favorite { return $0.favorite }
            return $0.title.localizedStandardCompare($1.title) == .orderedAscending
        }
    }
}

/// The deterministic monogram colour shared with the web reference build (`h32` in the prototype).
nonisolated public enum MonogramHash {
    /// FNV-1a 32-bit over the UTF-16 code units of the lowercased key.
    public static func h32(_ key: String) -> UInt32 {
        var h: UInt32 = 2_166_136_261
        for unit in key.lowercased().utf16 {
            h ^= UInt32(unit)
            h = h &* 16_777_619
        }
        return h
    }

    public static func hueIndex(for key: String, count: Int = 8) -> Int {
        Int(h32(key) % UInt32(count))
    }
}

/// When the vault locks after the app has been in the background (iOS).
nonisolated public enum BackgroundLockPolicy {
    /// With the shortest setting (1 minute) the vault locks the moment the app leaves the foreground.
    public static func locksImmediately(autoLockMinutes: Int) -> Bool { autoLockMinutes <= 1 }

    /// Whether to lock on returning to the foreground after `elapsed` in the background.
    public static func shouldLock(elapsed: Duration, autoLockMinutes: Int) -> Bool {
        locksImmediately(autoLockMinutes: autoLockMinutes) || elapsed >= .seconds(autoLockMinutes * 60)
    }
}
