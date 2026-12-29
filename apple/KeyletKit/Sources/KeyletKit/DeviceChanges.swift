import Foundation

/// How adding or removing a device ended when it did neither what was asked nor nothing (ADR 0003 §9).
/// The core changes its list in memory before it saves, so an error alone doesn't say which.
public enum DeviceChangeError: Error, Equatable, Sendable {
    /// The pairing was stopped before the core was asked. Nothing was checked or saved.
    case stopped
    /// The devices with these ids were added, but nothing was sent to them. Empty: a device may have been added.
    case maybeAdded(Set<Data>)
    /// Removing these devices began and didn't finish: whether it was saved is unknown.
    case removalUnfinished(Set<Data>)
}

/// A device the core just let in: its ids (normally one) and what the pairing has to hand over.
public struct Admission: Sendable {
    public let ids: Set<Data>
    public let welcome: Data
    public let export: Data

    public init(ids: Set<Data>, welcome: Data, export: Data) {
        self.ids = ids
        self.welcome = welcome
        self.export = export
    }
}

/// Both of the core's device lists, read in one turn of `VaultService`.
struct DeviceReading: Equatable, Sendable {
    /// The sync engine's list.
    var old: [Data: DeviceStatus]
    /// The post-quantum list; empty before the upgrade.
    var chain: [Data: DeviceStatus]

    /// The list that counts: the chain's when there is one.
    var current: [Data: DeviceStatus] { chain.isEmpty ? old : chain }
    /// Active on either list. Only for finding a new device.
    var activeAnywhere: Set<Data> { Self.active(old).union(Self.active(chain)) }

    private static func active(_ list: [Data: DeviceStatus]) -> Set<Data> {
        Set(list.lazy.filter { $0.value == .active }.map(\.key))
    }
}

/// What an error from the core means once the device lists were read before and after it.
enum DeviceChangeRules {
    /// What to throw for an add that failed with `error`.
    static func addFailed(_ error: VaultError, before: DeviceReading, after: DeviceReading?) -> any Error {
        let added = after.map { $0.activeAnywhere.subtracting(before.activeAnywhere) } ?? []
        if added.isEmpty, refusedFirst(error) { return error }
        return DeviceChangeError.maybeAdded(added)
    }

    /// What to throw for a removal of `ids` that failed with `error`. A `nil` reading failed.
    static func removalFailed(
        _ error: VaultError, ids: Set<Data>, before: DeviceReading?, after: DeviceReading?
    ) -> any Error {
        guard let before, let after else {
            return refused(error) ? error : DeviceChangeError.removalUnfinished(ids)
        }
        let broken = ids.filter { before.current[$0] == .active && after.current[$0] != .active }
        return broken.isEmpty ? error : DeviceChangeError.removalUnfinished(broken)
    }

    /// The same for the unknown device in an upgrade. That call may join the upgrade first, so the device can be
    /// missing from the first reading, and an error with a sentence doesn't prove that nothing happened.
    static func inviteeRemovalFailed(_ error: VaultError, id: Data, after: DeviceReading?) -> any Error {
        // The password is checked before anything else, also when the device was already off the list.
        switch error {
        case .wrongPassword, .tooManyAttempts: return error
        default: break
        }
        guard let after else { return refusedFirst(error) ? error : DeviceChangeError.removalUnfinished([id]) }
        switch after.current[id] {
        case .removed, .lost: return DeviceChangeError.removalUnfinished([id])
        case .active, nil: return error
        }
    }

    /// The core says these before it changes anything.
    private static func refusedFirst(_ error: VaultError) -> Bool {
        switch error {
        case .wrongPassword, .tooManyAttempts, .readOnly, .locked: true
        default: false
        }
    }

    private static func refused(_ error: VaultError) -> Bool {
        switch error {
        case .notFound, .invalidInput, .refused: true
        default: refusedFirst(error)
        }
    }
}
