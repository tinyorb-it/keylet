import Foundation

// Account history (#35): the past values of a login's fields, as the core keeps them (ADR 0003 §4), shaped for a
// timeline. Read-only; "Restore" is an ordinary edit (`VaultService.restoreHistoryValue`).

/// One past value of one field. Passwords and one-time-code secrets are secrets: nothing here prints them.
public struct HistoryValue: Identifiable, Equatable, Sendable, CustomDebugStringConvertible {
    public let id: String
    public let field: HistoryFieldRecord
    /// The old value; empty when the field had been cleared. For websites, one address per line.
    public let value: String
    /// When it was written.
    public let date: Date
    public let deviceID: String
    /// The writing device's name, when the vault knows it.
    public let deviceName: String?
    /// The write was made on this device.
    public let thisDevice: Bool
    /// The write's full clock value; with `deviceID` it names the write for "Remove this and older values".
    public let writeHLC: UInt64

    init(_ r: HistoryEntryRecord, index: Int) {
        id = "\(r.field)-\(r.deviceId)-\(r.atMs)-\(index)"
        field = r.field
        value = r.value
        date = Date(timeIntervalSince1970: TimeInterval(r.atMs) / 1000)
        deviceID = r.deviceId
        deviceName = r.deviceName
        thisDevice = r.thisDevice
        writeHLC = r.writeHlc
    }

    public var debugDescription: String { "HistoryValue(\(field), [redacted])" }
}

/// All past values of one field, newest first.
public struct HistorySection: Identifiable, Equatable, Sendable {
    public let field: HistoryFieldRecord
    public let entries: [HistoryValue]
    public var id: HistoryFieldRecord { field }

    /// A password or a one-time-code secret: shown as dots until asked.
    public var isSecret: Bool { AccountHistory.isSecret(field) }
    public var title: String { AccountHistory.title(field) }
}

public enum AccountHistory {
    /// What the app says after history was deleted (ADR 0010 §5). The wording is fixed: it never says "all devices",
    /// because devices that have not updated, removed devices and backups keep their copies.
    public static let deletedNotice =
        "Deleted from this device's history. Your other devices delete it when they next sync, if they run this version or later. Until every device has synced, and on removed devices, older copies can remain."

    /// What "Delete existing history…" removes, and the limits of it (ADR 0010 §5).
    public static let deleteAllBody =
        "This deletes every earlier username, password, website, note and one-time-code secret kept for your logins. Current values stay. It can't be undone. Copies on devices that haven't updated Keylet, in Recovery Kit backups and in Keylet Sync data the server hasn't expired remain until they update or expire."

    /// What "Remove this and older values" removes (ADR 0010 D).
    public static let removeValueBody =
        "This removes this value and every older value of this field, including earlier copies of it from a restore. The same value in other fields or logins, and the current value, aren't touched. To remove the current value, change it first. It can't be undone."

    /// What "Delete Forever" says (ADR 0010 R2): the item and its history go together, and it takes the master password.
    public static let deleteForeverBody =
        "This deletes it and its history for good, on every device that syncs. It can't be undone. Copies on devices that haven't updated Keylet, in Recovery Kit backups and in Keylet Sync data the server hasn't expired remain until they update or expire."

    /// What "Empty Trash" says: how many go, and the same limits.
    public static func emptyTrashBody(items: Int, collections: Int) -> String {
        var parts: [String] = []
        if items > 0 { parts.append(items == 1 ? "1 item" : "\(items) items") }
        if collections > 0 { parts.append(collections == 1 ? "1 collection" : "\(collections) collections") }
        let what = parts.joined(separator: " and ")
        return "This deletes \(what) in the Trash, and the history of the items, for good. It can't be undone. " +
            "Copies on devices that haven't updated Keylet, in Recovery Kit backups and in Keylet Sync data the server hasn't expired remain until they update or expire."
    }

    /// The order a person reads a login in.
    private static let order: [HistoryFieldRecord] = [.username, .password, .totp, .urls, .notes, .title]

    /// Groups the core's entries by field in reading order, newest first inside each (the core already sorts
    /// each field; this keeps the order if it ever changes). Fields without history are left out.
    public static func sections(from entries: [HistoryEntryRecord]) -> [HistorySection] {
        let values = entries.enumerated().map { HistoryValue($1, index: $0) }
        return order.compactMap { field in
            let mine = values.filter { $0.field == field }.sorted { $0.date > $1.date }
            return mine.isEmpty ? nil : HistorySection(field: field, entries: mine)
        }
    }

    public static func count(in sections: [HistorySection]) -> Int { sections.reduce(0) { $0 + $1.entries.count } }

    public static func isSecret(_ field: HistoryFieldRecord) -> Bool { field == .password || field == .totp }

    public static func title(_ field: HistoryFieldRecord) -> String {
        switch field {
        case .title: "Name"
        case .username: "Username"
        case .password: "Password"
        case .urls: "Website"
        case .notes: "Notes"
        case .totp: "One-time code secret"
        }
    }

    /// The input of a normal edit that sets `field` to `value` and keeps everything else of `record`.
    public static func restoreInput(from record: LoginRecord, field: HistoryFieldRecord, value: String) -> LoginInput {
        var input = LoginInput(
            title: record.title, username: record.username, password: record.password, urls: record.urls,
            notes: record.notes, totp: record.totp, favorite: record.favorite)
        switch field {
        case .title: input.title = value
        case .username: input.username = value
        case .password: input.password = value
        case .urls: input.urls = value.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        case .notes: input.notes = value
        case .totp: input.totp = value.isEmpty ? nil : value
        }
        return input
    }
}

/// The generator's remembered values (#26): the last `limit`, local to this device.
public enum GeneratorHistory {
    public static let limit = 50
}
