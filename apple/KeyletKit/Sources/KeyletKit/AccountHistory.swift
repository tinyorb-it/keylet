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

    init(_ r: HistoryEntryRecord, index: Int) {
        id = "\(r.field)-\(r.deviceId)-\(r.atMs)-\(index)"
        field = r.field
        value = r.value
        date = Date(timeIntervalSince1970: TimeInterval(r.atMs) / 1000)
        deviceID = r.deviceId
        deviceName = r.deviceName
        thisDevice = r.thisDevice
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
