import SwiftUI
import KeyletKit

/// One wording for where Keylet Sync stands, shared by Settings, the footer, and the window subtitle.
enum SyncStatusText {
    /// A few words; nil when sync is off.
    static func short(_ status: SyncStatus, now: Date, locale: Locale = .current) -> String? {
        switch status {
        case .off: return nil
        case .idle: return "Waiting to sync"
        case .syncing: return "Syncing…"
        case .synced(let date):
            if now.timeIntervalSince(date) < 60 { return "Synced just now" }
            let f = RelativeDateTimeFormatter()
            f.unitsStyle = .full
            f.locale = locale
            return "Synced " + f.localizedString(for: date, relativeTo: now)
        case .failed: return "Sync failed"
        }
    }

    /// For Settings: says "Not set up" when off and the reason when it failed.
    static func detail(_ status: SyncStatus, now: Date, locale: Locale = .current) -> String {
        switch status {
        case .off: return "Not set up"
        case .failed(let reason): return "Sync failed: \(reason)"
        default: return short(status, now: now, locale: locale)!
        }
    }
}

/// A one-line sync status; refreshes every 30 s, never per second.
struct SyncStatusLine: View {
    let model: AppModel
    var offText: String? = nil

    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { context in
            if let text = SyncStatusText.short(model.syncStatus, now: context.date) ?? offText {
                Text(text)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(failed ? AnyShapeStyle(KeyletTokens.Colors.warn) : AnyShapeStyle(KeyletInk2()))
                    .lineLimit(1)
                    .accessibilityIdentifier("sync.line")
            } else {
                EmptyView()
            }
        }
    }

    private var failed: Bool {
        if case .failed = model.syncStatus { return true }
        return false
    }
}

/// Shows the status as the navigation subtitle, only when sync is on.
private struct SyncSubtitle: ViewModifier {
    let model: AppModel
    @State private var clock = Date()

    func body(content: Content) -> some View {
        content
            .navigationSubtitle(SyncStatusText.short(model.syncStatus, now: clock) ?? "")
            .task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(30))
                    clock = .now
                }
            }
    }
}

extension View {
    func syncSubtitle(_ model: AppModel) -> some View { modifier(SyncSubtitle(model: model)) }
}
