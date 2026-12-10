import Foundation
import Testing
@testable import KeyletUI

@MainActor @Suite struct SyncStatusTextTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let en = Locale(identifier: "en_US")

    private func short(_ s: SyncStatus) -> String? { SyncStatusText.short(s, now: now, locale: en) }
    private func detail(_ s: SyncStatus) -> String { SyncStatusText.detail(s, now: now, locale: en) }

    @Test func off() {
        #expect(short(.off) == nil)
        #expect(detail(.off) == "Not set up")
    }

    @Test func idleAndSyncing() {
        #expect(short(.idle) == "Waiting to sync")
        #expect(short(.syncing) == "Syncing…")
    }

    @Test func synced() {
        #expect(short(.synced(now.addingTimeInterval(-5))) == "Synced just now")
        #expect(short(.synced(now.addingTimeInterval(-120))) == "Synced 2 minutes ago")
        #expect(detail(.synced(now.addingTimeInterval(-120))) == "Synced 2 minutes ago")
    }

    @Test func failed() {
        #expect(short(.failed("No connection")) == "Sync failed")
        #expect(detail(.failed("No connection")) == "Sync failed: No connection")
    }
}
