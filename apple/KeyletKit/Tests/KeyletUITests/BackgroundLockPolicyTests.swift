import Testing
@testable import KeyletUI

@MainActor
@Suite struct BackgroundLockPolicyTests {
    @Test func oneMinuteSettingLocksImmediately() {
        #expect(BackgroundLockPolicy.locksImmediately(autoLockMinutes: 1))
        #expect(BackgroundLockPolicy.shouldLock(elapsed: .zero, autoLockMinutes: 1))
    }

    @Test func longerSettingsWaitForTheirTime() {
        #expect(!BackgroundLockPolicy.locksImmediately(autoLockMinutes: 5))
        #expect(!BackgroundLockPolicy.shouldLock(elapsed: .seconds(299), autoLockMinutes: 5))
        #expect(BackgroundLockPolicy.shouldLock(elapsed: .seconds(300), autoLockMinutes: 5))
        #expect(!BackgroundLockPolicy.shouldLock(elapsed: .seconds(14 * 60), autoLockMinutes: 15))
        #expect(BackgroundLockPolicy.shouldLock(elapsed: .seconds(60 * 60), autoLockMinutes: 60))
    }
}
