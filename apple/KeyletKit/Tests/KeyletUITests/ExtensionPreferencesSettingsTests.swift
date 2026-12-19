import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite struct ExtensionPreferencesSettingsTests {
    private func makeSettings() -> KeyletSettings { KeyletSettings(defaults: TestDefaults.make("keyletui-extprefs")) }

    @Test func defaultsShowTheListAndBlockNothing() {
        let s = makeSettings()
        #expect(s.showListOnFocus)
        #expect(s.blockedSites.isEmpty)
        #expect(s.extensionPreferences == .default)
        #expect(!s.requireMasterAfterRestart)
    }

    @Test func blockedSitesAreStoredCleanAndSorted() {
        let s = makeSettings()
        s.blockedSites = ["https://www.B.com/x", "a.com", "junk", "login.a.com"]
        #expect(s.blockedSites == ["a.com", "b.com"])
        #expect(s.extensionPreferences.blockedSites == ["a.com", "b.com"])
    }

    @Test func changesTellTheBridgeOnce() {
        let s = makeSettings()
        var calls = 0
        s.onExtensionPreferencesChange = { calls += 1 }
        s.showListOnFocus = false
        #expect(calls == 1)
        s.blockedSites = ["example.com"]
        #expect(calls == 2)
        #expect(s.extensionPreferences == ExtensionPreferences(blockedSites: ["example.com"], showListOnFocus: false))
    }

    @Test func theSettingsSurviveAReload() {
        let defaults = TestDefaults.make("keyletui-extprefs-reload")
        let first = KeyletSettings(defaults: defaults)
        first.blockedSites = ["bank.com"]
        first.showListOnFocus = false
        first.requireMasterAfterRestart = true
        let again = KeyletSettings(defaults: defaults)
        #expect(again.blockedSites == ["bank.com"])
        #expect(!again.showListOnFocus)
        #expect(again.requireMasterAfterRestart)
    }
}
