import Foundation
import Testing
@testable import KeyletKit

/// Opening the Pocket on a site must stay instant with a big vault (ADR 0006 §8).
@Suite struct SitePerfTests {
    @Test func siteSectionsStayFastWithTwoThousandLogins() async throws {
        let rig = try await Rig()
        for i in 0..<2000 {
            _ = try await rig.add("site \(i)", user: "u\(i)", url: "https://s\(i).example.org")
        }
        _ = try await rig.add("GitHub", user: "me", url: "https://github.com/login")
        let c = try await rig.client()
        try await ExtensionActiveSiteTests.report(c, "https://github.com", focused: true)
        let site = try #require(await rig.core.currentSite())
        _ = try await rig.core.siteSections(for: site)  // warm
        let clock = ContinuousClock()
        let t = try await clock.measure { for _ in 0..<10 { _ = try await rig.core.siteSections(for: site) } }
        let ms = Double(t.components.attoseconds) / 1e15 / 10 + Double(t.components.seconds) * 100
        print("siteSections with 2001 logins: \(String(format: "%.2f", ms)) ms")
        #expect(ms < 10)
    }
}
