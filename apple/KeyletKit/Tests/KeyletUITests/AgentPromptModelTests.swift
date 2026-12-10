#if os(macOS)
import Foundation
import Testing
@testable import KeyletKit
@testable import KeyletUI

/// The approval prompt's rules (ADR 0009, review S2): Allow needs Touch ID or the master password; Deny and the
/// timeout deny; one answer only.
@MainActor @Suite struct AgentPromptModelTests {
    let prompt = AgentAccessPrompt(
        ticket: 1, conn: 1, agentLabel: "Claude Code", clientName: "claude-code", itemId: "i", itemTitle: "GitHub",
        username: "me@example.com", origins: ["https://github.com", "https://gist.github.com"],
        purpose: "open my PRs", wantsTotp: true, hasTotp: true)

    func make(_ auth: FixedAuthenticator, verify: @escaping (String) async -> Bool = { _ in false })
        -> (AgentPromptModel, () -> [AgentPromptModel.Outcome])
    {
        var outcomes: [AgentPromptModel.Outcome] = []
        let m = AgentPromptModel(.access(prompt), authenticator: auth, verify: verify) { outcomes.append($0) }
        return (m, { outcomes })
    }

    @Test func defaultsAndTouchIDAllow() async {
        let auth = FixedAuthenticator(.approved)
        let (m, out) = make(auth)
        #expect(m.origin == "https://github.com")
        #expect(m.scope == .oneUse)
        #expect(m.totp)
        #expect(m.touchIDReason.contains("GitHub") && m.touchIDReason.contains("https://github.com"))
        #expect(m.notice?.contains("Claude Code") == true)
        m.origin = "https://gist.github.com"
        m.scope = .fifteenMinutes
        await m.allow()
        #expect(out() == [.allowed(origin: "https://gist.github.com", scope: .fifteenMinutes, totp: true)])
        m.deny()  // already answered
        #expect(out().count == 1)
    }

    @Test func passwordFallbackWhenTouchIDDeclined() async {
        let auth = FixedAuthenticator(.cancelled)
        let (m, out) = make(auth) { $0 == "right" }
        await m.allow()
        #expect(m.needsPassword)
        #expect(out().isEmpty)
        m.password = "wrong"
        await m.allow()
        #expect(m.error != nil)
        #expect(out().isEmpty)
        m.password = "right"
        await m.allow()
        #expect(out() == [.allowed(origin: "https://github.com", scope: .oneUse, totp: true)])
        #expect(m.password.isEmpty)
    }

    @Test func denyAndCancel() {
        let (m, out) = make(FixedAuthenticator(.approved))
        m.deny()
        #expect(out() == [.denied])
        let (m2, out2) = make(FixedAuthenticator(.approved))
        m2.cancel()
        #expect(out2() == [.denied])
    }
}
#endif
