import Foundation
import Security
import Testing
@testable import KeyletKit

/// The UI side of the Agent Bridge, scripted.
final class TestAgentHost: AgentHost, @unchecked Sendable {
    private let lock = NSLock()
    private var _allow = true
    private var _presence = true
    private var _prompts: [AgentAccessPrompt] = []
    private var _presenceAsked: [AgentFillOrder] = []
    private var _notes: [String] = []

    var allow: Bool { get { lock.withLock { _allow } } set { lock.withLock { _allow = newValue } } }
    var presence: Bool { get { lock.withLock { _presence } } set { lock.withLock { _presence = newValue } } }
    var prompts: [AgentAccessPrompt] { lock.withLock { _prompts } }
    var presenceAsked: [AgentFillOrder] { lock.withLock { _presenceAsked } }
    var notes: [String] { lock.withLock { _notes } }

    func askAccess(_ prompt: AgentAccessPrompt) async -> AgentDecision {
        let allow = lock.withLock { () -> Bool in
            _prompts.append(prompt)
            return _allow
        }
        return allow ? .allow(origin: prompt.origins[0], scope: .session, totp: prompt.wantsTotp) : .deny
    }

    func askConsent(_ prompt: AgentConsentPrompt) async -> Bool { true }

    func confirmPresence(_ order: AgentFillOrder) async -> Bool {
        lock.withLock {
            _presenceAsked.append(order)
            return _presence
        }
    }

    func notify(title: String, body: String) async { lock.withLock { _notes.append(body) } }
    func agentsChanged() async {}
}

/// Waits (up to 5 s) for `condition`.
func eventually(_ condition: () async -> Bool) async -> Bool {
    for _ in 0..<500 {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return false
}

@Suite struct AgentBridgeTests {
    // MARK: Strict mode rules

    @Test func automationVectorsMatchTheRustRules() throws {
        let url = try SharedVectorTests.vectorsDir().appending(path: "automation-flags.json")
        let doc = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try #require(doc["cases"] as? [[String: Any]])
        #expect(cases.count >= 10)
        for c in cases {
            let args = try #require(c["args"] as? [String])
            #expect(BrowserAutomation.isAutomated(args) == (c["automated"] as? Bool), "\(args)")
        }
    }

    @Test func procArgsParseAndOwnProcess() throws {
        // argc, exec path, padding, the arguments, then the environment (ignored).
        var buf = withUnsafeBytes(of: Int32(2)) { Array($0) }
        buf += Array("/Applications/Chrome".utf8) + [0, 0, 0]
        buf += Array("chrome".utf8) + [0] + Array("--headless=new".utf8) + [0] + Array("HOME=/x".utf8) + [0]
        let args = try #require(BrowserAutomation.parseProcArgs2(buf))
        #expect(args == ["chrome", "--headless=new"])
        #expect(BrowserAutomation.isAutomated(args))
        #expect(BrowserAutomation.parseProcArgs2([1, 0]) == nil)
        #expect(BrowserAutomation.parseProcArgs2(withUnsafeBytes(of: Int32(3)) { Array($0) } + Array("x\0a\0".utf8)) == nil)
        // This process, read the way KeyletNM reads its parent.
        let own = try #require(BrowserAutomation.arguments(pid: getpid()))
        #expect(own.count == CommandLine.arguments.count)
        #expect(!BrowserAutomation.isAutomated(own))
    }

    // MARK: ag.sock peer check

    @Test func peerCodeCheckAcceptsOnlyTheRequiredCode() async throws {
        // The peer here is this test process; its own designated requirement stands in for the helper's.
        var me: SecCode?
        #expect(SecCodeCopySelf([], &me) == errSecSuccess)
        var staticMe: SecStaticCode?
        #expect(SecCodeCopyStaticCode(try #require(me), [], &staticMe) == errSecSuccess)
        var mine: SecRequirement?
        #expect(SecCodeCopyDesignatedRequirement(try #require(staticMe), [], &mine) == errSecSuccess)
        var other: SecRequirement?
        #expect(SecRequirementCreateWithString("identifier \"app.keylet.not-this\"" as CFString, [], &other) == errSecSuccess)

        let rig = try await Rig()
        let dir = URL(fileURLWithPath: "/tmp/ag-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for (req, admitted) in [(mine, true), (other, false)] {
            let path = dir.appending(path: "ag-\(admitted).sock").path
            let server = ExtensionSocketServer(
                endpoint: rig.core, path: path, admit: AgentPeerCheck.admit(requirement: try #require(req)))
            try server.start()
            defer { server.stop() }
            let fd = try ExtensionBridgeTests.connect(path)
            defer { close(fd) }
            // An admitted peer gets an answer (unknown type: the core closes); a refused one is closed at once,
            // before anything is read. Tell them apart with a pairing request, which an admitted peer gets pair2 for.
            try ExtensionBridgeTests.writeFrame(fd, TestInitiator().pair1(name: "x"))
            let reply = try await ExtensionBridgeTests.readFrame(fd)
            #expect((reply != nil) == admitted)
        }
        // The DEBUG fallback without a helper: admitted, marked unverified.
        #expect(AgentPeerCheck.admit(requirement: nil)(-1) == SocketPeer(pid: nil, codeVerified: false))
    }

    // MARK: The host frame

    @Test func hostFrameCountsOnlyFirst() async throws {
        let rig = try await Rig()
        let ini = try await rig.pairedBrowser()
        let sink = TestSink()
        let id = await rig.core.connect(sink)
        await rig.core.receive(id, frame: TestInitiator.json(["t": "host", "v": 1, "automation": true]))
        #expect(!sink.closed)
        #expect(await rig.core.isAutomated(id))
        await rig.core.receive(id, frame: ini.openMessage())
        #expect(sink.nextJSON()?["t"] as? String == "open2")

        // A second host frame (the extension trying to clear the flag) closes the connection.
        let s2 = TestSink()
        let id2 = await rig.core.connect(s2)
        await rig.core.receive(id2, frame: TestInitiator.json(["t": "host", "v": 1, "automation": true]))
        await rig.core.receive(id2, frame: TestInitiator.json(["t": "host", "v": 1, "automation": false]))
        #expect(s2.closed)
        // So does one after another frame, or a wrong version.
        let s3 = TestSink()
        let id3 = await rig.core.connect(s3)
        await rig.core.receive(id3, frame: TestInitiator.json(["t": "host", "v": 2]))
        #expect(s3.closed)
        // Without the frame a connection is not automated.
        let c = try await rig.client()
        #expect(!(await rig.core.isAutomated(c.id)))
    }

    // MARK: Agent fill end to end (keylet-agent frames → prompt → extension → agent_fill → agent_result)

    /// An agent connection as `keylet-agent` would make it.
    final class AgentClientConn: @unchecked Sendable {
        let bridge: AgentBridge
        let sink = TestSink()
        let id: Int
        var counter = 0
        init(bridge: AgentBridge) async throws {
            self.bridge = bridge
            id = try #require(await bridge.open(sink, peer: SocketPeer(pid: 1, codeVerified: true)))
        }
        func call(_ op: String, _ args: [String: Any] = [:]) async throws -> [String: Any] {
            counter += 1
            var req = args
            req["id"] = counter
            req["op"] = op
            let n = counter
            await bridge.receive(id, frame: TestInitiator.json(req))
            var found: [String: Any]?
            _ = await eventually {
                while found == nil, let m = sink.nextJSON() { if m["id"] as? Int == n { found = m } }
                return found != nil
            }
            return try #require(found, "no answer to \(op)")
        }
    }

    /// A rig with an agent bridge, one agent and one browser session on `origin`.
    struct AgentRig {
        let rig: Rig
        let host = TestAgentHost()
        let bridge: AgentBridge
        let agentID: String
        let browser: Client

        init(origin: String, automated: Bool = false) async throws {
            rig = try await Rig()
            bridge = AgentBridge(service: rig.service, extensionCore: rig.core, host: host)
            await rig.core.setAgentHandler(bridge)
            agentID = try await bridge.addAgent(label: "Claude Code", client: .claudeCode).id
            // The browser: optionally reported as automated by its host, then a session on `origin`.
            let ini = try await rig.pairedBrowser()
            let sink = TestSink()
            let id = await rig.core.connect(sink)
            if automated {
                await rig.core.receive(id, frame: TestInitiator.json(["t": "host", "v": 1, "automation": true]))
            }
            await rig.core.receive(id, frame: ini.openMessage())
            try ini.finishOpen(open2: try #require(sink.nextJSON()))
            browser = Client(rig: rig, ini: ini, sink: sink, id: id)
            try await browser.call("active_site", ["origin": origin, "focused": true, "title": "Sign in"])
        }

        /// The next sealed event the browser got.
        func event() async throws -> [String: Any] {
            var got: [String: Any]?
            _ = await eventually {
                if let d = browser.sink.next() { got = try? browser.ini.unframe(d) }
                return got != nil
            }
            return try #require(got, "no event")
        }
    }

    @Test func approvedFillReachesOnlyTheRoutedBrowser() async throws {
        let o = "https://example.com"
        let r = try await AgentRig(origin: o)
        let item = try await r.rig.add("Example", password: "hunter2-secret", url: o, totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        let a = try await AgentClientConn(bridge: r.bridge)
        #expect(try await a.call("hello", ["v": 1, "agent": r.agentID, "client": "test"])["ok"] as? Bool == true)
        let g = try await a.call("request_access", ["ref": item, "purpose": "check my orders", "totp": true])
        #expect(g["ok"] as? Bool == true, "\(g)")
        #expect(r.host.prompts.first?.purpose == "check my orders")
        let grant = try #require(g["grant_id"] as? String)

        // fill → the browser gets ev:agent, asks agent_fill, fills, reports agent_result.
        let fillDone = Task { try await a.call("fill", ["grant_id": grant, "origin": o])["filled"] as? Bool }
        let ev = try await r.event()
        #expect(ev["ev"] as? String == "agent")
        #expect(ev["origin"] as? String == o)
        #expect(ev["kind"] as? String == "login")
        let call = try #require(ev["call_id"] as? String)
        // Another connection can't take the secret for this call.
        let other = try await r.rig.client()
        #expect(try await other.err("agent_fill", ["call_id": call, "origin": o, "actions": [o], "tab_id": 4]) != nil)
        let secret = try await r.browser.call("agent_fill", ["call_id": call, "origin": o, "actions": [o], "tab_id": 4])
        #expect(secret["password"] as? String == "hunter2-secret")
        #expect((secret["totp"] as? String)?.isEmpty == true)  // the TOTP needs its own call (S4)
        // Not twice.
        #expect(try await r.browser.err("agent_fill", ["call_id": call, "origin": o, "actions": [o], "tab_id": 4]) != nil)
        #expect(try await r.browser.call("agent_result", ["call_id": call, "filled": true])["ok"] as? Bool == true)
        #expect(try await fillDone.value == true)
        #expect(r.host.presenceAsked.isEmpty)

        // totp_fill: only the code.
        let codeDone = Task { try await a.call("totp_fill", ["grant_id": grant, "origin": o])["ok"] as? Bool }
        let ev2 = try await r.event()
        #expect(ev2["kind"] as? String == "totp")
        let call2 = try #require(ev2["call_id"] as? String)
        let s2 = try await r.browser.call("agent_fill", ["call_id": call2, "origin": o, "actions": [o], "tab_id": 4])
        #expect((s2["password"] as? String)?.isEmpty == true)
        #expect((s2["totp"] as? String)?.count == 6)
        _ = try await r.browser.call("agent_result", ["call_id": call2, "filled": true])
        #expect(try await codeDone.value == true)

        // Nothing the agent saw holds a secret.
        let seen = a.sink.messages.map { String(decoding: $0, as: UTF8.self) }.joined()
        #expect(!seen.contains("hunter2-secret"))
        #expect(!seen.contains("me@example.com"))
        #expect(!seen.contains(s2["totp"] as? String ?? "x"))
        #expect(r.host.notes.contains("Claude Code filled Example on https://example.com"))

        // The audit log has it, newest first.
        let log = try await r.bridge.auditLog()
        #expect(log.first?.action == "Filled code")
        #expect(log.contains { $0.action == "Approved" && $0.itemTitle == "Example" })

        // Lock ends the session grant.
        await r.bridge.vaultLocked()
        #expect(await r.bridge.grants().isEmpty)
    }

    @Test func formTargetsOnAnotherSiteAreRefusedByTheCore() async throws {
        // The same-site verdict for the form's submit targets is the core's (public suffix list), not the extension's:
        // a neighbour on a shared host is another site, a sibling under a multi-label suffix is the same one.
        let o = "https://a.github.io"
        let r = try await AgentRig(origin: o)
        let item = try await r.rig.add("Tenant", password: "pw-tenant", url: o)
        let a = try await AgentClientConn(bridge: r.bridge)
        _ = try await a.call("hello", ["v": 1, "agent": r.agentID, "client": "test"])
        let grant = try #require(try await a.call("request_access", ["ref": item, "purpose": "x"])["grant_id"] as? String)

        let refused = Task { try await a.call("fill", ["grant_id": grant, "origin": o])["err"] as? String }
        let ev = try await r.event()
        let call = try #require(ev["call_id"] as? String)
        // No `actions` at all (an extension that doesn't report them) is a bad request, never a skipped check.
        #expect(try await r.browser.err("agent_fill", ["call_id": call, "origin": o, "tab_id": 2]) == "bad_request")
        #expect(try await r.browser.err("agent_fill", ["call_id": call, "origin": o, "actions": ["https://b.github.io"], "tab_id": 2]) == "form_refused")
        #expect(try await refused.value == "form_refused")

        // The same tenant (and its own subdomains) is fine.
        let ok = Task { try await a.call("fill", ["grant_id": grant, "origin": o])["filled"] as? Bool }
        let ev2 = try await r.event()
        let call2 = try #require(ev2["call_id"] as? String)
        let s = try await r.browser.call("agent_fill", ["call_id": call2, "origin": o, "actions": [o, "https://x.a.github.io"], "tab_id": 2])
        #expect(s["password"] as? String == "pw-tenant")
        _ = try await r.browser.call("agent_result", ["call_id": call2, "filled": true])
        #expect(try await ok.value == true)
    }

    @Test func noBrowserOnTheOriginFailsTheCall() async throws {
        let r = try await AgentRig(origin: "https://elsewhere.example")
        let item = try await r.rig.add("Example", url: "https://example.com")
        let a = try await AgentClientConn(bridge: r.bridge)
        _ = try await a.call("hello", ["v": 1, "agent": r.agentID, "client": "test"])
        let grant = try #require(try await a.call("request_access", ["ref": item, "purpose": "x"])["grant_id"] as? String)
        let r1 = try await a.call("fill", ["grant_id": grant, "origin": "https://example.com"])
        #expect(r1["err"] as? String == "no_browser")
    }

    @Test func strictModeAsksForPresenceEveryFill() async throws {
        let o = "https://example.com"
        let r = try await AgentRig(origin: o, automated: true)
        let item = try await r.rig.add("Example", password: "pw-strict", url: o)
        let a = try await AgentClientConn(bridge: r.bridge)
        _ = try await a.call("hello", ["v": 1, "agent": r.agentID, "client": "test"])
        let grant = try #require(try await a.call("request_access", ["ref": item, "purpose": "x"])["grant_id"] as? String)

        // Refused presence: no event reaches the browser, the agent hears why.
        r.host.presence = false
        let refused = try await a.call("fill", ["grant_id": grant, "origin": o])
        #expect(refused["err"] as? String == "presence_failed")
        #expect(r.browser.sink.next() == nil)

        // Given: the fill goes through, and the next one asks again.
        r.host.presence = true
        let done = Task { try await a.call("fill", ["grant_id": grant, "origin": o])["filled"] as? Bool }
        let ev = try await r.event()
        let call = try #require(ev["call_id"] as? String)
        _ = try await r.browser.call("agent_fill", ["call_id": call, "origin": o, "actions": [o], "tab_id": 1])
        _ = try await r.browser.call("agent_result", ["call_id": call, "filled": true])
        #expect(try await done.value == true)
        #expect(r.host.presenceAsked.count == 2)
    }

    @Test func userFillOpsAreUnchangedAndAgentOpsNeedTheBridge() async throws {
        // Without an agent bridge the agent ops don't exist; the owner's `fill` behaves as before (S1).
        let rig = try await Rig()
        let id = try await rig.add("Example", password: "pw", url: "https://example.com")
        let c = try await rig.client()
        #expect(try await c.err("agent_fill", ["call_id": "x", "origin": "https://example.com", "actions": ["https://example.com"], "tab_id": 1]) == "bad_request")
        #expect(try await c.err("agent_result", ["call_id": "x", "filled": true]) == "bad_request")
        let o = "https://example.com"
        #expect(try await c.call("fill", ["item_id": id, "origin": o, "frame_origin": o])["password"] as? String == "pw")
    }
}
