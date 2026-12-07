#if os(macOS)
import Foundation
import os

/// What the Agent Bridge needs from the app's UI (ADR 0009).
public protocol AgentHost: Sendable {
    /// The approval prompt: agent, item, site, purpose, scope. An Allow is confirmed with Touch ID or the master
    /// password before it returns. Returns `.timeout` after 60 s; task cancellation means the prompt is gone.
    func askAccess(_ prompt: AgentAccessPrompt) async -> AgentDecision
    /// "Let <agent> see the titles and sites of all your logins?" for this connection.
    func askConsent(_ prompt: AgentConsentPrompt) async -> Bool
    /// Strict mode: Touch ID (or the master password) for one agent fill into a browser under automation.
    func confirmPresence(_ order: AgentFillOrder) async -> Bool
    /// A notification ("Claude Code filled GitHub on https://github.com").
    func notify(title: String, body: String) async
    /// Agents, grants, connections or the audit log changed.
    func agentsChanged() async
}

/// The Agent Bridge (ADR 0009 v1): the `ag.sock` server for `keylet-agent`, the core broker (grants, prompts,
/// audit log, rate limits) and the route from an approved fill to one browser through the extension channel.
/// The broker never hands an agent a secret; the secret goes only to the extension connection a fill was routed
/// to, by its `agent_fill` op.
public actor AgentBridge: SocketEndpoint, ExtensionAgentHandler {
    /// The one-sentence promise the app and the docs state (ADR 0009 §7).
    public static let promise = agentPromise()
    public static let strictPromise = agentStrictPromise()

    private let service: VaultService
    private let ext: ExtensionBridgeCore
    private let host: any AgentHost
    private let now: @Sendable () -> UInt64
    private let log = Logger(subsystem: "app.keylet.Keylet", category: "agent")

    private var broker: AgentBroker?
    private var brokerVault: KeyletVault?
    private var sinks: [UInt64: any ExtensionConnection] = [:]
    private var prompts: [UInt64: Task<Void, Never>] = [:]
    private var ticker: Task<Void, Never>?
    #if os(macOS)
    private var server: ExtensionSocketServer?
    #endif

    public init(
        service: VaultService, extensionCore: ExtensionBridgeCore, host: any AgentHost,
        now: @escaping @Sendable () -> UInt64 = { UInt64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.service = service
        self.ext = extensionCore
        self.host = host
        self.now = now
    }

    // MARK: Lifecycle

    #if os(macOS)
    /// Listens on `ag.sock` next to `kx.sock` and takes the extension's agent ops. False when it can't run.
    @discardableResult
    public func start(directory: URL? = nil, namespace: String? = nil) async -> Bool {
        var prefix = ""
        #if DEBUG
        if let namespace, !namespace.isEmpty { prefix = namespace + "-" }
        #endif
        guard let dir = try? directory ?? FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        else { return false }
        let requirement = AgentPeerCheck.requirement(helper: AgentPeerCheck.helperURL)
        if requirement == nil { log.notice("agent bridge: helper not found or unsigned; peer code check off") }
        let server = ExtensionSocketServer(
            endpoint: self, path: dir.appending(path: "\(prefix)ag.sock").path,
            admit: AgentPeerCheck.admit(requirement: requirement))
        do {
            try server.start()
        } catch {
            log.error("agent bridge did not start: \(String(describing: error), privacy: .public)")
            return false
        }
        self.server = server
        await ext.setAgentHandler(self)
        return true
    }

    public func stop() async {
        server?.stop()
        server = nil
        await ext.setAgentHandler(nil)
    }
    #endif

    /// The vault locked: session grants end, prompts close, pending calls fail.
    public func vaultLocked() {
        guard let broker else { return }
        run((try? broker.locked()) ?? [])
    }

    private func currentBroker() async -> AgentBroker? {
        guard let v = await service.agentVault() else { return nil }
        if let broker, brokerVault === v { return broker }
        // A new vault (created or joined): the old broker's connections and grants belong to the old one.
        for (_, s) in sinks { s.close() }
        sinks = [:]
        for (_, t) in prompts { t.cancel() }
        prompts = [:]
        let b = AgentBroker(vault: v)
        broker = b
        brokerVault = v
        return b
    }

    // MARK: SocketEndpoint (keylet-agent connections)

    func open(_ sink: any ExtensionConnection, peer: SocketPeer) async -> Int? {
        guard let broker = await currentBroker(),
            let conn = try? broker.connect(peer: AgentPeer(pid: peer.pid.map { UInt32($0) }, codeVerified: peer.codeVerified))
        else { return nil }
        sinks[conn] = sink
        return Int(conn)
    }

    func receive(_ id: Int, frame: Data) async {
        guard let broker else { return }
        run((try? broker.receive(conn: UInt64(id), frame: frame, nowMs: now())) ?? [])
    }

    func disconnect(_ id: Int) async {
        sinks[UInt64(id)] = nil
        guard let broker else { return }
        run((try? broker.disconnect(conn: UInt64(id))) ?? [])
    }

    // MARK: Effects

    private func run(_ effects: [AgentEffect]) {
        for e in effects {
            switch e {
            case .send(let conn, let json):
                sinks[conn]?.send(json)
            case .close(let conn):
                sinks.removeValue(forKey: conn)?.close()
            case .askAccess(let prompt):
                let host = host
                prompts[prompt.ticket] = Task {
                    let d = await host.askAccess(prompt)
                    await self.answered(access: prompt.ticket, d)
                }
            case .askConsent(let prompt):
                let host = host
                prompts[prompt.ticket] = Task {
                    let ok = await host.askConsent(prompt)
                    await self.answered(consent: prompt.ticket, ok)
                }
            case .cancelPrompt(let ticket):
                prompts.removeValue(forKey: ticket)?.cancel()
            case .fill(let order):
                Task { await self.fill(order) }
            case .notify(let title, let body):
                let host = host
                Task { await host.notify(title: title, body: body) }
            case .changed:
                let host = host
                Task { await host.agentsChanged() }
            }
        }
        startTicker()
    }

    private func answered(access ticket: UInt64, _ d: AgentDecision) {
        // Cancelled (the broker timed it out, the agent left, the vault locked): the broker already knows.
        guard prompts.removeValue(forKey: ticket) != nil, !Task.isCancelled, let broker else { return }
        run((try? broker.answerAccess(ticket: ticket, decision: d, nowMs: now())) ?? [])
    }

    private func answered(consent ticket: UInt64, _ ok: Bool) {
        guard prompts.removeValue(forKey: ticket) != nil, let broker else { return }
        run((try? broker.answerConsent(ticket: ticket, allow: ok, nowMs: now())) ?? [])
    }

    /// Timers (prompt and call timeouts, grant expiry) run while anything is pending.
    private func startTicker() {
        guard ticker == nil, let broker, (try? broker.hasPending()) == true else { return }
        ticker = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, await self.tick() else { return }
            }
        }
    }

    /// One tick. False, and the ticker ends, once nothing is pending.
    private func tick() -> Bool {
        guard let broker, (try? broker.hasPending()) == true else {
            ticker = nil
            return false
        }
        run((try? broker.tick(nowMs: now())) ?? [])
        return true
    }

    // MARK: Fills (route → extension → agent_fill → agent_result)

    private func fill(_ order: AgentFillOrder) async {
        guard let broker else { return }
        guard let target = await ext.agentTarget(origin: order.origin) else {
            return run((try? broker.failCall(callId: order.callId, reason: "no_browser", nowMs: now())) ?? [])
        }
        // Strict mode: a browser under automation gets every agent fill confirmed by the owner, each time.
        if target.automated, !(await host.confirmPresence(order)) {
            return run((try? broker.failCall(callId: order.callId, reason: "presence_failed", nowMs: now())) ?? [])
        }
        guard (try? broker.route(callId: order.callId, extConn: UInt64(target.connection), strict: target.automated))
            == true
        else { return }
        let kind = order.kind == .totp ? "totp" : "login"
        if !(await ext.sendAgentFill(
            connection: target.connection, callID: order.callId, origin: order.origin, kind: kind))
        {
            run((try? broker.failCall(callId: order.callId, reason: "no_browser", nowMs: now())) ?? [])
        }
    }

    // MARK: ExtensionAgentHandler

    public func release(conn: Int, callID: String, origin: String, actions: [String], tabID: Int64) async -> AgentRelease {
        guard let broker,
            let r = try? broker.agentFill(
                extConn: UInt64(conn), callId: callID, origin: origin, actions: actions, tabId: tabID, nowMs: now())
        else { return .refused("refused") }
        run(r.effects)
        if let s = r.secret { return .secret(username: s.username, password: s.password, totp: s.totp) }
        return .refused(r.error ?? "refused")
    }

    public func result(conn: Int, callID: String, filled: Bool, reason: String) async {
        guard let broker else { return }
        run((try? broker.fillResult(extConn: UInt64(conn), callId: callID, filled: filled, reason: reason, nowMs: now())) ?? [])
    }

    // MARK: Settings › Agents

    public func agents() async throws -> [AgentInfo] {
        guard let b = await currentBroker() else { return [] }
        return try b.agents()
    }

    public func addAgent(label: String, client: AgentClient) async throws -> AgentInfo {
        guard let b = await currentBroker() else { throw VaultError.locked }
        return try b.addAgent(label: label, client: client, mayListAll: false, nowMs: now())
    }

    public func removeAgent(id: String) async throws {
        guard let b = await currentBroker() else { return }
        run(try b.removeAgent(agentId: id, nowMs: now()))
    }

    public func setMayListAll(id: String, _ allow: Bool) async throws {
        guard let b = await currentBroker() else { return }
        try b.setMayListAll(agentId: id, allow: allow, nowMs: now())
    }

    public func resume(id: String) async throws {
        guard let b = await currentBroker() else { return }
        try b.resume(agentId: id)
    }

    public func grants() async -> [AgentGrantInfo] {
        guard let b = await currentBroker() else { return [] }
        return (try? b.grants(nowMs: now())) ?? []
    }

    public func revoke(grant id: String) async {
        guard let b = await currentBroker() else { return }
        run((try? b.revoke(grantId: id, nowMs: now())) ?? [])
    }

    public func connections() async -> [AgentConnectionInfo] {
        guard let b = await currentBroker() else { return [] }
        return (try? b.connections()) ?? []
    }

    public func auditLog() async throws -> [AgentAuditRecord] {
        guard let b = await currentBroker() else { return [] }
        return try b.auditLog()
    }

    public func clearAuditLog() async throws {
        guard let b = await currentBroker() else { return }
        try b.clearAuditLog()
    }
}
#endif
