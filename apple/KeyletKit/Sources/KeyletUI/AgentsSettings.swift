#if os(macOS)
import AppKit
import SwiftUI
import KeyletKit

/// What Settings › Agents shows, read from the Agent Bridge (ADR 0009).
@MainActor @Observable
public final class AgentsModel {
    public let bridge: AgentBridge
    public private(set) var agents: [AgentInfo] = []
    public private(set) var grants: [AgentGrantInfo] = []
    public private(set) var connections: [AgentConnectionInfo] = []
    public private(set) var log: [AgentAuditRecord] = []
    public var error: String?

    public init(bridge: AgentBridge) { self.bridge = bridge }

    public func refresh() async {
        agents = (try? await bridge.agents()) ?? []
        grants = await bridge.grants()
        connections = await bridge.connections()
        log = (try? await bridge.auditLog()) ?? []
    }

    public func isConnected(_ agent: AgentInfo) -> Bool { connections.contains { $0.agentId == agent.id } }

    public func connect(label: String, target: AgentConfigTarget) async -> AgentInfo? {
        do {
            let a = try await bridge.addAgent(label: label, client: target.client)
            await refresh()
            return a
        } catch {
            self.error = "Unlock Keylet to connect an agent."
            return nil
        }
    }

    public func disconnect(_ agent: AgentInfo) async {
        try? await bridge.removeAgent(id: agent.id)
        await refresh()
    }

    public func setMayListAll(_ agent: AgentInfo, _ on: Bool) async {
        try? await bridge.setMayListAll(id: agent.id, on)
        await refresh()
    }

    public func resume(_ agent: AgentInfo) async {
        try? await bridge.resume(id: agent.id)
        await refresh()
    }

    public func revoke(_ grant: AgentGrantInfo) async {
        await bridge.revoke(grant: grant.id)
        await refresh()
    }

    public func clearLog() async {
        try? await bridge.clearAuditLog()
        await refresh()
    }
}

struct AgentsSettings: View {
    let agents: AgentsModel
    @State private var connecting = false
    @State private var showLog = false

    var body: some View {
        SettingsCard(title: "Agents") {
            SettingsRow(
                symbol: "sparkles", hue: SettingsHue.indigo, title: "AI agents",
                detail: AgentBridge.promise
            ) {
                SettingsActionButton(title: "Connect an Agent…", identifier: "settings.agents.connect") { connecting = true }
            }
            ForEach(agents.agents, id: \.id) { a in agentRow(a) }
            ForEach(agents.grants, id: \.id) { g in grantRow(g) }
            SettingsDisclosureRow(
                symbol: "list.bullet.rectangle", hue: SettingsHue.teal, title: "Activity",
                detail: agents.log.isEmpty ? "Nothing yet." : "\(agents.log.count) entries, kept on this Mac, encrypted.",
                expanded: $showLog
            ) {
                EmptyView()
            } drawer: {
                AgentLogView(agents: agents)
            }
        }
        .sheet(isPresented: $connecting) { ConnectAgentSheet(agents: agents) }
        .task {
            await agents.refresh()
            // Grants expire and connections come and go: keep the page current while it's open.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                await agents.refresh()
            }
        }
    }

    private func agentRow(_ a: AgentInfo) -> some View {
        let status = a.paused ? "Paused: asked too often" : (agents.isConnected(a) ? "Connected now" : "Not running")
        return SettingsRow(symbol: "cpu", hue: SettingsHue.purple, title: a.label, detail: status) {
            HStack(spacing: KeyletTokens.Spacing.sm) {
                Toggle("May list all logins", isOn: Binding(
                    get: { a.mayListAll }, set: { on in Task { await agents.setMayListAll(a, on) } }))
                    .toggleStyle(.checkbox)
                    .help("Without this, the agent must name a site, or ask once per connection.")
                if a.paused {
                    SettingsActionButton(title: "Resume") { Task { await agents.resume(a) } }
                }
                SettingsActionButton(title: "Disconnect", identifier: "settings.agents.disconnect") {
                    Task { await agents.disconnect(a) }
                }
            }
        }
    }

    private func grantRow(_ g: AgentGrantInfo) -> some View {
        let scope: String = switch g.scope {
        case .oneUse: "one use"
        case .fifteenMinutes: "15 minutes"
        case .session: "until Keylet locks"
        }
        let what = g.totp ? "login and code" : "login"
        return SettingsRow(
            symbol: "checkmark.shield", hue: SettingsHue.green, title: "\(g.agentLabel): \(g.itemTitle)",
            detail: "\(g.origin) · \(what) · \(scope)"
        ) {
            SettingsActionButton(title: "Revoke", identifier: "settings.agents.revoke") { Task { await agents.revoke(g) } }
        }
    }
}

struct AgentLogView: View {
    let agents: AgentsModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(agents.log.prefix(100).enumerated()), id: \.offset) { _, e in
                HStack(alignment: .firstTextBaseline, spacing: KeyletTokens.Spacing.sm) {
                    Text(Date(timeIntervalSince1970: Double(e.atMs) / 1000), format: .dateTime.month().day().hour().minute())
                        .foregroundStyle(KeyletInk2()).frame(width: 110, alignment: .leading)
                    Text([e.agentLabel, e.action, e.itemTitle, e.origin].filter { !$0.isEmpty }.joined(separator: " · "))
                        .foregroundStyle(KeyletTokens.Colors.ink).lineLimit(1).truncationMode(.middle)
                }
                .keyletType(KeyletTokens.Typography.body)
            }
            if !agents.log.isEmpty {
                Button("Clear Activity") { Task { await agents.clearLog() } }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
            }
        }
    }
}

/// Connect an agent: name it, pick its app, then see the exact config and choose whether Keylet writes it.
struct ConnectAgentSheet: View {
    let agents: AgentsModel
    @Environment(\.dismiss) private var dismiss
    @State private var label = "Claude Code"
    @State private var target = AgentConfigTarget.claudeCode
    @State private var agent: AgentInfo?
    @State private var confirmWrite = false
    @State private var result: String?

    private var helper: String { AgentConfigWriter.helperPath() }
    private var path: URL { target.configURL(home: AgentConfigWriter.realHome) }

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Connect an Agent").keyletType(KeyletTokens.Typography.headline)
            Text(AgentBridge.promise).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            if let agent { config(agent) } else { form }
        }
        .padding(KeyletTokens.Spacing.lg)
        .frame(width: 560)
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Picker("App", selection: $target) {
                ForEach(AgentConfigTarget.allCases) { Text($0.name).tag($0) }
            }
            .onChange(of: target) { old, new in if label == old.name { label = new.name } }
            TextField("Name shown in prompts", text: $label).textFieldStyle(.roundedBorder)
            if let e = agents.error { Text(e).foregroundStyle(KeyletTokens.Colors.warn) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(KeyletButtonStyle()).fixedSize()
                Button("Connect") {
                    Task { agent = await agents.connect(label: label, target: target) }
                }
                .keyletPrimaryButton()
                .disabled(label.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }

    private func config(_ agent: AgentInfo) -> some View {
        let snippet = AgentConfigWriter.snippet(target, helper: helper, agentID: agent.id)
        return VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Add this to \(target.name)'s MCP settings in \(path.path):")
                .keyletType(KeyletTokens.Typography.body).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                Text(snippet).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 140)
            .padding(KeyletTokens.Spacing.sm)
            .background(KeyletFill(), in: RoundedRectangle(cornerRadius: 8))
            if target == .claudeCode {
                Text("Or run in Terminal:").keyletType(KeyletTokens.Typography.body)
                Text(AgentConfigWriter.claudeCommand(helper: helper, agentID: agent.id))
                    .font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
            if let result { Text(result).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2()) }
            HStack {
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(snippet, forType: .string)
                }
                .buttonStyle(KeyletButtonStyle()).fixedSize()
                Button("Add to \(target.name)…") { confirmWrite = true }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                Spacer()
                Button("Done") { dismiss() }.keyletPrimaryButton()
            }
        }
        .confirmationDialog(
            "Add Keylet to \(target.name)?", isPresented: $confirmWrite, titleVisibility: .visible
        ) {
            Button("Choose File and Add") { write(agent) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Keylet adds the entry above to \(path.path). Nothing else in the file changes. You confirm the file next.")
        }
    }

    /// The save panel is the owner's go-ahead and what lets the sandboxed app write the file.
    private func write(_ agent: AgentInfo) {
        let panel = NSSavePanel()
        panel.directoryURL = path.deletingLastPathComponent()
        panel.nameFieldStringValue = path.lastPathComponent
        panel.showsHiddenFiles = true
        panel.canCreateDirectories = true
        panel.prompt = "Add"
        panel.message = "Keylet adds its entry to this file and keeps everything else."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let name = try AgentConfigWriter.write(to: url, target: target, helper: helper, agentID: agent.id)
            result = "Added “\(name)” to \(url.path). Restart \(target.name) to load it."
        } catch AgentConfigWriter.WriteError.notAnObject {
            result = "That file isn't the JSON Keylet expected, so it wasn't changed. Copy the entry and add it yourself."
        } catch {
            result = "Keylet couldn't write that file: \(error.localizedDescription)"
        }
    }
}
#endif
