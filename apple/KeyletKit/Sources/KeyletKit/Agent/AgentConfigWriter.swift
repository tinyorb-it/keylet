import Foundation

/// The MCP clients Settings › Agents › Connect knows how to set up (ADR 0009).
public enum AgentConfigTarget: String, CaseIterable, Sendable, Identifiable {
    case claudeCode, claudeDesktop, cursor
    public var id: String { rawValue }

    public var name: String {
        switch self {
        case .claudeCode: "Claude Code"
        case .claudeDesktop: "Claude Desktop"
        case .cursor: "Cursor"
        }
    }

    public var client: AgentClient {
        switch self {
        case .claudeCode: .claudeCode
        case .claudeDesktop: .claudeDesktop
        case .cursor: .cursor
        }
    }

    /// The client's config file, under `home` (the real home, not the sandbox container).
    public func configURL(home: URL) -> URL {
        switch self {
        case .claudeCode: home.appending(path: ".claude.json")
        case .claudeDesktop: home.appending(path: "Library/Application Support/Claude/claude_desktop_config.json")
        case .cursor: home.appending(path: ".cursor/mcp.json")
        }
    }
}

/// Builds and writes the MCP server entry that starts `keylet-agent --agent <id>`. Settings shows the exact text and
/// the file first, and writes only after the owner says so (through a save panel, which is also what lets the
/// sandboxed app write there). Everything else in the file is kept as it was.
public enum AgentConfigWriter {
    public enum WriteError: Error, Equatable {
        /// The file isn't a JSON object (or its `mcpServers` isn't): Keylet won't guess how to change it.
        case notAnObject
    }

    /// The user's real home folder. The app is sandboxed, so `NSHomeDirectory()` is its container.
    public static var realHome: URL {
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
    }

    /// Where the app embeds the helper.
    public static func helperPath(appBundle: URL = Bundle.main.bundleURL) -> String {
        appBundle.appending(path: "Contents/Helpers/keylet-agent").path
    }

    /// One `mcpServers` entry.
    public static func entry(_ target: AgentConfigTarget, helper: String, agentID: String) -> [String: Any] {
        var e: [String: Any] = ["command": helper, "args": ["--agent", agentID]]
        if target == .claudeCode { e["type"] = "stdio" }
        return e
    }

    /// The exact text Settings shows: the entry inside `mcpServers`, as it will appear in the file.
    public static func snippet(_ target: AgentConfigTarget, helper: String, agentID: String, name: String = "keylet") -> String {
        json(["mcpServers": [name: entry(target, helper: helper, agentID: agentID)]])
    }

    /// The one-line alternative for Claude Code.
    public static func claudeCommand(helper: String, agentID: String, name: String = "keylet") -> String {
        "claude mcp add --scope user \(name) -- \"\(helper)\" --agent \(agentID)"
    }

    /// `existing` with the entry added under `mcpServers`. An entry for this agent id is replaced in place; another
    /// server already called `keylet` is kept and the new one becomes `keylet-2`, `keylet-3`… Returns the new file
    /// and the name used.
    public static func merged(
        _ existing: Data?, target: AgentConfigTarget, helper: String, agentID: String
    ) throws -> (data: Data, name: String) {
        var root: [String: Any] = [:]
        if let existing, !existing.allSatisfy({ $0 == 0x20 || $0 == 0x0a || $0 == 0x0d || $0 == 0x09 }) {
            guard let obj = (try? JSONSerialization.jsonObject(with: existing)) as? [String: Any] else {
                throw WriteError.notAnObject
            }
            root = obj
        }
        var servers: [String: Any] = [:]
        if let s = root["mcpServers"] {
            guard let s = s as? [String: Any] else { throw WriteError.notAnObject }
            servers = s
        }
        let mine = servers.first { (_, v) in
            ((v as? [String: Any])?["args"] as? [String]).map { $0.contains(agentID) } ?? false
        }?.key
        var name = mine ?? "keylet"
        var n = 2
        while mine == nil, servers[name] != nil {
            name = "keylet-\(n)"
            n += 1
        }
        servers[name] = entry(target, helper: helper, agentID: agentID)
        root["mcpServers"] = servers
        return (Data(json(root).utf8), name)
    }

    /// Writes the merged file at `url` (creating its folder), atomically. Returns the server name used.
    @discardableResult
    public static func write(
        to url: URL, target: AgentConfigTarget, helper: String, agentID: String
    ) throws -> String {
        let existing = try? Data(contentsOf: url)
        let (data, name) = try merged(existing, target: target, helper: helper, agentID: agentID)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
        return name
    }

    private static func json(_ obj: Any) -> String {
        guard let d = try? JSONSerialization.data(
            withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return "{}" }
        return String(decoding: d, as: UTF8.self)
    }
}
