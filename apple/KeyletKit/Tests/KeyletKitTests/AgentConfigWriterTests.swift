import Foundation
import Testing
@testable import KeyletKit

/// Settings › Agents › Connect writes MCP config. Only ever into a temporary HOME here.
@Suite struct AgentConfigWriterTests {
    let helper = "/Applications/Keylet.app/Contents/Helpers/keylet-agent"
    let id = String(repeating: "ab", count: 16)

    func tempHome() throws -> URL {
        let u = FileManager.default.temporaryDirectory.appending(path: "keylet-home-\(UUID().uuidString)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }

    func read(_ url: URL) throws -> [String: Any] {
        try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    @Test func pathsAndSnippet() {
        let home = URL(fileURLWithPath: "/Users/x")
        #expect(AgentConfigTarget.claudeCode.configURL(home: home).path == "/Users/x/.claude.json")
        #expect(AgentConfigTarget.claudeDesktop.configURL(home: home).path
            == "/Users/x/Library/Application Support/Claude/claude_desktop_config.json")
        #expect(AgentConfigTarget.cursor.configURL(home: home).path == "/Users/x/.cursor/mcp.json")
        let s = AgentConfigWriter.snippet(.claudeCode, helper: helper, agentID: id)
        #expect(s.contains("\"command\" : \"\(helper)\""))
        #expect(s.contains("\"type\" : \"stdio\""))
        #expect(!AgentConfigWriter.snippet(.cursor, helper: helper, agentID: id).contains("stdio"))
        #expect(AgentConfigWriter.claudeCommand(helper: helper, agentID: id)
            == "claude mcp add --scope user keylet -- \"\(helper)\" --agent \(id)")
        #expect(!AgentConfigWriter.realHome.path.contains("/Library/Containers/"))
    }

    @Test func writesIntoAnEmptyHome() throws {
        let home = try tempHome()
        defer { try? FileManager.default.removeItem(at: home) }
        for t in AgentConfigTarget.allCases {
            let url = t.configURL(home: home)
            #expect(try AgentConfigWriter.write(to: url, target: t, helper: helper, agentID: id) == "keylet")
            let e = try #require((try read(url)["mcpServers"] as? [String: Any])?["keylet"] as? [String: Any])
            #expect(e["command"] as? String == helper)
            #expect(e["args"] as? [String] == ["--agent", id])
        }
    }

    @Test func keepsEverythingElseAndReplacesOnlyItsOwnEntry() throws {
        let home = try tempHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let url = AgentConfigTarget.claudeCode.configURL(home: home)
        let before = #"{"numStartups": 42, "projects": {"/x": {"allowedTools": []}}, "mcpServers": {"keylet": {"command": "/other/keylet"}, "github": {"command": "gh"}}}"#
        try Data(before.utf8).write(to: url)
        // Another `keylet` exists: this agent becomes keylet-2.
        #expect(try AgentConfigWriter.write(to: url, target: .claudeCode, helper: helper, agentID: id) == "keylet-2")
        var obj = try read(url)
        #expect(obj["numStartups"] as? Int == 42)
        #expect(obj["projects"] != nil)
        var servers = try #require(obj["mcpServers"] as? [String: Any])
        #expect(Set(servers.keys) == ["keylet", "keylet-2", "github"])
        #expect((servers["keylet"] as? [String: Any])?["command"] as? String == "/other/keylet")
        // Writing again for the same agent replaces its entry, no keylet-3.
        #expect(try AgentConfigWriter.write(to: url, target: .claudeCode, helper: "/new/keylet-agent", agentID: id) == "keylet-2")
        obj = try read(url)
        servers = try #require(obj["mcpServers"] as? [String: Any])
        #expect(servers.count == 3)
        #expect((servers["keylet-2"] as? [String: Any])?["command"] as? String == "/new/keylet-agent")
    }

    @Test func refusesFilesItDoesNotUnderstand() throws {
        for bad in ["[1,2]", "not json", #"{"mcpServers": []}"#] {
            #expect(throws: AgentConfigWriter.WriteError.notAnObject) {
                try AgentConfigWriter.merged(Data(bad.utf8), target: .cursor, helper: helper, agentID: id)
            }
        }
        #expect(try AgentConfigWriter.merged(Data("  \n".utf8), target: .cursor, helper: helper, agentID: id).name == "keylet")
    }
}
