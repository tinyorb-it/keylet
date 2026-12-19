//! The MCP config Settings › Agents › Connect shows and, after the owner says so, writes (ADR 0009
//! section 2). A port of the Mac's `AgentConfigWriter`: the same entry, the same merge rules, the
//! same wording, with Windows paths.
//!
//! Settings shows the exact text and the file first; nothing is written until the owner confirms
//! and picks the file in the system's save dialog. Everything else in the file is kept as it was.
//! These functions take their paths as arguments, so tests never touch a real client config.

use crate::error::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

/// The MCP clients Connect knows how to set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
}

impl Target {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "claude_code" => Some(Self::ClaudeCode),
            "claude_desktop" => Some(Self::ClaudeDesktop),
            "cursor" => Some(Self::Cursor),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Cursor => "Cursor",
        }
    }

    pub fn client(self) -> keylet_ffi::AgentClient {
        match self {
            Self::ClaudeCode => keylet_ffi::AgentClient::ClaudeCode,
            Self::ClaudeDesktop => keylet_ffi::AgentClient::ClaudeDesktop,
            Self::Cursor => keylet_ffi::AgentClient::Cursor,
        }
    }

    pub fn from_client(c: keylet_ffi::AgentClient) -> Option<Self> {
        match c {
            keylet_ffi::AgentClient::ClaudeCode => Some(Self::ClaudeCode),
            keylet_ffi::AgentClient::ClaudeDesktop => Some(Self::ClaudeDesktop),
            keylet_ffi::AgentClient::Cursor => Some(Self::Cursor),
            keylet_ffi::AgentClient::Other => None,
        }
    }

    /// The client's config file. `home` is the user profile (`%USERPROFILE%`), `roaming` the
    /// roaming app data (`%APPDATA%`).
    pub fn config_path(self, home: &Path, roaming: &Path) -> PathBuf {
        match self {
            Self::ClaudeCode => home.join(".claude.json"),
            Self::ClaudeDesktop => roaming.join("Claude").join("claude_desktop_config.json"),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
        }
    }
}

/// The user profile and the roaming app data folder, from the environment.
pub fn user_dirs() -> Option<(PathBuf, PathBuf)> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())?;
    let roaming = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("AppData").join("Roaming"));
    Some((home, roaming))
}

/// The helper, `keylet-agent(.exe)`, which sits next to this app.
pub fn helper_path() -> PathBuf {
    let name = if cfg!(windows) {
        "keylet-agent.exe"
    } else {
        "keylet-agent"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// One `mcpServers` entry: starts `keylet-agent --agent <id>`.
pub fn entry(target: Target, helper: &str, agent_id: &str) -> Value {
    let mut e = Map::new();
    e.insert("command".into(), json!(helper));
    e.insert("args".into(), json!(["--agent", agent_id]));
    if target == Target::ClaudeCode {
        e.insert("type".into(), json!("stdio"));
    }
    Value::Object(e)
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".to_owned())
}

/// The exact text Settings shows: the entry inside `mcpServers`, as it will appear in the file.
pub fn snippet(target: Target, helper: &str, agent_id: &str) -> String {
    pretty(&json!({"mcpServers": {"keylet": entry(target, helper, agent_id)}}))
}

/// The one-line alternative for Claude Code.
pub fn claude_command(helper: &str, agent_id: &str) -> String {
    format!("claude mcp add --scope user keylet -- \"{helper}\" --agent {agent_id}")
}

/// Why a file wasn't changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// The file isn't a JSON object (or its `mcpServers` isn't): Keylet won't guess how to change it.
    NotAnObject,
}

/// `existing` with the entry added under `mcpServers`. An entry for this agent id is replaced in
/// place; another server already called `keylet` is kept and the new one becomes `keylet-2`,
/// `keylet-3`… Returns the new file and the name used.
pub fn merged(
    existing: Option<&[u8]>,
    target: Target,
    helper: &str,
    agent_id: &str,
) -> Result<(String, String), ConfigError> {
    let mut root = Map::new();
    if let Some(bytes) = existing {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        if !bytes.iter().all(u8::is_ascii_whitespace) {
            match serde_json::from_slice::<Value>(bytes) {
                Ok(Value::Object(o)) => root = o,
                _ => return Err(ConfigError::NotAnObject),
            }
        }
    }
    let mut servers = match root.remove("mcpServers") {
        None => Map::new(),
        Some(Value::Object(s)) => s,
        Some(_) => return Err(ConfigError::NotAnObject),
    };
    let mine = servers
        .iter()
        .find(|(_, v)| {
            v.get("args")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(agent_id)))
        })
        .map(|(k, _)| k.clone());
    let mut name = mine.clone().unwrap_or_else(|| "keylet".to_owned());
    let mut n = 2;
    while mine.is_none() && servers.contains_key(&name) {
        name = format!("keylet-{n}");
        n += 1;
    }
    servers.insert(name.clone(), entry(target, helper, agent_id));
    root.insert("mcpServers".into(), Value::Object(servers));
    let mut text = pretty(&Value::Object(root));
    text.push('\n');
    Ok((text, name))
}

/// Writes the merged file at `path` (creating its folder), through a temporary file in the same
/// folder, so a client reading the config never sees half of it. Returns the server name used.
pub fn write(path: &Path, target: Target, helper: &str, agent_id: &str) -> ApiResult<String> {
    if !path.is_absolute() || path.extension().and_then(|e| e.to_str()) != Some("json") {
        return Err(ApiError::bad_request(
            "Choose the client's JSON config file.",
        ));
    }
    let existing = match std::fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            return Err(ApiError::bad_request(
                "Keylet couldn't read that file, so it wasn't changed. Copy the entry and add it yourself.",
            ));
        }
    };
    let (text, name) = merged(existing.as_deref(), target, helper, agent_id).map_err(|_| {
        ApiError::bad_request(
            "That file isn't the JSON Keylet expected, so it wasn't changed. Copy the entry and add it yourself.",
        )
    })?;
    let dir = path
        .parent()
        .ok_or_else(|| ApiError::bad_request("Choose the client's JSON config file."))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.keylet-{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("mcp"),
        std::process::id()
    ));
    let done = std::fs::write(&tmp, text.as_bytes()).and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELPER: &str = r"C:\Users\me\AppData\Local\Keylet\keylet-agent.exe";
    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_config_files_are_where_the_clients_keep_them() {
        let home = Path::new(r"C:\Users\me");
        let roaming = Path::new(r"C:\Users\me\AppData\Roaming");
        assert_eq!(
            Target::ClaudeCode.config_path(home, roaming),
            home.join(".claude.json")
        );
        assert_eq!(
            Target::ClaudeDesktop.config_path(home, roaming),
            roaming.join("Claude").join("claude_desktop_config.json")
        );
        assert_eq!(
            Target::Cursor.config_path(home, roaming),
            home.join(".cursor").join("mcp.json")
        );
        assert_eq!(Target::parse("claude_code"), Some(Target::ClaudeCode));
        assert_eq!(Target::parse("nope"), None);
    }

    #[test]
    fn the_snippet_is_the_exact_entry_with_windows_paths_escaped() {
        let s = snippet(Target::ClaudeCode, HELPER, ID);
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            v["mcpServers"]["keylet"],
            json!({"command": HELPER, "args": ["--agent", ID], "type": "stdio"})
        );
        // The backslashes of the path are escaped in the text, so pasting it works.
        assert!(s.contains(r"C:\\Users\\me\\AppData\\Local\\Keylet\\keylet-agent.exe"));
        // Only Claude Code takes a `type`.
        let d: Value = serde_json::from_str(&snippet(Target::Cursor, HELPER, ID)).unwrap();
        assert!(d["mcpServers"]["keylet"].get("type").is_none());
        assert_eq!(
            claude_command(HELPER, ID),
            format!("claude mcp add --scope user keylet -- \"{HELPER}\" --agent {ID}")
        );
    }

    #[test]
    fn merging_keeps_everything_else_and_never_clobbers() {
        // No file, an empty file, a BOM: a fresh config.
        for existing in [None, Some(&b""[..]), Some(&b"  \r\n"[..])] {
            let (text, name) = merged(existing, Target::Cursor, HELPER, ID).unwrap();
            assert_eq!(name, "keylet");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["mcpServers"]["keylet"]["args"], json!(["--agent", ID]));
        }
        let with_bom = b"\xEF\xBB\xBF{\"theme\":\"dark\"}";
        let (text, _) = merged(Some(with_bom), Target::Cursor, HELPER, ID).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["theme"],
            "dark"
        );

        // Other keys and other servers stay; another "keylet" is kept and ours is keylet-2.
        let old = br#"{"numStartups": 42, "mcpServers": {"keylet": {"command": "other"}, "fs": {"command": "x"}}}"#;
        let (text, name) = merged(Some(old), Target::ClaudeCode, HELPER, ID).unwrap();
        assert_eq!(name, "keylet-2");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["numStartups"], 42);
        assert_eq!(v["mcpServers"]["keylet"]["command"], "other");
        assert_eq!(v["mcpServers"]["fs"]["command"], "x");
        assert_eq!(v["mcpServers"]["keylet-2"]["args"], json!(["--agent", ID]));
        // Merging again for the same agent replaces its own entry in place.
        let (again, name) = merged(Some(text.as_bytes()), Target::ClaudeCode, HELPER, ID).unwrap();
        assert_eq!(name, "keylet-2");
        assert_eq!(
            serde_json::from_str::<Value>(&again).unwrap(),
            v,
            "the same agent twice changes nothing"
        );
        // A second agent gets its own name.
        let other = "f".repeat(32);
        let (_, name) = merged(Some(text.as_bytes()), Target::ClaudeCode, HELPER, &other).unwrap();
        assert_eq!(name, "keylet-3");

        // Not JSON, not an object, or `mcpServers` of the wrong type: refused, nothing to write.
        for bad in [
            &b"not json"[..],
            b"[1,2]",
            br#"{"mcpServers": []}"#,
            b"null",
        ] {
            assert_eq!(
                merged(Some(bad), Target::Cursor, HELPER, ID).unwrap_err(),
                ConfigError::NotAnObject,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn writing_is_atomic_creates_folders_and_refuses_what_it_cannot_merge() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".cursor").join("mcp.json");
        let name = write(&file, Target::Cursor, HELPER, ID).unwrap();
        assert_eq!(name, "keylet");
        let v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(v["mcpServers"]["keylet"]["command"], HELPER);
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");

        // A file that isn't ours to merge is not touched.
        let junk = dir.path().join("junk.json");
        std::fs::write(&junk, b"{ this is not json").unwrap();
        let e = write(&junk, Target::Cursor, HELPER, ID).unwrap_err();
        assert_eq!(e.code, "bad_request");
        assert_eq!(std::fs::read(&junk).unwrap(), b"{ this is not json");
        // Not a .json file, or a relative path: refused before anything is read.
        for bad in [dir.path().join("x.txt"), PathBuf::from("mcp.json")] {
            assert_eq!(
                write(&bad, Target::Cursor, HELPER, ID).unwrap_err().code,
                "bad_request"
            );
        }
        assert!(!dir.path().join("x.txt").exists());
    }
}
