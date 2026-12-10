//! The MCP side: JSON-RPC 2.0 over stdio, one message per line (MCP stdio transport).
//!
//! Speaks both eras: the `initialize` handshake (2025-11-25 and earlier) and the per-request
//! `_meta` versions with `server/discover` (2026-07-28). Four tools, none of which returns a
//! secret: `list_credentials`, `request_access`, `fill_in_browser`, `totp_fill`.

use crate::link::{Link, LinkError};
use serde_json::{Map, Value, json};
use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const SERVER_NAME: &str = "keylet";
pub const LEGACY_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
pub const MODERN_VERSIONS: [&str; 1] = ["2026-07-28"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";

/// The tools and nothing else. A test pins this list: no tool that returns a secret, runs a
/// command or sends a request may appear here unnoticed (ADR 0009 §6, ADR 0012 §10).
pub const TOOL_NAMES: [&str; 4] = [
    "list_credentials",
    "request_access",
    "fill_in_browser",
    "totp_fill",
];

pub const INSTRUCTIONS: &str = "Keylet lets you sign in to websites with the user's saved logins \
without seeing any password. Flow: list_credentials(site) to find the login's ref; \
request_access(ref, purpose) and wait while the user approves in Keylet; open the site's sign-in \
page in the user's browser (the one with the Keylet extension) and make it the active tab; \
fill_in_browser(grant_id, origin); then submit the form. For a one-time code, ask with \
totp=true and call totp_fill on the code page. No tool returns a password, a code or a full \
username. Keylet's tools never give an agent a password, but an agent that controls the browser \
or has a shell on the user's account could still read a password Keylet fills.";

pub fn tools() -> Value {
    let origin_prop = json!({
        "type": "string",
        "description": "The exact https origin the user approved, as returned by request_access, e.g. https://github.com (no path)."
    });
    let grant_prop =
        json!({"type": "string", "description": "The grant_id returned by request_access."});
    json!([
        {
            "name": "list_credentials",
            "title": "List Keylet logins",
            "description": "List the user's saved logins by name and site, to find the `ref` to pass to request_access. Never returns passwords or codes; usernames are masked (o•••@g•••.com). Pass `site` (a host like github.com, or a URL) to list the logins for that site. Without `site`, Keylet asks the user once whether this agent may see the names of all their logins.",
            "inputSchema": {
                "type": "object",
                "properties": {"site": {"type": "string", "description": "A host (github.com) or URL to match logins against."}},
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
        },
        {
            "name": "request_access",
            "title": "Ask to use a login",
            "description": "Ask the user, in Keylet on their computer, for permission to sign in with one login. The user sees your purpose, picks the exact website and how long the permission lasts (one use, 15 minutes, or until Keylet locks), and approves with Touch ID or Windows Hello. Waits up to about a minute. Returns a grant_id and the approved origin, nothing secret. Set totp=true if the site will also ask for a one-time code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": {"type": "string", "description": "The login's ref from list_credentials."},
                    "purpose": {"type": "string", "description": "One short line the user will see: what you will do after signing in (at most 120 characters are shown)."},
                    "totp": {"type": "boolean", "description": "Also ask for the one-time code (2FA).", "default": false}
                },
                "required": ["ref", "purpose"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}
        },
        {
            "name": "fill_in_browser",
            "title": "Fill a sign-in form",
            "description": "Keylet fills the username and password into the sign-in form of the user's browser tab that is open on `origin`, through the Keylet browser extension. Only the top frame of a tab on exactly that https origin, only a form that posts to the same site over https. Returns whether it filled; never the password. Submit the form yourself afterwards.",
            "inputSchema": {
                "type": "object",
                "properties": {"grant_id": grant_prop, "origin": origin_prop},
                "required": ["grant_id", "origin"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}
        },
        {
            "name": "totp_fill",
            "title": "Fill a one-time code",
            "description": "Keylet fills the current one-time code (2FA) into the code field of the user's browser tab on `origin`. Needs a grant approved with totp=true. Returns whether it filled; never the code.",
            "inputSchema": {
                "type": "object",
                "properties": {"grant_id": grant_prop, "origin": origin_prop},
                "required": ["grant_id", "origin"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}
        }
    ])
}

/// What to tell the model for each error code from the app: what happened and what to do.
pub fn explain(code: &str) -> String {
    match code {
        "noapp" => "Keylet isn't running, or its Agent Bridge is off. Ask the user to open Keylet on this computer.".into(),
        "closed" => "The connection to Keylet ended (it quit or restarted). Any grants you had are gone; call request_access again.".into(),
        "locked" => "Keylet is locked. Ask the user to unlock Keylet, then try again.".into(),
        "unknown_agent" => "This agent isn't connected to Keylet (any more). Ask the user to connect it in Keylet › Settings › Agents.".into(),
        "version" => "This keylet-agent doesn't match the Keylet app. Ask the user to reconnect it in Keylet › Settings › Agents.".into(),
        "consent_denied" | "site_required" => "The user hasn't allowed this agent to list every login. Pass `site` (for example github.com) to list the logins for one site.".into(),
        "bad_site" => "That `site` isn't a host or URL Keylet understands. Pass something like github.com.".into(),
        "denied" => "The user denied the request or didn't answer within 60 seconds. Don't ask again for the same login unless the user tells you to.".into(),
        "paused" => "Keylet paused this agent because it asked too often. Only the user can resume it, in Keylet › Settings › Agents.".into(),
        "busy" => "Something is already waiting: at most 3 requests can wait for the user, and one fill per grant at a time. Wait for it to finish.".into(),
        "not_found" => "No login with that ref. Call list_credentials to find it.".into(),
        "no_https_site" => "That login has no https website, so Keylet won't fill it for an agent.".into(),
        "purpose_required" => "Give a short purpose: what you will do after signing in. The user sees it.".into(),
        "no_grant" => "That grant doesn't exist any more: used, expired, revoked, or Keylet locked. Call request_access again.".into(),
        "no_totp_grant" => "This grant doesn't cover the one-time code. Call request_access again with totp=true.".into(),
        "origin_mismatch" => "That origin isn't the one the user approved for this grant. Use exactly the origin request_access returned.".into(),
        "not_https" => "Keylet only fills for agents on https pages.".into(),
        "bad_origin" => "Pass the exact https origin only, like https://github.com (no path, no query).".into(),
        "rate_limited" => "Keylet allows 3 fills per site every 10 minutes, so the account doesn't get locked. Try again later.".into(),
        "no_browser" | "no_tab" => "No browser with the Keylet extension has a tab open on that origin right now. Open the sign-in page there, make it the active tab, then try again.".into(),
        "form_refused" => "Keylet refused to fill this form: it would send the password somewhere unsafe (a GET form, plain http, another site, or another window).".into(),
        "not_filled" => "Keylet found no field to fill on that page. Go to the sign-in (or code) form first.".into(),
        "presence_failed" => "That browser looks automated, so Keylet asked the user for Touch ID or Windows Hello for this fill, and it wasn't given.".into(),
        "refused" => "Keylet refused the fill: the tab wasn't on the approved origin any more.".into(),
        "timeout" => "Keylet didn't finish in time. Try again.".into(),
        other => format!("Keylet couldn't do that ({other})."),
    }
}

/// Shared output: one JSON-RPC message per line, never interleaved.
#[derive(Clone)]
pub struct Out(Arc<Mutex<Box<dyn Write + Send>>>);

impl Out {
    pub fn new(w: Box<dyn Write + Send>) -> Self {
        Self(Arc::new(Mutex::new(w)))
    }
    fn send(&self, msg: &Value) {
        let mut line = serde_json::to_vec(msg).unwrap_or_default();
        line.push(b'\n');
        let mut w = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.write_all(&line);
        let _ = w.flush();
    }
    fn result(&self, id: &Value, result: Value) {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "result": result}));
    }
    fn error(&self, id: &Value, code: i64, message: &str, data: Option<Value>) {
        let mut e = json!({"code": code, "message": message});
        if let Some(d) = data {
            e["data"] = d;
        }
        self.send(&json!({"jsonrpc": "2.0", "id": id, "error": e}));
    }
}

fn text_result(text: String, structured: Option<Value>, is_error: bool, modern: bool) -> Value {
    let mut r = json!({"content": [{"type": "text", "text": text}], "isError": is_error});
    if let Some(s) = structured {
        r["structuredContent"] = s;
    }
    if modern {
        r["resultType"] = json!("complete");
    }
    r
}

fn tool_error(code: &str, modern: bool) -> Value {
    text_result(explain(code), Some(json!({"error": code})), true, modern)
}

fn link_error(e: &LinkError) -> &'static str {
    match e {
        LinkError::NoApp => "noapp",
        LinkError::Closed => "closed",
        LinkError::Timeout => "timeout",
    }
}

/// Runs one tool against the app and shapes the result. Only fields this function names are
/// copied from the app's answer, so nothing else can reach the model.
pub fn call_tool(link: &Arc<Link>, name: &str, args: &Map<String, Value>, modern: bool) -> Value {
    let str_arg = |k: &str| args.get(k).and_then(Value::as_str);
    let (req, timeout) = match name {
        "list_credentials" => {
            let mut r = json!({"op": "list"});
            if let Some(s) = str_arg("site").filter(|s| !s.trim().is_empty()) {
                r["site"] = json!(s);
            }
            (r, Duration::from_secs(90))
        }
        "request_access" => {
            let (Some(r), Some(p)) = (str_arg("ref"), str_arg("purpose")) else {
                return text_result(
                    "request_access needs `ref` and `purpose`.".into(),
                    None,
                    true,
                    modern,
                );
            };
            let totp = args.get("totp").and_then(Value::as_bool).unwrap_or(false);
            (
                json!({"op": "request_access", "ref": r, "purpose": p, "totp": totp}),
                Duration::from_secs(120),
            )
        }
        "fill_in_browser" | "totp_fill" => {
            let (Some(g), Some(o)) = (str_arg("grant_id"), str_arg("origin")) else {
                return text_result(
                    format!("{name} needs `grant_id` and `origin`."),
                    None,
                    true,
                    modern,
                );
            };
            let op = if name == "totp_fill" {
                "totp_fill"
            } else {
                "fill"
            };
            (
                json!({"op": op, "grant_id": g, "origin": o}),
                Duration::from_secs(150),
            )
        }
        _ => return text_result(format!("Unknown tool {name}."), None, true, modern),
    };
    let answer = match link.request(req, timeout) {
        Ok(a) => a,
        Err(e) => return tool_error(link_error(&e), modern),
    };
    if answer.get("ok") != Some(&Value::Bool(true)) {
        let code = answer
            .get("err")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        return tool_error(code, modern);
    }
    let s = |k: &str| {
        answer
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    match name {
        "list_credentials" => {
            let items: Vec<Value> = answer
                .get("items")
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .map(|r| {
                            json!({
                                "ref": r.get("ref").and_then(Value::as_str).unwrap_or_default(),
                                "title": r.get("title").and_then(Value::as_str).unwrap_or_default(),
                                "site": r.get("site").and_then(Value::as_str).unwrap_or_default(),
                                "username_hint": r.get("username_hint").and_then(Value::as_str).unwrap_or_default(),
                                "has_totp": r.get("has_totp").and_then(Value::as_bool).unwrap_or(false),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let truncated = answer
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let text = if items.is_empty() {
                "No matching logins.".to_owned()
            } else {
                let lines: Vec<String> = items
                    .iter()
                    .map(|i| {
                        format!(
                            "- {} ({}) ref={} user={}{}",
                            i["title"].as_str().unwrap_or_default(),
                            i["site"].as_str().unwrap_or_default(),
                            i["ref"].as_str().unwrap_or_default(),
                            i["username_hint"].as_str().unwrap_or_default(),
                            if i["has_totp"] == true {
                                " [has one-time code]"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                format!("{} login(s):\n{}", items.len(), lines.join("\n"))
            };
            text_result(
                text,
                Some(json!({"items": items, "truncated": truncated})),
                false,
                modern,
            )
        }
        "request_access" => {
            let totp = answer.get("totp").and_then(Value::as_bool).unwrap_or(false);
            let mut sc = json!({
                "grant_id": s("grant_id"),
                "origin": s("origin"),
                "scope": s("scope"),
                "item": s("item"),
                "password": true,
                "totp": totp,
            });
            if let Some(t) = answer.get("expires_ms").and_then(Value::as_u64) {
                sc["expires_ms"] = json!(t);
            }
            let text = format!(
                "Approved: {} on {} ({}{}). Open {} in the browser with the Keylet extension, then call fill_in_browser with grant_id {}.",
                s("item"),
                s("origin"),
                s("scope").replace('_', " "),
                if totp { ", with the one-time code" } else { "" },
                s("origin"),
                s("grant_id"),
            );
            text_result(text, Some(sc), false, modern)
        }
        _ => {
            let what = if name == "totp_fill" {
                "the one-time code"
            } else {
                "the username and password"
            };
            let text = format!(
                "Keylet filled {what} for {} on {}. Submit the form to continue.",
                s("item"),
                s("origin")
            );
            text_result(
                text,
                Some(json!({"filled": true, "origin": s("origin"), "item": s("item")})),
                false,
                modern,
            )
        }
    }
}

/// The modern era's per-request version, if the request carries one.
fn modern_version(params: Option<&Value>) -> Option<String> {
    params?
        .get("_meta")?
        .get(META_VERSION)?
        .as_str()
        .map(str::to_owned)
}

fn server_info() -> Value {
    json!({"name": SERVER_NAME, "title": "Keylet", "version": env!("CARGO_PKG_VERSION")})
}

/// Serves MCP on `input`/`out` until `input` ends.
pub fn serve(input: impl BufRead, out: Out, link: Arc<Link>) {
    for line in input.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            out.error(&Value::Null, -32700, "Parse error", None);
            continue;
        };
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            continue; // a response to something we never send: ignore
        };
        let id = msg.get("id").cloned();
        let params = msg.get("params");
        let Some(id) = id else {
            continue; // notifications: initialized, cancelled, …
        };
        let modern = modern_version(params);
        if let Some(v) = &modern {
            if !MODERN_VERSIONS.contains(&v.as_str()) {
                out.error(
                    &id,
                    -32022,
                    "Unsupported protocol version",
                    Some(json!({"supported": MODERN_VERSIONS, "requested": v})),
                );
                continue;
            }
            if let Some(name) = params
                .and_then(|p| p.get("_meta"))
                .and_then(|m| m.get(META_CLIENT))
                .and_then(|c| c.get("name"))
                .and_then(Value::as_str)
            {
                link.set_client(name);
            }
        }
        let is_modern = modern.is_some();
        let complete = |mut r: Value| {
            if is_modern {
                r["resultType"] = json!("complete");
            }
            r
        };
        match method {
            "initialize" => {
                let asked = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .unwrap_or(LEGACY_VERSIONS[0]);
                let version = if LEGACY_VERSIONS.contains(&asked) {
                    asked
                } else {
                    LEGACY_VERSIONS[0]
                };
                if let Some(c) = params.and_then(|p| p.get("clientInfo")) {
                    let n = c.get("name").and_then(Value::as_str).unwrap_or_default();
                    let v = c.get("version").and_then(Value::as_str).unwrap_or_default();
                    link.set_client(format!("{n} {v}").trim());
                }
                out.result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": server_info(),
                        "instructions": INSTRUCTIONS,
                    }),
                );
            }
            "server/discover" => out.result(
                &id,
                json!({
                    "resultType": "complete",
                    "supportedVersions": MODERN_VERSIONS,
                    "capabilities": {"tools": {}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": server_info()},
                    "instructions": INSTRUCTIONS,
                }),
            ),
            "ping" => out.result(&id, complete(json!({}))),
            "tools/list" => out.result(&id, complete(json!({"tools": tools()}))),
            "tools/call" => {
                let name = params
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if !TOOL_NAMES.contains(&name.as_str()) {
                    out.error(&id, -32602, &format!("Unknown tool: {name}"), None);
                    continue;
                }
                let args = params
                    .and_then(|p| p.get("arguments"))
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let (out, link) = (out.clone(), Arc::clone(&link));
                // A request_access waits for the owner; other calls keep flowing meanwhile.
                std::thread::spawn(move || {
                    let r = call_tool(&link, &name, &args, is_modern);
                    out.result(&id, r);
                });
            }
            _ => out.error(&id, -32601, "Method not found", None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tool_surface_is_pinned() {
        let t = tools();
        let names: Vec<&str> = t
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, TOOL_NAMES);
        for tool in t.as_array().unwrap() {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            let desc = tool["description"].as_str().unwrap();
            assert!(!desc.is_empty() && desc.len() < 600);
        }
        // Nothing that reads, runs or sends.
        let all = serde_json::to_string(&t).unwrap();
        for banned in [
            "get_password",
            "run_with_secret",
            "http_request",
            "type_into_app",
            "evaluate",
        ] {
            assert!(!all.contains(banned), "{banned}");
        }
    }

    #[test]
    fn every_error_has_advice() {
        for code in [
            "noapp",
            "locked",
            "unknown_agent",
            "consent_denied",
            "denied",
            "paused",
            "busy",
            "no_grant",
            "no_totp_grant",
            "origin_mismatch",
            "rate_limited",
            "no_browser",
            "form_refused",
            "presence_failed",
        ] {
            assert!(
                !explain(code).contains(&format!("({code})")),
                "{code} has no advice"
            );
        }
        assert!(explain("weird").contains("(weird)"));
    }
}
