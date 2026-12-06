//! End to end: the real `keylet-agent` binary, driven over stdio as an MCP client would, against
//! a test app instance (the same `AgentBroker` the Mac app uses, on a throwaway vault) listening
//! on a temporary socket. The test app approves every prompt and plays the browser extension
//! (route → agent_fill → agent_result). Asserts the whole MCP transcript holds no secret.
#![cfg(unix)]

use keylet_ffi::{
    AgentBroker, AgentClient, AgentDecision, AgentEffect, AgentPeer, AgentScope, KdfClass,
    KeyletVault, LoginInput, new_vault_id,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PASSWORD: &str = "Tr0ub4dor&3-unique-canary";
const USERNAME: &str = "octocat.private@example.org";
const TOTP_URI: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// What the test app saw: the secrets it handed the "extension" and the prompts it answered.
#[derive(Default)]
struct Seen {
    released: Vec<(String, String, String)>,
    prompts: Vec<String>,
    notes: Vec<String>,
}

struct TestApp {
    broker: Arc<AgentBroker>,
    conns: Mutex<std::collections::HashMap<u64, UnixStream>>,
    seen: Mutex<Seen>,
    /// When false the test app denies prompts.
    approve: Mutex<bool>,
}

impl TestApp {
    fn run(self: &Arc<Self>, fx: Vec<AgentEffect>) {
        for e in fx {
            match e {
                AgentEffect::Send { conn, json } => {
                    let mut buf = (json.len() as u32).to_be_bytes().to_vec();
                    buf.extend_from_slice(&json);
                    if let Some(s) = self.conns.lock().unwrap().get_mut(&conn) {
                        let _ = s.write_all(&buf);
                    }
                }
                AgentEffect::Close { conn } => {
                    if let Some(s) = self.conns.lock().unwrap().remove(&conn) {
                        let _ = s.shutdown(std::net::Shutdown::Both);
                    }
                }
                AgentEffect::AskAccess { prompt } => {
                    self.seen
                        .lock()
                        .unwrap()
                        .prompts
                        .push(prompt.purpose.clone());
                    let d = if *self.approve.lock().unwrap() {
                        AgentDecision::Allow {
                            origin: prompt.origins[0].clone(),
                            scope: AgentScope::Session,
                            totp: prompt.wants_totp,
                        }
                    } else {
                        AgentDecision::Deny
                    };
                    let fx = self
                        .broker
                        .answer_access(prompt.ticket, d, now_ms())
                        .unwrap();
                    self.run(fx);
                }
                AgentEffect::AskConsent { prompt } => {
                    let fx = self
                        .broker
                        .answer_consent(prompt.ticket, true, now_ms())
                        .unwrap();
                    self.run(fx);
                }
                AgentEffect::Fill { order } => {
                    // The "extension" on connection 77, its active tab on the right origin.
                    assert!(self.broker.route(order.call_id.clone(), 77, false).unwrap());
                    let r = self
                        .broker
                        .agent_fill(
                            77,
                            order.call_id.clone(),
                            order.origin.clone(),
                            vec![order.origin.clone()],
                            12,
                            now_ms(),
                        )
                        .unwrap();
                    self.run(r.effects);
                    let s = r
                        .secret
                        .expect("the secret is released to the routed extension");
                    self.seen.lock().unwrap().released.push((
                        s.username.clone(),
                        s.password.clone(),
                        s.totp.clone(),
                    ));
                    let fx = self
                        .broker
                        .fill_result(77, order.call_id, true, String::new(), now_ms())
                        .unwrap();
                    self.run(fx);
                }
                AgentEffect::Notify { body, .. } => self.seen.lock().unwrap().notes.push(body),
                AgentEffect::CancelPrompt { .. } | AgentEffect::Changed => {}
            }
        }
    }

    fn serve(self: &Arc<Self>, listener: UnixListener) {
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let conn = me
                    .broker
                    .connect(AgentPeer {
                        pid: None,
                        code_verified: false,
                    })
                    .unwrap();
                me.conns
                    .lock()
                    .unwrap()
                    .insert(conn, stream.try_clone().unwrap());
                let me2 = Arc::clone(&me);
                std::thread::spawn(move || {
                    let mut r = stream;
                    loop {
                        let mut head = [0u8; 4];
                        if r.read_exact(&mut head).is_err() {
                            break;
                        }
                        let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
                        if r.read_exact(&mut body).is_err() {
                            break;
                        }
                        let fx = me2.broker.receive(conn, body, now_ms()).unwrap();
                        me2.run(fx);
                    }
                    let fx = me2.broker.disconnect(conn).unwrap();
                    me2.run(fx);
                });
            }
        });
    }
}

/// An MCP client over the child's stdio, keeping the full transcript.
struct Client {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    transcript: String,
    next: u64,
}

impl Client {
    fn start(agent: &str, socket: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keylet-agent"))
            .args(["--agent", agent, "--socket"])
            .arg(socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines() {
                let Ok(l) = l else { break };
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            transcript: String::new(),
            next: 0,
        }
    }

    fn notify(&mut self, method: &str) {
        writeln!(
            self.stdin,
            "{}",
            json!({"jsonrpc": "2.0", "method": method})
        )
        .unwrap();
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        writeln!(
            self.stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
        .unwrap();
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(30))
                .expect("an answer");
            assert!(!line.contains('\n'));
            self.transcript.push_str(&line);
            self.transcript.push('\n');
            let v: Value = serde_json::from_str(&line).expect("stdout carries JSON-RPC only");
            assert_eq!(v["jsonrpc"], "2.0");
            if v["id"] == json!(id) {
                return v;
            }
        }
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        let r = self.call("tools/call", json!({"name": name, "arguments": args}));
        r["result"].clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in bytes.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..=ch.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn assert_no_secret(transcript: &str, secrets: &[&str]) {
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        let escaped = serde_json::to_string(s).unwrap();
        for form in [
            s.to_string(),
            escaped[1..escaped.len() - 1].to_owned(),
            b64(s.as_bytes()),
        ] {
            assert!(
                !transcript.contains(&form),
                "secret form {form:?} reached the agent"
            );
        }
    }
}

#[test]
fn keylet_agent_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
    let vault = KeyletVault::create(
        vault_path,
        "throwaway".into(),
        KdfClass::Constrained,
        vec![3u8; 96],
        new_vault_id().unwrap(),
        None,
    )
    .unwrap();
    let item = vault
        .add(LoginInput {
            title: "GitHub".into(),
            username: USERNAME.into(),
            password: PASSWORD.into(),
            urls: vec!["https://github.com/login".into()],
            notes: "a note that must stay private".into(),
            totp: Some(TOTP_URI.into()),
            favorite: false,
        })
        .unwrap();
    vault
        .add(LoginInput {
            title: "Bank".into(),
            username: "me".into(),
            password: "bank-canary-pw".into(),
            urls: vec!["https://bank.example".into()],
            notes: String::new(),
            totp: None,
            favorite: false,
        })
        .unwrap();
    let broker = AgentBroker::new(vault.clone());
    let agent = broker
        .add_agent(
            "Claude Code".into(),
            AgentClient::ClaudeCode,
            false,
            now_ms(),
        )
        .unwrap();
    let socket = dir.path().join("ag.sock");
    let app = Arc::new(TestApp {
        broker,
        conns: Mutex::new(Default::default()),
        seen: Mutex::new(Seen::default()),
        approve: Mutex::new(true),
    });
    app.serve(UnixListener::bind(&socket).unwrap());

    let mut c = Client::start(&agent.id, &socket);
    // Legacy handshake.
    let init = c.call(
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "e2e-client", "version": "1.0"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "keylet");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    c.notify("notifications/initialized");
    assert!(c.call("ping", json!({}))["result"].is_object());
    let tools = c.call("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_credentials",
            "request_access",
            "fill_in_browser",
            "totp_fill"
        ]
    );

    // list_credentials: by site, then the whole vault (the test app consents).
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["isError"], false, "{r}");
    let items = r["structuredContent"]["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["ref"], item.as_str());
    assert_eq!(items[0]["username_hint"], "o•••@e•••.org");
    let r = c.tool("list_credentials", json!({}));
    assert_eq!(r["structuredContent"]["items"].as_array().unwrap().len(), 2);

    // request_access, then both fills.
    let r = c.tool(
        "request_access",
        json!({"ref": item, "purpose": "open my pull requests", "totp": true}),
    );
    assert_eq!(r["isError"], false, "{r}");
    let grant = r["structuredContent"]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r["structuredContent"]["origin"], "https://github.com");
    assert_eq!(r["structuredContent"]["totp"], true);
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": "https://github.com"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["filled"], true);
    let r = c.tool(
        "totp_fill",
        json!({"grant_id": grant, "origin": "https://github.com"}),
    );
    assert_eq!(r["isError"], false, "{r}");

    // Refusals come back as tool errors with advice.
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": "http://github.com"}),
    );
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"], "not_https");
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": "https://gist.github.com"}),
    );
    assert_eq!(r["structuredContent"]["error"], "origin_mismatch");
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": "kg_nope", "origin": "https://github.com"}),
    );
    assert_eq!(r["structuredContent"]["error"], "no_grant");
    *app.approve.lock().unwrap() = false;
    let r = c.tool("request_access", json!({"ref": item, "purpose": "again"}));
    assert_eq!(r["structuredContent"]["error"], "denied");
    assert!(r["content"][0]["text"].as_str().unwrap().contains("denied"));
    let bad = c.call(
        "tools/call",
        json!({"name": "get_password", "arguments": {}}),
    );
    assert_eq!(bad["error"]["code"], -32602);

    // Modern era on the same server.
    let d = c.call(
        "server/discover",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
    );
    assert_eq!(d["result"]["supportedVersions"], json!(["2026-07-28"]));
    let l = c.call(
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}),
    );
    assert_eq!(l["result"]["resultType"], "complete");
    let u = c.call(
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}}),
    );
    assert_eq!(u["error"]["code"], -32022);

    // The test app really released the secrets to the "extension"…
    let seen = app.seen.lock().unwrap();
    assert_eq!(seen.released.len(), 2);
    assert_eq!(seen.released[0].1, PASSWORD);
    let code = seen.released[1].2.clone();
    assert_eq!(code.len(), 6);
    assert_eq!(seen.prompts[0], "open my pull requests");
    assert!(
        seen.notes
            .iter()
            .any(|n| n == "Claude Code filled GitHub on https://github.com")
    );
    // …and none of them, nor the note, ever reached the agent.
    assert_no_secret(
        &c.transcript,
        &[
            PASSWORD,
            USERNAME,
            &code,
            "bank-canary-pw",
            "a note that must stay private",
            "JBSWY3DPEHPK3PXP",
        ],
    );
    drop(seen);

    // The audit log saw the extension's report.
    let log = app.broker.audit_log().unwrap();
    assert_eq!(log[0].action, "Denied");
    assert!(
        log.iter()
            .any(|e| e.action == "Filled" && e.detail == "tab 12")
    );
    assert!(log.iter().any(|e| e.action == "Filled code"));
}

#[test]
fn no_app_and_unknown_agent() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("ag.sock");
    let mut c = Client::start(&"a".repeat(32), &socket);
    c.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}));
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"], "noapp");
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("isn't running")
    );

    // An app that doesn't know this agent id.
    let vault_path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
    let vault = KeyletVault::create(
        vault_path,
        "throwaway".into(),
        KdfClass::Constrained,
        vec![3u8; 96],
        new_vault_id().unwrap(),
        None,
    )
    .unwrap();
    let app = Arc::new(TestApp {
        broker: AgentBroker::new(vault),
        conns: Mutex::new(Default::default()),
        seen: Mutex::new(Seen::default()),
        approve: Mutex::new(true),
    });
    app.serve(UnixListener::bind(&socket).unwrap());
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["structuredContent"]["error"], "unknown_agent");
}

#[test]
fn bad_arguments_exit_without_serving() {
    let out = Command::new(env!("CARGO_BIN_EXE_keylet-agent"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty(), "stdout is for MCP only");
    let out = Command::new(env!("CARGO_BIN_EXE_keylet-agent"))
        .args(["--agent", "xyz"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
