//! End to end on Windows: the real `keylet-agent.exe`, driven over stdio as an MCP client would,
//! against the real app state (`AppState`) on a throwaway vault. Nothing in between is a stand-in
//! except two people: the owner (who answers the prompts through the same call the window uses,
//! with the fake Windows Hello the other tests use) and the browser extension (which speaks the
//! real sealed channel on the real `keylet-kx` pipe, then does what the extension does on an
//! `agent` event: `agent_fill`, then `agent_result`).
//!
//! It asserts that the whole MCP transcript, and everything the helper printed, holds no
//! password, no one-time code and no full username, in any form an agent could pass them on in.
#![cfg(windows)]

use interprocess::local_socket::prelude::*;
use keylet_desktop::dto::ItemDraft;
use keylet_desktop::shell::NullShell;
use keylet_desktop::state::{AppState, Paths, Verifier};
use keylet_ext::{Initiator, KemKeyPair, Session, StaticKey};
use keylet_ext_host::store::{b64_decode, b64_encode};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MASTER: &str = "throwaway master";
const PASSWORD: &str = "Tr0ub4dor&3-unique-canary";
const USERNAME: &str = "octocat.private@example.org";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const BANK_PASSWORD: &str = "bank-canary-pw";
const NOTE: &str = "a note that must stay private";
const GITHUB: &str = "https://github.com";

// ---------------------------------------------------------------- the agent's binary

/// A debug `keylet-agent.exe` (only a debug build takes `--socket`), built from this checkout once
/// per run. It has its own target directory: `tauri-build` copies the staged release helper over
/// the one in `target/debug`.
fn agent_exe() -> &'static std::path::Path {
    static EXE: OnceLock<std::path::PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let target = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("agent-e2e");
        let built = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .args(["build", "--locked", "-p", "keylet-agent", "--target-dir"])
            .arg(&target)
            .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../core"))
            .env_remove("CARGO_BUILD_TARGET")
            .status()
            .is_ok_and(|s| s.success());
        assert!(built, "building keylet-agent failed");
        target.join("debug").join("keylet-agent.exe")
    })
}

// ---------------------------------------------------------------- frames over a pipe

fn write_frame(w: &mut impl Write, json: &[u8]) {
    let mut buf = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
    buf.extend_from_slice(json);
    w.write_all(&buf).unwrap();
    w.flush().unwrap();
}

fn read_frame(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
    r.read_exact(&mut body).ok()?;
    Some(body)
}

type Tx = interprocess::local_socket::SendHalf;

fn connect(name: &keylet_ext_host::SocketName) -> (Receiver<Vec<u8>>, Tx) {
    let stream = (0..100)
        .find_map(|_| {
            interprocess::local_socket::Stream::connect(name.to_name().unwrap())
                .ok()
                .or_else(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    None
                })
        })
        .expect("the pipe is listening");
    let (mut recv, send) = stream.split();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        while let Some(f) = read_frame(&mut recv) {
            if tx.send(f).is_err() {
                break;
            }
        }
    });
    (rx, send)
}

fn rand<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

// ---------------------------------------------------------------- the browser extension

#[derive(Default)]
struct Browser {
    /// What the app released to this browser: `(username, password, totp)`.
    released: Mutex<Vec<(String, String, String)>>,
    /// What the extension reports as the form's submit targets; empty = the page's own origin.
    actions: Mutex<Vec<String>>,
    /// Refusals the app sent back to `agent_fill`.
    refused: Mutex<Vec<String>>,
    ready: AtomicBool,
    gone: AtomicBool,
}

struct Sealed {
    session: Session,
    rx: Receiver<Vec<u8>>,
    tx: Tx,
    next: i64,
}

impl Sealed {
    fn send(&mut self, v: &Value) {
        let ct = self.session.seal(&bytes(v)).unwrap();
        write_frame(
            &mut self.tx,
            &bytes(&json!({"t": "m", "d": b64_encode(&ct)})),
        );
    }

    fn open(&mut self, frame: &[u8]) -> Value {
        let m: Value = serde_json::from_slice(frame).unwrap();
        let pt = self
            .session
            .open(&b64_decode(m["d"].as_str().unwrap()).unwrap())
            .unwrap();
        serde_json::from_slice(&pt).unwrap()
    }

    /// One request and its answer. Events that arrive meanwhile are dropped: the one this test
    /// plays (`agent`) arrives only when no call is in flight.
    fn call(&mut self, op: &str, mut args: Value) -> Value {
        self.next += 1;
        args["id"] = json!(self.next);
        args["op"] = json!(op);
        self.send(&args);
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            let Ok(f) = self.rx.recv_timeout(Duration::from_millis(100)) else {
                continue;
            };
            let v = self.open(&f);
            if v["id"] == json!(self.next) {
                return v;
            }
        }
        panic!("no answer to {op}");
    }
}

fn frame_json(rx: &Receiver<Vec<u8>>) -> Value {
    serde_json::from_slice(&rx.recv_timeout(Duration::from_secs(30)).expect("a frame")).unwrap()
}

/// Pairs a browser with the app (the owner accepts in `pump_owner`), then opens a session. With
/// `automated` it first sends the `host` frame `keylet-nm` sends for a browser started with
/// automation flags.
fn extension(ns: &str, browser: Arc<Browser>, automated: bool) -> std::thread::JoinHandle<()> {
    let ns = ns.to_owned();
    std::thread::spawn(move || {
        let kx = keylet_ext_host::default_name(Some(&ns)).unwrap();
        let stat = StaticKey::generate().unwrap();
        // Pairing: the owner sees a prompt and accepts.
        let (rx, mut tx) = connect(&kx);
        let n_e: [u8; 16] = rand();
        write_frame(
            &mut tx,
            &bytes(
                &json!({"t": "pair1", "v": 1, "ext_pk": b64_encode(&stat.public()),
                "n_e": b64_encode(&n_e), "name": "Chrome"}),
            ),
        );
        let p2 = frame_json(&rx);
        assert_eq!(p2["t"], "pair2", "{p2}");
        let app_pub: [u8; 32] = b64_decode(p2["app_pk"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let done = frame_json(&rx);
        assert_eq!(done["ok"], true, "{done}");
        drop((rx, tx));

        // A session.
        let (rx, mut tx) = connect(&kx);
        if automated {
            write_frame(&mut tx, br#"{"t":"host","v":1,"automation":true}"#);
        }
        // Session v2, as the extension speaks it (ADR 0013 section 4.2).
        let eph = StaticKey::generate().unwrap();
        let kem = KemKeyPair::generate().unwrap();
        let n: [u8; 16] = rand();
        write_frame(
            &mut tx,
            &bytes(
                &json!({"t": "open", "v": 2, "ext_pk": b64_encode(&stat.public()),
                "eph": b64_encode(&eph.public()), "n": b64_encode(&n),
                "kem_pk": b64_encode(&kem.public())}),
            ),
        );
        let o2 = frame_json(&rx);
        assert_eq!(o2["t"], "open2", "{o2}");
        let app_eph: [u8; 32] = b64_decode(o2["eph"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let conf = b64_decode(o2["conf"].as_str().unwrap()).unwrap();
        let kem_ct = b64_decode(o2["kem_ct"].as_str().unwrap()).unwrap();
        let session =
            Initiator::finish_v2(&stat, &eph, &kem, &app_pub, &app_eph, &n, &kem_ct, &conf)
                .unwrap();
        let mut s = Sealed {
            session,
            rx,
            tx,
            next: 0,
        };

        // The tab on the sign-in page is the active one.
        let r = s.call(
            "active_site",
            json!({"origin": format!("{GITHUB}/login"), "focused": true, "title": "Sign in"}),
        );
        assert_eq!(r["ok"], true, "{r}");
        browser.ready.store(true, Ordering::SeqCst);

        loop {
            match s.rx.recv_timeout(Duration::from_millis(100)) {
                Ok(f) => {
                    let v = s.open(&f);
                    match v["ev"].as_str() {
                        Some("agent") if v["call"] == "fill" => fill(&mut s, &browser, &v),
                        Some("locked") => break,
                        _ => {}
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if browser.gone.load(Ordering::SeqCst) {
                break;
            }
        }
        browser.ready.store(false, Ordering::SeqCst);
    })
}

/// What the extension does with an `agent` fill event: asks for the secret with the form's
/// targets, then reports what happened.
fn fill(s: &mut Sealed, b: &Browser, ev: &Value) {
    let origin = ev["origin"].as_str().unwrap().to_owned();
    let call_id = ev["call_id"].as_str().unwrap().to_owned();
    let mut actions: Vec<String> = b.actions.lock().unwrap().clone();
    if actions.is_empty() {
        actions.push(origin.clone());
    }
    let r = s.call(
        "agent_fill",
        json!({"call_id": call_id, "origin": origin, "actions": actions, "tab_id": 12}),
    );
    let (filled, reason) = if r["ok"] == true {
        let get = |k: &str| r[k].as_str().unwrap_or("").to_owned();
        b.released
            .lock()
            .unwrap()
            .push((get("username"), get("password"), get("totp")));
        (true, String::new())
    } else {
        let e = r["err"].as_str().unwrap_or("").to_owned();
        // A refused release carries no secret.
        assert!(
            r.get("password").is_none() && r.get("username").is_none(),
            "{r}"
        );
        (false, e)
    };
    let ack = s.call(
        "agent_result",
        json!({"call_id": call_id, "filled": filled, "reason": reason}),
    );
    assert_eq!(ack["ok"], true, "{ack}");
    // Noted last, once this fill is over: `wait_refused` relies on it.
    if !filled {
        b.refused.lock().unwrap().push(reason);
    }
}

/// Waits until the browser is done with its `n`th refusal. The app answers the agent as soon as
/// it refuses, while the browser is still reporting back, and a fill sent then would be missed.
fn wait_refused(b: &Browser, n: usize) {
    let end = Instant::now() + Duration::from_secs(20);
    while b.refused.lock().unwrap().len() < n {
        assert!(Instant::now() < end, "the browser noted refusal {n}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------- the owner

/// How the owner answers.
#[derive(Default)]
struct Owner {
    /// Scope chosen for an approval (the default, one use, when `None`).
    scope: Mutex<Option<String>>,
    /// Whether the one-time code box stays ticked.
    totp: AtomicBool,
    /// Answers to strict mode's presence prompts, in order; `true` allows.
    presence: Mutex<VecDeque<bool>>,
    /// Every agent prompt payload the owner saw.
    seen: Mutex<Vec<Value>>,
    /// Deny every access prompt.
    deny: AtomicBool,
    stop: AtomicBool,
}

/// Plays the person: accepts the browser's pairing, answers agent prompts through the call the
/// window makes (the verifier set in `Rig::new` stands in for Windows Hello).
fn pump_owner(state: AppState, owner: Arc<Owner>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut answered: Vec<String> = Vec::new();
        while !owner.stop.load(Ordering::SeqCst) {
            for p in state.pending_prompts() {
                let payload = &p["payload"];
                let id = payload["id"].as_str().unwrap_or_default().to_owned();
                if id.is_empty() || answered.contains(&id) {
                    continue;
                }
                match p["event"].as_str() {
                    Some("pair-request") => {
                        answered.push(id.clone());
                        state.ext_pair_respond(&id, true).unwrap();
                    }
                    Some("agent-prompt") => {
                        answered.push(id.clone());
                        owner.seen.lock().unwrap().push(payload.clone());
                        let allow = match payload["kind"].as_str() {
                            Some("access") => !owner.deny.load(Ordering::SeqCst),
                            Some("presence") => {
                                owner.presence.lock().unwrap().pop_front().unwrap_or(false)
                            }
                            _ => true,
                        };
                        let scope = owner.scope.lock().unwrap().clone();
                        let r = state.agents().respond(
                            &id,
                            allow,
                            None,
                            scope,
                            owner.totp.load(Ordering::SeqCst),
                            None,
                        );
                        // A prompt that ended meanwhile is fine.
                        if let Err(e) = r {
                            assert_eq!(e.code, "not_found", "{e:?}");
                        }
                    }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
}

// ---------------------------------------------------------------- the MCP client

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    /// Everything the helper wrote: MCP on stdout, whatever it logged on stderr.
    transcript: Arc<Mutex<String>>,
    next: u64,
}

impl Mcp {
    fn start(agent: &str, pipe: &str) -> Self {
        let mut child = Command::new(agent_exe())
            .args(["--agent", agent, "--socket", pipe])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let transcript = Arc::new(Mutex::new(String::new()));
        let (tx, lines) = channel();
        let t = Arc::clone(&transcript);
        std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines() {
                let Ok(l) = l else { break };
                t.lock().unwrap().push_str(&format!("{l}\n"));
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let t = Arc::clone(&transcript);
        std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines() {
                let Ok(l) = l else { break };
                t.lock().unwrap().push_str(&format!("{l}\n"));
            }
        });
        Self {
            child,
            stdin,
            lines,
            transcript,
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
                .recv_timeout(Duration::from_secs(60))
                .expect("an answer");
            let v: Value = serde_json::from_str(&line).expect("stdout carries JSON-RPC only");
            assert_eq!(v["jsonrpc"], "2.0");
            if v["id"] == json!(id) {
                return v;
            }
        }
    }

    fn initialize(&mut self, name: &str) -> Value {
        let init = self.call(
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": name, "version": "1.0"}}),
        );
        self.notify("notifications/initialized");
        init
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        self.call("tools/call", json!({"name": name, "arguments": args}))["result"].clone()
    }

    fn all_output(&self) -> String {
        self.transcript.lock().unwrap().clone()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------- the secret scan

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

/// Every way a secret could be passed on that this test knows: as it is, JSON-escaped,
/// URL-encoded, hex (both cases), and base64 and base64url at all three alignments.
fn forms(secret: &str) -> Vec<String> {
    let mut out = vec![secret.to_owned()];
    let esc = serde_json::to_string(secret).unwrap();
    out.push(esc[1..esc.len() - 1].to_owned());
    out.push(
        secret
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect(),
    );
    let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    out.push(hex.to_uppercase());
    out.push(hex);
    for k in 0..3usize {
        // The secret at each of the three offsets inside a base64 group. The first characters
        // mix in the padding bytes and the last ones the end of the data, so keep the middle.
        let mut padded = vec![b'x'; k];
        padded.extend_from_slice(secret.as_bytes());
        let enc = b64(&padded);
        let skip = if k == 0 { 0 } else { k + 1 };
        if enc.len() > skip + 3 {
            let core = &enc[skip..enc.len() - 2];
            out.push(core.to_owned());
            out.push(core.replace('+', "-").replace('/', "_"));
        }
    }
    out
}

fn assert_no_secret(output: &str, secrets: &[&str]) {
    for s in secrets {
        for f in forms(s) {
            assert!(!output.contains(&f), "{s:?} reached the agent as {f:?}");
        }
    }
}

// ---------------------------------------------------------------- the rig

struct Rig {
    _dir: tempfile::TempDir,
    state: AppState,
    owner: Arc<Owner>,
    browser: Arc<Browser>,
    item: String,
    agent: String,
    pipe: String,
    pump: Option<std::thread::JoinHandle<()>>,
}

impl Rig {
    fn new(ns: &str, automated: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("vault").join("v.keyletdb"),
            &dir.path().join("cfg"),
        );
        std::fs::create_dir_all(&paths.dir).unwrap();
        let state = AppState::new(paths, Arc::new(NullShell));
        // As the app starts: the bridge comes up first, then the vault is unlocked.
        state.start_ext_in(Some(ns));
        state.create_vault(MASTER.into()).unwrap();
        let item = state
            .add_item(ItemDraft {
                title: "GitHub".into(),
                username: Some(USERNAME.into()),
                password: Some(PASSWORD.into()),
                urls: Some(vec![format!("{GITHUB}/login")]),
                notes: Some(NOTE.into()),
                totp_secret: Some(TOTP_SECRET.into()),
                ..Default::default()
            })
            .unwrap()
            .summary
            .id;
        state
            .add_item(ItemDraft {
                title: "Bank".into(),
                username: Some("me".into()),
                password: Some(BANK_PASSWORD.into()),
                urls: Some(vec!["https://bank.example".into()]),
                ..Default::default()
            })
            .unwrap();
        // The fake Windows Hello the other tests use: always the person.
        let hello: Verifier = Arc::new(|_, _| Ok(true));
        state.set_verifier(hello);
        let agent = state
            .agents()
            .connect("Claude Code", "claude_code")
            .unwrap()
            .agent
            .id;
        let owner = Arc::new(Owner::default());
        let browser = Arc::new(Browser::default());
        let pump = Some(pump_owner(state.clone(), Arc::clone(&owner)));
        let _ = extension(ns, Arc::clone(&browser), automated);
        let end = Instant::now() + Duration::from_secs(30);
        while !browser.ready.load(Ordering::SeqCst) {
            assert!(Instant::now() < end, "the browser never became ready");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pipe = match keylet_ext_host::agent_name(Some(ns)).unwrap() {
            keylet_ext_host::SocketName::Pipe(n) => format!(r"\\.\pipe\{n}"),
            keylet_ext_host::SocketName::File(p) => p.to_string_lossy().into_owned(),
        };
        Self {
            _dir: dir,
            state,
            owner,
            browser,
            item,
            agent,
            pipe,
            pump,
        }
    }

    fn mcp(&self) -> Mcp {
        let mut c = Mcp::start(&self.agent, &self.pipe);
        let init = c.initialize("e2e-client");
        assert_eq!(init["result"]["serverInfo"]["name"], "keylet", "{init}");
        c
    }

    fn released(&self) -> Vec<(String, String, String)> {
        self.browser.released.lock().unwrap().clone()
    }

    fn prompts_of(&self, kind: &str) -> Vec<Value> {
        self.owner
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p["kind"] == kind)
            .cloned()
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.owner.stop.store(true, Ordering::SeqCst);
        self.browser.gone.store(true, Ordering::SeqCst);
        if let Some(p) = self.pump.take() {
            let _ = p.join();
        }
        self.state.stop_ext();
    }
}

fn names(tools: &Value) -> Vec<&str> {
    tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect()
}

// ---------------------------------------------------------------- the tests

#[test]
fn keylet_agent_signs_in_through_the_app_and_never_sees_a_secret() {
    let rig = Rig::new("e2e1", false);
    let mut c = rig.mcp();
    assert_eq!(
        names(&c.call("tools/list", json!({}))),
        [
            "list_credentials",
            "request_access",
            "fill_in_browser",
            "totp_fill"
        ]
    );

    // By site: no question, a masked username. The whole vault: the owner is asked once.
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["isError"], false, "{r}");
    let items = r["structuredContent"]["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["ref"], rig.item.as_str());
    assert_eq!(items[0]["username_hint"], "o•••@e•••.org");
    assert!(
        rig.owner.seen.lock().unwrap().is_empty(),
        "a listing by site asks nothing"
    );
    let r = c.tool("list_credentials", json!({}));
    assert_eq!(
        r["structuredContent"]["items"].as_array().unwrap().len(),
        2,
        "{r}"
    );
    {
        let seen = rig.prompts_of("consent");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["agentLabel"], "Claude Code");
        assert_eq!(
            seen[0]["clientName"], "e2e-client 1.0",
            "what the agent calls itself, shown as untrusted text"
        );
    }

    // request_access: one use by default; the prompt carries what the owner needs to judge.
    let r = c.tool(
        "request_access",
        json!({"ref": rig.item, "purpose": "open my pull requests"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["origin"], GITHUB);
    let one_use = r["structuredContent"]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let access = rig.prompts_of("access");
        let p = &access[0];
        assert_eq!(p["itemTitle"], "GitHub");
        assert_eq!(p["username"], USERNAME, "the owner sees the whole login");
        assert_eq!(p["origins"], json!([GITHUB]));
        assert_eq!(p["purpose"], "open my pull requests");
        assert!(p["notices"][GITHUB].as_str().unwrap().contains(GITHUB));
    }
    assert_eq!(
        rig.state.agents().overview().unwrap().grants[0].scope,
        "one_use"
    );
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": one_use, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["filled"], true);
    assert_eq!(
        rig.released(),
        [(USERNAME.to_owned(), PASSWORD.to_owned(), String::new())]
    );
    // One use means one use.
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": one_use, "origin": GITHUB}),
    );
    assert_eq!(r["structuredContent"]["error"], "no_grant", "{r}");

    // A grant until Keylet locks, with the code.
    *rig.owner.scope.lock().unwrap() = Some("session".into());
    rig.owner.totp.store(true, Ordering::SeqCst);
    let r = c.tool(
        "request_access",
        json!({"ref": rig.item, "purpose": "sign in with a code", "totp": true}),
    );
    assert_eq!(r["structuredContent"]["totp"], true, "{r}");
    let grant = r["structuredContent"]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = c.tool("totp_fill", json!({"grant_id": grant, "origin": GITHUB}));
    assert_eq!(r["isError"], false, "{r}");
    let code = rig.released().last().unwrap().2.clone();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    assert!(
        rig.released().last().unwrap().1.is_empty(),
        "the code fill carries no password"
    );

    // Refusals come back as tool errors with advice.
    for (origin, error) in [
        ("http://github.com", "not_https"),
        ("https://gist.github.com", "origin_mismatch"),
    ] {
        let r = c.tool(
            "fill_in_browser",
            json!({"grant_id": grant, "origin": origin}),
        );
        assert_eq!(r["isError"], true);
        assert_eq!(r["structuredContent"]["error"], error, "{r}");
    }
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": "kg_nope", "origin": GITHUB}),
    );
    assert_eq!(r["structuredContent"]["error"], "no_grant");
    let before = rig.released().len();

    // The form decides, by the public suffix list (ADR 0012 S5): a form that posts to another
    // site, to plain http, or to a look-alike registrable domain gets nothing.
    // (The extension reports origins, never paths: a URL with a path is refused too.)
    for (i, action) in [
        "https://evil.example",
        "http://github.com",
        "https://github.com.evil.example",
        "https://github.com/session",
    ]
    .into_iter()
    .enumerate()
    {
        *rig.browser.actions.lock().unwrap() = vec![action.to_owned()];
        let r = c.tool(
            "fill_in_browser",
            json!({"grant_id": grant, "origin": GITHUB}),
        );
        assert_eq!(r["isError"], true, "{action}: {r}");
        assert_eq!(
            r["structuredContent"]["error"], "form_refused",
            "{action}: {r}"
        );
        wait_refused(&rig.browser, i + 1);
    }
    assert_eq!(
        rig.released().len(),
        before,
        "no secret left the app for a refused form"
    );
    assert_eq!(rig.browser.refused.lock().unwrap().len(), 4);
    // The same site, another subdomain: allowed.
    *rig.browser.actions.lock().unwrap() = vec!["https://login.github.com".into(), GITHUB.into()];
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], false, "{r}");

    // 3 fills per site per kind per 10 minutes: the one-use fill and this one make two, one more
    // is the third, and the next is refused whatever the grant says.
    *rig.browser.actions.lock().unwrap() = Vec::new();
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], false, "{r}");
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["structuredContent"]["error"], "rate_limited", "{r}");

    // Denied by the owner: the agent is told, with no password.
    rig.owner.deny.store(true, Ordering::SeqCst);
    let r = c.tool(
        "request_access",
        json!({"ref": rig.item, "purpose": "again"}),
    );
    assert_eq!(r["structuredContent"]["error"], "denied", "{r}");
    rig.owner.deny.store(false, Ordering::SeqCst);

    // Locking Keylet ends every grant.
    assert!(!rig.state.agents().overview().unwrap().grants.is_empty());
    rig.state.lock().unwrap();
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], true, "{r}");
    let e = r["structuredContent"]["error"].as_str().unwrap();
    assert!(
        ["no_grant", "locked", "closed", "noapp"].contains(&e),
        "{r}"
    );

    // Everything the helper ever printed: no password, code, username, note, TOTP secret or
    // other login.
    assert_no_secret(
        &c.all_output(),
        &[PASSWORD, USERNAME, &code, BANK_PASSWORD, NOTE, TOTP_SECRET],
    );
}

#[test]
fn a_browser_under_automation_needs_windows_hello_for_every_agent_fill() {
    let rig = Rig::new("e2e2", true);
    let mut c = rig.mcp();
    *rig.owner.scope.lock().unwrap() = Some("session".into());
    let r = c.tool(
        "request_access",
        json!({"ref": rig.item, "purpose": "sign in"}),
    );
    let grant = r["structuredContent"]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The owner says no to the check: the fill fails and nothing reaches the browser.
    rig.owner.presence.lock().unwrap().push_back(false);
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(r["structuredContent"]["error"], "presence_failed", "{r}");
    assert!(rig.released().is_empty());
    {
        let seen = rig.prompts_of("presence");
        let p = seen.first().expect("a presence prompt");
        assert_eq!(p["itemTitle"], "GitHub");
        assert_eq!(p["origin"], GITHUB);
        let promise = p["strictPromise"].as_str().unwrap();
        assert!(
            promise.contains("Windows Hello") && !promise.contains("Touch ID"),
            "{promise}"
        );
    }

    // Yes, once: filled. The next fill asks again.
    rig.owner.presence.lock().unwrap().push_back(true);
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(rig.released().len(), 1);
    assert_eq!(rig.prompts_of("presence").len(), 2);
    rig.owner.presence.lock().unwrap().push_back(true);
    let r = c.tool(
        "fill_in_browser",
        json!({"grant_id": grant, "origin": GITHUB}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(rig.prompts_of("presence").len(), 3);

    assert_no_secret(&c.all_output(), &[PASSWORD, USERNAME]);
}

#[test]
fn no_app_and_an_agent_the_app_does_not_know() {
    // Nothing listens on this pipe.
    let pipe = format!(r"\\.\pipe\keylet-ag-e2e-none-{}", std::process::id());
    let mut c = Mcp::start(&"a".repeat(32), &pipe);
    c.initialize("x");
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["structuredContent"]["error"], "noapp", "{r}");
    drop(c);

    // The app is there but has never heard of this agent id.
    let rig = Rig::new("e2e3", false);
    let mut c = Mcp::start(&"b".repeat(32), &rig.pipe);
    c.initialize("x");
    let r = c.tool("list_credentials", json!({"site": "github.com"}));
    assert_eq!(r["structuredContent"]["error"], "unknown_agent", "{r}");
}

#[test]
fn the_secret_scan_itself_sees_every_form() {
    let secret = "Tr0ub4dor&3-unique-canary";
    let json_escaped = serde_json::to_string(secret).unwrap();
    for hay in [
        secret.to_owned(),
        json_escaped[1..json_escaped.len() - 1].to_owned(),
        format!("x{}y", b64(secret.as_bytes())),
        format!("..{}..", b64(format!("a{secret}").as_bytes())),
        format!("..{}..", b64(format!("ab{secret}").as_bytes())),
        secret
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "Tr0ub4dor%263-unique-canary".to_owned(),
    ] {
        assert!(
            forms(secret).iter().any(|f| hay.contains(f.as_str())),
            "the scan would miss {hay:?}"
        );
    }
    assert!(
        !forms(secret)
            .iter()
            .any(|f| "nothing to see here".contains(f.as_str()))
    );
}
