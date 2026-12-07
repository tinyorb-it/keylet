//! The Agent Bridge (ADR 0009) through `AppState`: a real broker over a throwaway vault, an agent
//! played over the connection hooks, and the owner played through the prompt commands. The pipe
//! and the real `keylet-agent` are in `tests/agent_e2e.rs`.

use super::*;
use crate::shell::NullShell;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

const PW: &str = "test pass";
const PASSWORD: &str = "agent-canary-password";
const USERNAME: &str = "octocat.private@example.org";

struct Rig {
    _dir: tempfile::TempDir,
    s: AppState,
    item: String,
    agent: String,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(
        dir.path().join("vault").join("v.keyletdb"),
        &dir.path().join("cfg"),
    );
    let s = AppState::new(paths, Arc::new(NullShell));
    s.create_vault(PW.into()).unwrap();
    let item = s
        .add_item(ItemDraft {
            title: "GitHub".into(),
            username: Some(USERNAME.into()),
            password: Some(PASSWORD.into()),
            urls: Some(vec!["https://github.com/login".into()]),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            ..Default::default()
        })
        .unwrap()
        .summary
        .id;
    s.add_item(ItemDraft {
        title: "Bank".into(),
        username: Some("me".into()),
        password: Some("bank-canary".into()),
        urls: Some(vec!["https://bank.example".into()]),
        ..Default::default()
    })
    .unwrap();
    let agent = s
        .agents()
        .connect("Claude Code", "claude_code")
        .unwrap()
        .agent
        .id;
    Rig {
        _dir: dir,
        s,
        item,
        agent,
    }
}

fn hello(ok: bool) -> Verifier {
    Arc::new(move |_, _| Ok(ok))
}

fn no_hello() -> Verifier {
    Arc::new(|_, _| Err(keylet_platform::Error::Unavailable))
}

/// An agent connection.
struct Sim {
    conn: u64,
    rx: UnboundedReceiver<Vec<u8>>,
    next: u64,
}

impl Sim {
    fn open(r: &Rig) -> Self {
        let (conn, rx) = r.s.agents().open_for_test().expect("a connection");
        let mut me = Self { conn, rx, next: 0 };
        let hello = me.call(
            r,
            json!({"op": "hello", "v": 1, "agent": r.agent, "client": "test"}),
        );
        assert_eq!(hello["ok"], true, "{hello}");
        me
    }

    fn send(&mut self, r: &Rig, mut v: Value) -> u64 {
        self.next += 1;
        v["id"] = json!(self.next);
        r.s.agents()
            .receive_for_test(self.conn, &serde_json::to_vec(&v).unwrap());
        self.next
    }

    fn wait(&mut self, id: u64) -> Value {
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < end {
            while let Ok(f) = self.rx.try_recv() {
                let v: Value = serde_json::from_slice(&f).unwrap();
                if v["id"] == json!(id) {
                    return v;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("no answer to {id}");
    }

    fn call(&mut self, r: &Rig, v: Value) -> Value {
        let id = self.send(r, v);
        self.wait(id)
    }
}

/// The prompts the windows would show.
fn prompts(s: &AppState) -> Vec<Value> {
    s.hub()
        .pending_prompts()
        .into_iter()
        .filter(|p| p["event"] == "agent-prompt")
        .map(|p| p["payload"].clone())
        .collect()
}

fn wait_prompt(s: &AppState) -> Value {
    for _ in 0..400 {
        if let Some(p) = prompts(s).into_iter().next() {
            return p;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no prompt");
}

fn wait_none(s: &AppState) {
    for _ in 0..600 {
        if prompts(s).is_empty() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the prompt never went away");
}

fn ask(r: &Rig, sim: &mut Sim, totp: bool) -> u64 {
    sim.send(
        r,
        json!({"op": "request_access", "ref": r.item, "purpose": "open my pull requests", "totp": totp}),
    )
}

#[test]
fn a_request_waits_for_the_owner_with_trusted_fields_first_and_a_deny_answers_denied() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    // A full listing needs consent; by site it doesn't, and the username is masked.
    let l = a.call(&r, json!({"op": "list", "site": "github.com"}));
    assert_eq!(l["ok"], true, "{l}");
    assert!(!l.to_string().contains(USERNAME));
    assert!(!l.to_string().contains(PASSWORD));

    let id = ask(&r, &mut a, false);
    let p = wait_prompt(&r.s);
    assert_eq!(p["kind"], "access");
    assert_eq!(p["agentLabel"], "Claude Code");
    assert_eq!(p["itemTitle"], "GitHub");
    assert_eq!(p["username"], USERNAME, "the owner sees the whole login");
    assert_eq!(p["origins"], json!(["https://github.com"]));
    assert_eq!(p["purpose"], "open my pull requests");
    assert_eq!(p["hasTotp"], true);
    let notice = p["notices"]["https://github.com"].as_str().unwrap();
    assert!(notice.contains("https://github.com"), "{notice}");
    assert!(p["deadlineMs"].as_u64().unwrap() > 0);

    // A wrong id or a prompt that isn't there.
    assert_eq!(
        r.s.agents()
            .respond("agent-999999", false, None, None, false, None)
            .unwrap_err()
            .code,
        "not_found"
    );
    r.s.agents()
        .respond(p["id"].as_str().unwrap(), false, None, None, false, None)
        .unwrap();
    let a1 = a.wait(id);
    assert_eq!(a1["ok"], false, "{a1}");
    assert_eq!(a1["err"], "denied");
    assert!(prompts(&r.s).is_empty());
    assert!(r.s.agents().overview().unwrap().grants.is_empty());
}

#[test]
fn allow_needs_hello_then_the_master_password_and_a_wrong_one_keeps_the_prompt() {
    let r = rig();
    let mut a = Sim::open(&r);
    let id = ask(&r, &mut a, true);
    let p = wait_prompt(&r.s);
    let pid = p["id"].as_str().unwrap().to_owned();
    let allow = |password: Option<&str>, scope: Option<&str>| {
        r.s.agents().respond(
            &pid,
            true,
            Some("https://github.com".into()),
            scope.map(str::to_owned),
            true,
            password.map(str::to_owned),
        )
    };
    // Hello cancelled, then Hello missing: the page is told to ask for the password.
    r.s.set_verifier(hello(false));
    assert_eq!(allow(None, None).unwrap_err().code, "password_required");
    r.s.set_verifier(no_hello());
    assert_eq!(allow(None, None).unwrap_err().code, "password_required");
    // A wrong master password: refused, and the prompt is still there.
    assert_eq!(
        allow(Some("nope"), None).unwrap_err().code,
        "wrong_password"
    );
    assert_eq!(prompts(&r.s).len(), 1);
    assert!(r.s.agents().overview().unwrap().grants.is_empty());
    // An unknown scope is refused before anything is checked.
    assert_eq!(
        allow(Some(PW), Some("forever")).unwrap_err().code,
        "bad_request"
    );
    // The right one: allowed, for the scope chosen.
    allow(Some(PW), Some("fifteen_minutes")).unwrap();
    let a1 = a.wait(id);
    assert_eq!(a1["ok"], true, "{a1}");
    assert_eq!(a1["origin"], "https://github.com");
    assert_eq!(a1["totp"], true);
    assert!(!a1.to_string().contains(PASSWORD));
    assert!(!a1.to_string().contains(USERNAME));
    assert!(prompts(&r.s).is_empty());

    let o = r.s.agents().overview().unwrap();
    assert_eq!(o.grants.len(), 1);
    let g = &o.grants[0];
    assert_eq!(
        (g.scope, g.origin.as_str(), g.totp, g.item_title.as_str()),
        ("fifteen_minutes", "https://github.com", true, "GitHub")
    );
    assert!(g.expires_ms.is_some());
    // The same prompt can't be answered twice.
    assert_eq!(allow(Some(PW), None).unwrap_err().code, "not_found");
}

#[test]
fn hello_allows_with_one_use_by_default_and_the_origin_must_be_one_that_was_offered() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    let id = ask(&r, &mut a, false);
    let p = wait_prompt(&r.s);
    // An origin the prompt didn't offer falls back to the first one it did: never a new one.
    r.s.agents()
        .respond(
            p["id"].as_str().unwrap(),
            true,
            Some("https://evil.example".into()),
            None,
            false,
            None,
        )
        .unwrap();
    let a1 = a.wait(id);
    assert_eq!(a1["origin"], "https://github.com", "{a1}");
    let o = r.s.agents().overview().unwrap();
    assert_eq!(o.grants[0].scope, "one_use");
    assert!(!o.grants[0].totp, "the code was not asked for");
}

#[test]
fn a_prompt_denies_itself_and_a_lock_revokes_every_grant() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    // Nobody answers: the app denies it after PROMPT_WAIT (two seconds in tests).
    let id = ask(&r, &mut a, false);
    wait_prompt(&r.s);
    let a1 = a.wait(id);
    assert_eq!(a1["ok"], false, "{a1}");
    wait_none(&r.s);

    // A session grant, then the lock.
    let id = ask(&r, &mut a, false);
    let p = wait_prompt(&r.s);
    r.s.agents()
        .respond(
            p["id"].as_str().unwrap(),
            true,
            None,
            Some("session".into()),
            false,
            None,
        )
        .unwrap();
    assert_eq!(a.wait(id)["ok"], true);
    assert_eq!(r.s.agents().overview().unwrap().grants.len(), 1);
    // A prompt that is open when Keylet locks closes with it.
    let id2 = ask(&r, &mut a, false);
    wait_prompt(&r.s);
    r.s.lock().unwrap();
    assert!(prompts(&r.s).is_empty(), "the lock closed the prompt");
    assert_eq!(a.wait(id2)["ok"], false);
    assert_eq!(
        r.s.agents().overview().unwrap_err().code,
        "locked",
        "locked: nothing to show"
    );
    r.s.unlock(PW.into()).unwrap();
    assert!(
        r.s.agents().overview().unwrap().grants.is_empty(),
        "locking revoked every grant"
    );
}

#[test]
fn consent_lists_everything_and_never_a_password_or_a_full_username() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    let id = a.send(&r, json!({"op": "list"}));
    let p = wait_prompt(&r.s);
    assert_eq!(p["kind"], "consent");
    assert_eq!(p["agentLabel"], "Claude Code");
    r.s.agents()
        .respond(p["id"].as_str().unwrap(), true, None, None, false, None)
        .unwrap();
    let l = a.wait(id);
    assert_eq!(l["ok"], true, "{l}");
    assert_eq!(l["items"].as_array().unwrap().len(), 2);
    let text = l.to_string();
    for secret in [PASSWORD, USERNAME, "bank-canary"] {
        assert!(!text.contains(secret), "{secret} reached the agent");
    }
    // The agent stays on this connection: a second full listing needs no second question.
    let l2 = a.call(&r, json!({"op": "list"}));
    assert_eq!(l2["ok"], true);
    assert!(prompts(&r.s).is_empty());
}

#[test]
fn ten_prompts_an_hour_pause_the_agent_until_it_is_resumed() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    for _ in 0..10 {
        let id = ask(&r, &mut a, false);
        let p = wait_prompt(&r.s);
        r.s.agents()
            .respond(p["id"].as_str().unwrap(), false, None, None, false, None)
            .unwrap();
        assert_eq!(a.wait(id)["err"], "denied");
    }
    let id = ask(&r, &mut a, false);
    let a1 = a.wait(id);
    assert_eq!(a1["ok"], false, "{a1}");
    assert!(prompts(&r.s).is_empty(), "a paused agent asks nothing");
    let o = r.s.agents().overview().unwrap();
    assert!(o.agents[0].paused);
    r.s.agents().resume(&r.agent).unwrap();
    assert!(!r.s.agents().overview().unwrap().agents[0].paused);
    let id = ask(&r, &mut a, false);
    wait_prompt(&r.s);
    let _ = id;
}

#[test]
fn settings_connect_disconnect_revoke_and_the_encrypted_log() {
    let r = rig();
    r.s.set_verifier(hello(true));
    let mut a = Sim::open(&r);
    let o = r.s.agents().overview().unwrap();
    assert!(o.promise.contains("password"), "{}", o.promise);
    assert!(o.agents[0].connected);
    assert!(!o.agents[0].may_list_all);
    r.s.agents().set_may_list_all(&r.agent, true).unwrap();
    // May list all: no consent prompt for a full listing.
    let l = a.call(&r, json!({"op": "list"}));
    assert_eq!(l["ok"], true, "{l}");
    assert!(prompts(&r.s).is_empty());

    let id = ask(&r, &mut a, false);
    let p = wait_prompt(&r.s);
    r.s.agents()
        .respond(
            p["id"].as_str().unwrap(),
            true,
            None,
            Some("session".into()),
            false,
            None,
        )
        .unwrap();
    assert_eq!(a.wait(id)["ok"], true);
    let log = r.s.agents().audit().unwrap();
    assert!(log.iter().any(|e| e.action == "Approved"), "{log:?}");
    assert!(
        !serde_json::to_string(&log).unwrap().contains(PASSWORD),
        "the log never holds a secret"
    );

    let grant = r.s.agents().overview().unwrap().grants[0].id.clone();
    r.s.agents().revoke(&grant).unwrap();
    assert!(r.s.agents().overview().unwrap().grants.is_empty());
    r.s.agents().clear_audit().unwrap();
    assert!(r.s.agents().audit().unwrap().is_empty());

    // Names are short; a client is one of the three.
    assert_eq!(
        r.s.agents().connect("  ", "cursor").unwrap_err().code,
        "bad_request"
    );
    assert_eq!(
        r.s.agents()
            .connect(&"x".repeat(41), "cursor")
            .unwrap_err()
            .code,
        "bad_request"
    );
    assert_eq!(
        r.s.agents().connect("A", "emacs").unwrap_err().code,
        "bad_request"
    );
    let c = r.s.agents().connect("Cursor", "cursor").unwrap();
    assert!(c.snippet.contains(&c.agent.id));
    assert!(c.claude_command.is_none());
    assert_eq!(r.s.agents().overview().unwrap().agents.len(), 2);

    // Disconnecting ends the agent's connection and forgets it.
    r.s.agents().disconnect(&r.agent).unwrap();
    let o = r.s.agents().overview().unwrap();
    assert_eq!(o.agents.len(), 1);
    assert_eq!(o.agents[0].label, "Cursor");
    assert_eq!(
        r.s.agents().disconnect(&r.agent).unwrap_err().code,
        "not_found",
        "an agent that is already gone is not found"
    );
}

#[test]
fn the_config_is_written_only_to_the_file_the_owner_picked() {
    let r = rig();
    let c = r.s.agents().connect("Cursor", "cursor").unwrap();
    let file = r._dir.path().join("mcp.json");
    std::fs::write(
        &file,
        r#"{"theme":"dark","mcpServers":{"fs":{"command":"x"}}}"#,
    )
    .unwrap();
    let w =
        r.s.agents()
            .write_config(&c.agent.id, "cursor", file.to_str().unwrap())
            .unwrap();
    assert_eq!(w.name, "keylet");
    let v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(v["theme"], "dark");
    assert_eq!(v["mcpServers"]["fs"]["command"], "x");
    assert_eq!(v["mcpServers"]["keylet"]["args"][1], c.agent.id.as_str());
    // An agent that isn't connected has nothing to write.
    assert_eq!(
        r.s.agents()
            .write_config(&"0".repeat(32), "cursor", file.to_str().unwrap())
            .unwrap_err()
            .code,
        "not_found"
    );
}
