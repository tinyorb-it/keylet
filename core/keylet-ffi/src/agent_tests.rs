//! The Agent Bridge through the FFI surface, on a real (throwaway) vault: the audit log and the
//! agents are encrypted local-only records, newest first; TOTP fills carry only the code; the
//! lock ends every grant.

use super::*;
use crate::{KdfClass, LoginInput, new_vault_id};

const PW: &str = "correct horse";
const T0: u64 = 1_800_000_000_000;
const LABEL: &str = "Zebra-Agent-7Q";
const PASSWORD: &str = "pw-Zx81-unique";

fn keys() -> Vec<u8> {
    vec![7u8; 96]
}

fn setup() -> (tempfile::TempDir, String, Arc<KeyletVault>, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
    let v = KeyletVault::create(
        path.clone(),
        PW.into(),
        KdfClass::Constrained,
        keys(),
        new_vault_id().unwrap(),
        None,
    )
    .unwrap();
    let id = v
        .add(LoginInput {
            title: "GitHub".into(),
            username: "octo@github.com".into(),
            password: PASSWORD.into(),
            urls: vec!["https://github.com/login".into()],
            notes: String::new(),
            totp: Some("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into()),
            favorite: false,
        })
        .unwrap();
    (dir, path, v, id)
}

fn sent(fx: &[AgentEffect]) -> Vec<serde_json::Value> {
    fx.iter()
        .filter_map(|e| match e {
            AgentEffect::Send { json, .. } => Some(serde_json::from_slice(json).unwrap()),
            _ => None,
        })
        .collect()
}

fn frame(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

/// Approves a grant on `conn` and returns its id.
fn grant(
    b: &AgentBroker,
    conn: u64,
    item: &str,
    totp: bool,
    scope: AgentScope,
    req: u64,
) -> String {
    let fx = b
        .receive(conn, frame(serde_json::json!({"id": req, "op": "request_access", "ref": item, "purpose": "sign in", "totp": totp})), T0)
        .unwrap();
    let AgentEffect::AskAccess { prompt } = &fx[0] else {
        panic!("{fx:?}")
    };
    assert_eq!(prompt.origins, ["https://github.com"]);
    let fx = b
        .answer_access(
            prompt.ticket,
            AgentDecision::Allow {
                origin: "https://github.com".into(),
                scope,
                totp,
            },
            T0,
        )
        .unwrap();
    sent(&fx)[0]["grant_id"].as_str().unwrap().to_owned()
}

fn fill(b: &AgentBroker, conn: u64, g: &str, op: &str, req: u64) -> AgentFillSecret {
    let fx = b
        .receive(conn, frame(serde_json::json!({"id": req, "op": op, "grant_id": g, "origin": "https://github.com"})), T0)
        .unwrap();
    let Some(AgentEffect::Fill { order }) = fx
        .into_iter()
        .find(|e| matches!(e, AgentEffect::Fill { .. }))
    else {
        panic!("no fill order")
    };
    assert!(b.route(order.call_id.clone(), 42, false).unwrap());
    let r = b
        .agent_fill(
            42,
            order.call_id.clone(),
            "https://github.com".into(),
            3,
            T0,
        )
        .unwrap();
    let s = r.secret.expect("released");
    let fx = b
        .fill_result(42, order.call_id, true, String::new(), T0)
        .unwrap();
    assert_eq!(sent(&fx)[0]["filled"], true);
    s
}

#[test]
fn full_flow_on_a_real_vault() {
    let (_dir, _path, v, item) = setup();
    let b = AgentBroker::new(v.clone());
    let agent = b
        .add_agent(LABEL.into(), AgentClient::ClaudeCode, false, T0)
        .unwrap();
    assert_eq!(agent.id.len(), 32);
    let conn = b.connect(AgentPeer::default()).unwrap();
    let fx = b
        .receive(
            conn,
            frame(serde_json::json!({"id": 1, "op": "hello", "v": 1, "agent": agent.id})),
            T0,
        )
        .unwrap();
    assert_eq!(sent(&fx)[0]["label"], LABEL);

    let fx = b
        .receive(
            conn,
            frame(serde_json::json!({"id": 2, "op": "list", "site": "github.com"})),
            T0,
        )
        .unwrap();
    let items = sent(&fx)[0]["items"].clone();
    assert_eq!(items[0]["ref"], item.as_str());
    assert_eq!(items[0]["username_hint"], "o•••@g•••.com");

    let g = grant(&b, conn, &item, true, AgentScope::Session, 3);
    let s = fill(&b, conn, &g, "fill", 4);
    assert_eq!(
        (s.username.as_str(), s.password.as_str(), s.totp.as_str()),
        ("octo@github.com", PASSWORD, "")
    );
    let s = fill(&b, conn, &g, "totp_fill", 5);
    assert!(s.password.is_empty() && s.username.is_empty());
    assert_eq!(s.totp.len(), 6);

    // The lock ends the grant; the broker answers `locked` until the owner unlocks.
    v.lock().unwrap();
    let _ = b.locked().unwrap();
    assert!(b.grants(T0).unwrap().is_empty());
    let fx = b
        .receive(conn, frame(serde_json::json!({"id": 6, "op": "fill", "grant_id": g, "origin": "https://github.com"})), T0)
        .unwrap();
    assert_eq!(sent(&fx)[0]["err"], "locked");
    assert!(matches!(b.audit_log(), Err(KeyletError::Locked)));
    v.unlock(PW.into(), keys()).unwrap();
    let fx = b
        .receive(conn, frame(serde_json::json!({"id": 7, "op": "fill", "grant_id": g, "origin": "https://github.com"})), T0)
        .unwrap();
    assert_eq!(sent(&fx)[0]["err"], "no_grant");
}

#[test]
fn audit_log_is_encrypted_local_and_newest_first() {
    let (_dir, path, v, item) = setup();
    let b = AgentBroker::new(v.clone());
    let agent = b
        .add_agent(LABEL.into(), AgentClient::Cursor, false, T0)
        .unwrap();
    let conn = b.connect(AgentPeer::default()).unwrap();
    b.receive(
        conn,
        frame(serde_json::json!({"id": 1, "op": "hello", "v": 1, "agent": agent.id})),
        T0,
    )
    .unwrap();
    let g = grant(&b, conn, &item, false, AgentScope::OneUse, 2);
    fill(&b, conn, &g, "fill", 3);
    let log = b.audit_log().unwrap();
    let actions: Vec<&str> = log.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["Filled", "Approved", "Connected"]);
    assert!(log.iter().all(|e| e.agent_label == LABEL));
    assert_eq!(log[0].origin, "https://github.com");

    // On disk: the records exist, and neither the label, the origin nor the password is there in
    // the clear.
    v.lock().unwrap();
    let raw = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{path}-wal")).unwrap_or_default();
    for hay in [&raw, &wal] {
        for needle in [
            LABEL.as_bytes(),
            b"https://github.com",
            PASSWORD.as_bytes(),
            b"Approved",
        ] {
            assert!(
                !hay.windows(needle.len()).any(|w| w == needle),
                "{:?} in the database",
                String::from_utf8_lossy(needle)
            );
        }
    }
    let db = keylet_store::Store::open(std::path::Path::new(&path)).unwrap();
    assert!(db.local_record("agent_audit").unwrap().is_some());
    assert!(db.local_record("agents").unwrap().is_some());
    drop(db);

    // Readable again after unlock, by a new broker (nothing kept in memory).
    v.unlock(PW.into(), keys()).unwrap();
    let b2 = AgentBroker::new(v);
    assert_eq!(b2.audit_log().unwrap().len(), 3);
    assert_eq!(b2.agents().unwrap()[0].label, LABEL);
    b2.clear_audit_log().unwrap();
    assert!(b2.audit_log().unwrap().is_empty());
}

#[test]
fn texts() {
    assert!(agent_promise().starts_with("Keylet's tools never give an agent a password"));
    assert!(agent_strict_promise().contains("Touch ID"));
    assert!(agent_prompt_notice("A".into(), "https://x.com".into(), "u".into()).contains("as u."));
}
