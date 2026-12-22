//! Broker tests against a fake vault: grant lifecycle and expiry, consent gating of the list,
//! origin and connection checks, rate limits, the audit log, and that no reply to an agent ever
//! carries a secret (property test over random vault contents).

use crate::broker::{
    CALL_TIMEOUT_MS, FILL_WINDOW_MS, GRANT_MINUTES_MS, MAX_FILLS_PER_WINDOW, MAX_PROMPTS_PER_HOUR,
};
use crate::records::{self, AGENTS_RECORD, AUDIT_RECORD};
use crate::*;
use proptest::prelude::*;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Default)]
struct FakeVault {
    locked: RefCell<bool>,
    logins: Vec<(LoginMeta, String, String)>,
    records: RefCell<HashMap<String, Vec<u8>>>,
}

impl FakeVault {
    fn with(logins: Vec<(LoginMeta, String, String)>) -> Self {
        Self {
            logins,
            ..Self::default()
        }
    }
    fn lock(&self, on: bool) {
        *self.locked.borrow_mut() = on;
    }
}

impl AgentVault for FakeVault {
    fn is_unlocked(&self) -> bool {
        !*self.locked.borrow()
    }
    fn logins(&self) -> Result<Vec<LoginMeta>, VaultFault> {
        Ok(self.logins.iter().map(|l| l.0.clone()).collect())
    }
    fn login(&self, id: &str) -> Result<LoginMeta, VaultFault> {
        self.logins
            .iter()
            .find(|l| l.0.id == id)
            .map(|l| l.0.clone())
            .ok_or(VaultFault::NotFound)
    }
    /// A stand-in public suffix list: two labels, three under `co.uk` or the shared host `github.io`.
    /// The real list is tested through the vault in keylet-ffi.
    fn registrable_domain(&self, host: &str) -> Option<String> {
        if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
            return None;
        }
        let labels: Vec<&str> = host.split('.').collect();
        let suffix = labels[labels.len() - 2..].join(".");
        let n = if suffix == "co.uk" || suffix == "github.io" {
            3
        } else {
            2
        };
        (labels.len() >= n).then(|| labels[labels.len() - n..].join("."))
    }
    fn matching_ids(&self, host: &str) -> Result<Vec<String>, VaultFault> {
        Ok(self
            .logins
            .iter()
            .filter(|l| {
                l.0.urls
                    .iter()
                    .any(|u| origin::site_host(u).as_deref() == Some(host))
            })
            .map(|l| l.0.id.clone())
            .collect())
    }
    fn fill_secret(&self, id: &str, kind: FillKind, _now: u64) -> Result<FillSecret, VaultFault> {
        let l = self
            .logins
            .iter()
            .find(|l| l.0.id == id)
            .ok_or(VaultFault::NotFound)?;
        Ok(match kind {
            FillKind::Login => FillSecret {
                username: l.0.username.clone(),
                password: l.1.clone(),
                totp: String::new(),
            },
            FillKind::Totp => FillSecret {
                username: String::new(),
                password: String::new(),
                totp: l.2.clone(),
            },
        })
    }
    fn read_record(&self, name: &str, _floor: usize) -> Result<Option<Vec<u8>>, VaultFault> {
        if !self.is_unlocked() {
            return Err(VaultFault::Locked);
        }
        Ok(self.records.borrow().get(name).cloned())
    }
    fn write_record(&self, name: &str, bytes: &[u8], _floor: usize) -> Result<(), VaultFault> {
        self.records
            .borrow_mut()
            .insert(name.to_owned(), bytes.to_vec());
        Ok(())
    }
}

fn login(id: &str, title: &str, user: &str, urls: &[&str], totp: bool) -> LoginMeta {
    LoginMeta {
        id: id.into(),
        title: title.into(),
        username: user.into(),
        urls: urls.iter().map(|u| (*u).to_owned()).collect(),
        has_totp: totp,
    }
}

fn vault() -> FakeVault {
    FakeVault::with(vec![
        (
            login(
                "gh",
                "GitHub",
                "octo@github.com",
                &["https://github.com/login"],
                true,
            ),
            "hunter2-gh".into(),
            "123456".into(),
        ),
        (
            login("bank", "Bank – private", "me", &["bank.example"], false),
            "s3cret-bank".into(),
            String::new(),
        ),
        (
            login("router", "Router", "admin", &["http://192.168.1.1"], false),
            "router-pw".into(),
            String::new(),
        ),
    ])
}

const T0: u64 = 1_800_000_000_000;

struct H {
    b: Broker,
    v: FakeVault,
    agent: AgentRecord,
    next_id: u64,
}

impl H {
    fn new() -> Self {
        Self::with(vault())
    }
    fn with(v: FakeVault) -> Self {
        let mut b = Broker::new();
        let agent = b
            .add_agent(&v, "Claude Code", ClientKind::ClaudeCode, false, T0)
            .unwrap();
        Self {
            b,
            v,
            agent,
            next_id: 0,
        }
    }
    fn conn(&mut self) -> ConnId {
        let c = self.b.connect(PeerInfo::default());
        let r = self.call(c, json!({"op": "hello", "v": 1, "agent": self.agent.id, "client": "claude-code\u{202E}evil"}), T0);
        assert_eq!(ok(&r), json!(true), "{r:?}");
        c
    }
    fn call(&mut self, conn: ConnId, mut req: Value, now: u64) -> Vec<Effect> {
        self.next_id += 1;
        req["id"] = json!(self.next_id);
        self.b
            .receive(&self.v, conn, &serde_json::to_vec(&req).unwrap(), now)
    }
    /// request_access + Allow, returning the grant id.
    fn grant(&mut self, conn: ConnId, item: &str, scope: Scope, totp: bool, now: u64) -> String {
        let fx = self.call(
            conn,
            json!({"op": "request_access", "ref": item, "purpose": "sign in", "totp": totp}),
            now,
        );
        let p = ask(&fx).expect("a prompt");
        let fx = self.b.answer_access(
            &self.v,
            p.ticket,
            Decision::Allow {
                origin: p.origins[0].clone(),
                scope,
                totp,
            },
            now,
        );
        sent(&fx)[0]["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned()
    }
    /// A full fill through a routed extension connection. Returns the agent's reply.
    fn fill(&mut self, conn: ConnId, grant: &str, origin: &str, kind: FillKind, now: u64) -> Value {
        let op = if kind == FillKind::Login {
            "fill"
        } else {
            "totp_fill"
        };
        let fx = self.call(
            conn,
            json!({"op": op, "grant_id": grant, "origin": origin}),
            now,
        );
        let Some(order) = fill_order(&fx) else {
            return sent(&fx)[0].clone();
        };
        assert!(self.b.route(&order.call_id, 7, false));
        let (secret, fx2) = self
            .b
            .agent_fill(&self.v, 7, &order.call_id, origin, &[], 3, now);
        if secret.is_err() {
            return sent(&fx2)[0].clone();
        }
        let fx3 = self
            .b
            .fill_result(&self.v, 7, &order.call_id, true, "", now);
        sent(&fx3)[0].clone()
    }
}

fn sent(fx: &[Effect]) -> Vec<Value> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Send { json, .. } => Some(serde_json::from_slice(json).unwrap()),
            _ => None,
        })
        .collect()
}
fn ok(fx: &[Effect]) -> Value {
    sent(fx)
        .first()
        .map(|v| v["ok"].clone())
        .unwrap_or(Value::Null)
}
fn err(fx: &[Effect]) -> String {
    sent(fx)
        .first()
        .and_then(|v| v["err"].as_str().map(str::to_owned))
        .unwrap_or_default()
}
fn ask(fx: &[Effect]) -> Option<AccessPrompt> {
    fx.iter().find_map(|e| match e {
        Effect::AskAccess(p) => Some(p.clone()),
        _ => None,
    })
}
fn consent(fx: &[Effect]) -> Option<ConsentPrompt> {
    fx.iter().find_map(|e| match e {
        Effect::AskConsent(p) => Some(p.clone()),
        _ => None,
    })
}
fn fill_order(fx: &[Effect]) -> Option<FillOrder> {
    fx.iter().find_map(|e| match e {
        Effect::Fill(o) => Some(o.clone()),
        _ => None,
    })
}

#[test]
fn hello_checks_the_agent_and_lock_state() {
    let mut h = H::new();
    let c = h.b.connect(PeerInfo::default());
    // Before hello nothing works.
    assert_eq!(
        err(&h.call(c, json!({"op": "list", "site": "github.com"}), T0)),
        "bad_request"
    );
    assert_eq!(
        err(&h.call(
            c,
            json!({"op": "hello", "v": 1, "agent": "f".repeat(32)}),
            T0
        )),
        "unknown_agent"
    );
    assert_eq!(
        err(&h.call(c, json!({"op": "hello", "v": 2, "agent": h.agent.id}), T0)),
        "version"
    );
    let fx = h.call(
        c,
        json!({"op": "hello", "v": 1, "agent": h.agent.id, "client": "x"}),
        T0,
    );
    assert_eq!(sent(&fx)[0]["label"], "Claude Code");
    // The client name is cleaned (bidi override gone).
    let c2 = h.conn();
    let info =
        h.b.connections()
            .into_iter()
            .find(|i| i.conn == c2)
            .unwrap();
    assert_eq!(info.client_name, "claude-codeevil");
    // Locked: hello is accepted, tools answer `locked`, no prompt is raised.
    h.v.lock(true);
    let c3 = h.b.connect(PeerInfo::default());
    let fx = h.call(c3, json!({"op": "hello", "v": 1, "agent": h.agent.id}), T0);
    assert_eq!(sent(&fx)[0]["locked"], true);
    let fx = h.call(
        c3,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        T0,
    );
    assert_eq!(err(&fx), "locked");
    assert!(ask(&fx).is_none());
    // Garbage closes the connection.
    assert_eq!(
        h.b.receive(&h.v, c3, b"nope", T0),
        vec![Effect::Close { conn: c3 }]
    );
}

#[test]
fn list_needs_a_site_or_consent_and_masks_usernames() {
    let mut h = H::new();
    let c = h.conn();
    let fx = h.call(c, json!({"op": "list", "site": "https://github.com/x"}), T0);
    let items = sent(&fx)[0]["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0],
        json!({"ref": "gh", "title": "GitHub", "site": "github.com", "username_hint": "o•••@g•••.com", "has_totp": true})
    );
    // No site: the owner is asked once. Refused → site required from then on, no new prompt.
    let fx = h.call(c, json!({"op": "list"}), T0);
    let p = consent(&fx).expect("consent prompt");
    assert_eq!(p.agent_label, "Claude Code");
    let fx = h.b.answer_consent(&h.v, p.ticket, false, T0);
    assert_eq!(err(&fx), "consent_denied");
    let fx = h.call(c, json!({"op": "list"}), T0);
    assert_eq!(err(&fx), "site_required");
    assert!(consent(&fx).is_none());
    // A new connection may ask again; Allow lists everything and is remembered for the agent.
    let c2 = h.conn();
    let p = consent(&h.call(c2, json!({"op": "list"}), T0)).unwrap();
    let fx = h.b.answer_consent(&h.v, p.ticket, true, T0);
    assert_eq!(sent(&fx)[0]["items"].as_array().unwrap().len(), 3);
    assert!(h.b.agents(&h.v).unwrap()[0].may_list_all);
    let fx = h.call(c, json!({"op": "list"}), T0);
    assert_eq!(sent(&fx)[0]["items"].as_array().unwrap().len(), 3);
    // Revocable in Settings.
    h.b.set_may_list_all(&h.v, &h.agent.id.clone(), false, T0)
        .unwrap();
    let c3 = h.conn();
    assert!(consent(&h.call(c3, json!({"op": "list"}), T0)).is_some());
}

#[test]
fn grant_lifecycle_one_use() {
    let mut h = H::new();
    let c = h.conn();
    let fx = h.call(
        c,
        json!({"op": "request_access", "ref": "gh", "purpose": "  deploy\nthe app \u{200B}"}),
        T0,
    );
    let p = ask(&fx).unwrap();
    assert_eq!(p.purpose, "deploy the app");
    assert_eq!(p.origins, ["https://github.com"]);
    assert_eq!(
        p.username, "octo@github.com",
        "the owner sees the real username"
    );
    assert!(sent(&fx).is_empty(), "the agent waits for the owner");
    let fx = h.b.answer_access(
        &h.v,
        p.ticket,
        Decision::Allow {
            origin: "https://github.com".into(),
            scope: Scope::OneUse,
            totp: false,
        },
        T0,
    );
    let r = &sent(&fx)[0];
    assert_eq!(r["scope"], "one_use");
    assert_eq!(r["expires_ms"], json!(T0 + GRANT_MINUTES_MS));
    let g = r["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(h.b.grants(T0).len(), 1);
    let r = h.fill(c, &g, "https://github.com", FillKind::Login, T0 + 1);
    assert_eq!(r["filled"], true, "{r}");
    // Used once: gone.
    assert!(h.b.grants(T0 + 2).is_empty());
    assert_eq!(
        h.fill(c, &g, "https://github.com", FillKind::Login, T0 + 2)["err"],
        "no_grant"
    );
    let log = h.b.audit_log(&h.v).unwrap();
    let actions: Vec<_> = log.iter().map(|e| e.action).collect();
    assert_eq!(actions[..2], [AuditAction::Filled, AuditAction::Approved]);
    assert_eq!(log[0].origin, "https://github.com");
    assert_eq!(log[0].detail, "tab 3");
}

#[test]
fn grants_expire_and_end_with_their_connection_or_the_lock() {
    let mut h = H::new();
    let c = h.conn();
    let g15 = h.grant(c, "gh", Scope::FifteenMinutes, false, T0);
    assert_eq!(
        h.fill(c, &g15, "https://github.com", FillKind::Login, T0 + 1)["filled"],
        true
    );
    assert_eq!(
        h.fill(c, &g15, "https://github.com", FillKind::Login, T0 + 2)["filled"],
        true,
        "15 min grants are reusable"
    );
    let r = h.fill(
        c,
        &g15,
        "https://github.com",
        FillKind::Login,
        T0 + GRANT_MINUTES_MS,
    );
    assert_eq!(r["err"], "no_grant");
    // Session grants last until the lock…
    let gs = h.grant(c, "gh", Scope::Session, false, T0 + GRANT_MINUTES_MS);
    let later = T0 + 5 * GRANT_MINUTES_MS;
    assert_eq!(
        h.fill(c, &gs, "https://github.com", FillKind::Login, later)["filled"],
        true
    );
    let fx = h.b.lock();
    assert!(fx.contains(&Effect::Changed));
    assert!(h.b.grants(later).is_empty());
    assert_eq!(
        h.fill(c, &gs, "https://github.com", FillKind::Login, later)["err"],
        "no_grant"
    );
    // …or until their connection closes. Another connection can never use them.
    let gs2 = h.grant(c, "gh", Scope::Session, false, later);
    let other = h.conn();
    assert_eq!(
        h.fill(other, &gs2, "https://github.com", FillKind::Login, later)["err"],
        "no_grant"
    );
    h.b.disconnect(c);
    assert!(h.b.grants(later).is_empty());
    // tick() drops expired grants for the UI.
    let c3 = h.conn();
    h.grant(c3, "gh", Scope::FifteenMinutes, false, later);
    assert_eq!(h.b.grants(later).len(), 1);
    let fx = h.b.tick(&h.v, later + GRANT_MINUTES_MS);
    assert!(fx.contains(&Effect::Changed));
    assert!(h.b.grants(later).is_empty());
}

#[test]
fn deny_timeout_and_revoke() {
    let mut h = H::new();
    let c = h.conn();
    let p = ask(&h.call(
        c,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        T0,
    ))
    .unwrap();
    assert_eq!(
        err(&h.b.answer_access(&h.v, p.ticket, Decision::Deny, T0)),
        "denied"
    );
    // An origin that wasn't offered is a denial.
    let p = ask(&h.call(
        c,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        T0,
    ))
    .unwrap();
    let fx = h.b.answer_access(
        &h.v,
        p.ticket,
        Decision::Allow {
            origin: "https://evil.example".into(),
            scope: Scope::Session,
            totp: false,
        },
        T0,
    );
    assert_eq!(err(&fx), "denied");
    // The broker times prompts out on its own too.
    let p = ask(&h.call(
        c,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        T0,
    ))
    .unwrap();
    let fx = h.b.tick(&h.v, T0 + 80_000);
    assert!(fx.contains(&Effect::CancelPrompt { ticket: p.ticket }));
    assert_eq!(err(&fx), "denied");
    let t = T0 + 90_000;
    let g = h.grant(c, "gh", Scope::Session, false, t);
    h.b.revoke(&h.v, &g, t);
    assert_eq!(
        h.fill(c, &g, "https://github.com", FillKind::Login, t)["err"],
        "no_grant"
    );
    let actions: Vec<_> =
        h.b.audit_log(&h.v)
            .unwrap()
            .iter()
            .map(|e| e.action)
            .collect();
    assert_eq!(actions[0], AuditAction::Revoked);
    assert!(
        actions
            .iter()
            .filter(|a| **a == AuditAction::Denied)
            .count()
            == 3
    );
    // Unknown item, a login with no https URL, no purpose.
    assert_eq!(
        err(&h.call(
            c,
            json!({"op": "request_access", "ref": "nope", "purpose": "x"}),
            T0
        )),
        "not_found"
    );
    assert_eq!(
        err(&h.call(
            c,
            json!({"op": "request_access", "ref": "router", "purpose": "x"}),
            T0
        )),
        "no_https_site"
    );
    assert_eq!(
        err(&h.call(
            c,
            json!({"op": "request_access", "ref": "gh", "purpose": " \u{202E} "}),
            T0
        )),
        "purpose_required"
    );
}

#[test]
fn totp_needs_its_own_grant() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, false, T0);
    assert_eq!(
        h.fill(c, &g, "https://github.com", FillKind::Totp, T0)["err"],
        "no_totp_grant"
    );
    let g2 = h.grant(c, "gh", Scope::OneUse, true, T0);
    assert_eq!(
        h.fill(c, &g2, "https://github.com", FillKind::Totp, T0)["filled"],
        true
    );
    // One use of each: the password is still there, the code is spent.
    assert_eq!(
        h.fill(c, &g2, "https://github.com", FillKind::Totp, T0)["err"],
        "no_grant"
    );
    assert_eq!(
        h.fill(c, &g2, "https://github.com", FillKind::Login, T0)["filled"],
        true
    );
    assert_eq!(
        h.fill(c, &g2, "https://github.com", FillKind::Login, T0)["err"],
        "no_grant"
    );
}

#[test]
fn totp_secret_carries_only_the_code_and_login_only_the_password() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, true, T0);
    for (kind, expect_pw, expect_code) in [
        (FillKind::Login, "hunter2-gh", ""),
        (FillKind::Totp, "", "123456"),
    ] {
        let op = if kind == FillKind::Login {
            "fill"
        } else {
            "totp_fill"
        };
        let o = fill_order(&h.call(
            c,
            json!({"op": op, "grant_id": g, "origin": "https://github.com"}),
            T0,
        ))
        .unwrap();
        h.b.route(&o.call_id, 9, false);
        let (s, _) =
            h.b.agent_fill(&h.v, 9, &o.call_id, "https://github.com", &[], 1, T0);
        let s = s.unwrap();
        assert_eq!(
            (s.password.as_str(), s.totp.as_str()),
            (expect_pw, expect_code)
        );
        h.b.fill_result(&h.v, 9, &o.call_id, true, "", T0);
    }
}

#[test]
fn origins_are_exact_https_and_checked_twice() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, false, T0);
    for (origin, code) in [
        ("http://github.com", "not_https"),
        ("https://github.com/login", "bad_origin"),
        ("https://gist.github.com", "origin_mismatch"),
        ("https://www.github.com", "origin_mismatch"),
        ("github.com", "bad_origin"),
    ] {
        let fx = h.call(
            c,
            json!({"op": "fill", "grant_id": g, "origin": origin}),
            T0,
        );
        assert_eq!(err(&fx), code, "{origin}");
    }
    // The extension's report must match too, and only the routed connection may ask.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com:443/"}),
        T0,
    ))
    .unwrap();
    assert_eq!(o.origin, "https://github.com");
    // Not routed yet: nobody gets it.
    assert_eq!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &[], 1, T0)
            .0,
        Err(FillRefusal::WrongConnection)
    );
    assert!(h.b.route(&o.call_id, 5, true));
    assert!(!h.b.route(&o.call_id, 6, false), "routed once");
    assert_eq!(
        h.b.agent_fill(&h.v, 6, &o.call_id, "https://github.com", &[], 1, T0)
            .0,
        Err(FillRefusal::WrongConnection)
    );
    assert_eq!(
        h.b.agent_fill(&h.v, 5, "unknown", "https://github.com", &[], 1, T0)
            .0,
        Err(FillRefusal::NoCall)
    );
    let (r, fx) =
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://gist.github.com", &[], 1, T0);
    assert_eq!(r, Err(FillRefusal::OriginMismatch));
    assert_eq!(err(&fx), "refused");
    // That call is over; the grant is free again (nothing was released).
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0,
    ))
    .unwrap();
    h.b.route(&o.call_id, 5, true);
    assert!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &[], 4, T0)
            .0
            .is_ok()
    );
    // Released once only.
    assert_eq!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &[], 4, T0)
            .0,
        Err(FillRefusal::WrongConnection)
    );
    h.b.fill_result(&h.v, 5, &o.call_id, true, "", T0);
    let top = &h.b.audit_log(&h.v).unwrap()[0];
    assert_eq!(
        top.detail,
        "tab 4, Touch ID or Windows Hello (automated browser)"
    );
}

#[test]
fn form_targets_must_be_on_the_granted_site() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, false, T0);
    let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    // Another site, http, a non-origin, no scheme: refused before anything is released, and the
    // agent is told why.
    for bad in [
        s(&["https://evil.test"]),
        s(&["https://github.com", "https://evil.test"]),
        s(&["http://github.com"]),
        s(&["https://github.com/login"]),
        s(&["github.com"]),
        s(&[""]),
        s(&["https://github.com.evil.test"]),
        (0..65)
            .map(|i| format!("https://a{i}.github.com"))
            .collect(),
    ] {
        let o = fill_order(&h.call(
            c,
            json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
            T0,
        ))
        .unwrap();
        assert!(h.b.route(&o.call_id, 5, false));
        let (r, fx) =
            h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &bad, 1, T0);
        assert_eq!(r, Err(FillRefusal::FormRefused), "{bad:?}");
        assert_eq!(err(&fx), "form_refused");
    }
    // The same origin, another subdomain of the same site, a port: fine.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0,
    ))
    .unwrap();
    assert!(h.b.route(&o.call_id, 5, false));
    let ok = s(&[
        "https://github.com",
        "https://gist.github.com",
        "https://www.github.com:8443",
    ]);
    assert!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &ok, 1, T0)
            .0
            .is_ok()
    );
}

#[test]
fn shared_hosts_and_hosts_without_a_site_match_only_themselves() {
    let sites =
        |granted: &str, action: &str| crate::broker::same_site(&H::new().v, action, granted);
    // Shared-host suffixes: a tenant is not its neighbour.
    assert!(!sites("https://a.github.io", "https://b.github.io"));
    assert!(sites("https://a.github.io", "https://a.github.io"));
    assert!(sites("https://a.github.io", "https://x.a.github.io"));
    // Multi-label public suffix.
    assert!(sites(
        "https://login.example.co.uk",
        "https://www.example.co.uk"
    ));
    assert!(!sites("https://example.co.uk", "https://other.co.uk"));
    // IP literals and single labels: the identical origin only.
    assert!(sites("https://127.0.0.1:8443", "https://127.0.0.1:8443"));
    assert!(!sites("https://127.0.0.1:8443", "https://127.0.0.1:9000"));
    assert!(!sites("https://127.0.0.1", "https://127.0.0.2"));
    assert!(sites("https://localhost:8443", "https://localhost:8443"));
    assert!(!sites("https://localhost", "https://localhost:8443"));
    assert!(!sites("https://localhost", "https://app.localhost"));
}

#[test]
fn failed_and_late_fills() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::OneUse, false, T0);
    // The extension found no tab: the agent hears why, the one use is not spent.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0,
    ))
    .unwrap();
    h.b.route(&o.call_id, 5, false);
    assert_eq!(
        err(&h.b.fill_result(&h.v, 5, &o.call_id, false, "no_tab", T0)),
        "no_tab"
    );
    // A busy grant refuses a second fill; a call that never finishes times out.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0,
    ))
    .unwrap();
    assert_eq!(
        err(&h.call(
            c,
            json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
            T0
        )),
        "busy"
    );
    let fx = h.b.tick(&h.v, T0 + CALL_TIMEOUT_MS);
    assert_eq!(err(&fx), "timeout");
    assert_eq!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &[], 1, T0)
            .0,
        Err(FillRefusal::NoCall)
    );
    // The app's own failure (no browser, Touch ID refused).
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0 + CALL_TIMEOUT_MS,
    ))
    .unwrap();
    assert_eq!(
        err(&h.b.fail_call(&h.v, &o.call_id, "presence_failed", T0)),
        "presence_failed"
    );
    assert_eq!(h.b.grants(T0 + CALL_TIMEOUT_MS).len(), 1, "still unused");
    // A reason that isn't a code becomes `not_filled`.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0 + CALL_TIMEOUT_MS,
    ))
    .unwrap();
    assert_eq!(
        err(&h.b.fail_call(&h.v, &o.call_id, "<b>hi</b>", T0)),
        "not_filled"
    );
    // A locked vault answers `locked` to fills in flight.
    let o = fill_order(&h.call(
        c,
        json!({"op": "fill", "grant_id": g, "origin": "https://github.com"}),
        T0 + CALL_TIMEOUT_MS,
    ))
    .unwrap();
    let fx = h.b.lock();
    assert_eq!(err(&fx), "locked");
    assert_eq!(
        h.b.agent_fill(&h.v, 5, &o.call_id, "https://github.com", &[], 1, T0)
            .0,
        Err(FillRefusal::NoCall)
    );
}

#[test]
fn prompt_rate_limits_pause_the_agent() {
    let mut h = H::new();
    let c = h.conn();
    for _ in 0..3 {
        assert!(
            ask(&h.call(
                c,
                json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
                T0
            ))
            .is_some()
        );
    }
    // A fourth pending prompt on this connection is refused at once.
    let fx = h.call(
        c,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        T0,
    );
    assert_eq!(err(&fx), "busy");
    // Ten an hour per agent, across connections; the eleventh pauses it.
    let mut t = T0;
    let c2 = h.conn();
    for _ in 3..MAX_PROMPTS_PER_HOUR {
        t += 1;
        let p = ask(&h.call(
            c2,
            json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
            t,
        ))
        .unwrap();
        h.b.answer_access(&h.v, p.ticket, Decision::Deny, t);
    }
    let fx = h.call(
        c2,
        json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
        t + 1,
    );
    assert_eq!(err(&fx), "paused");
    assert!(fx.iter().any(|e| matches!(e, Effect::Notify { body, .. } if body.contains("Paused: Claude Code asked too often"))));
    assert!(h.b.agents(&h.v).unwrap()[0].paused);
    // Still paused an hour later, and consent prompts too, until the owner resumes it.
    let later = t + 2 * 3600 * 1000;
    let c3 = h.conn();
    assert_eq!(
        err(&h.call(
            c3,
            json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
            later
        )),
        "paused"
    );
    assert_eq!(err(&h.call(c3, json!({"op": "list"}), later)), "paused");
    h.b.resume(&h.v, &h.agent.id.clone()).unwrap();
    assert!(
        ask(&h.call(
            c3,
            json!({"op": "request_access", "ref": "gh", "purpose": "x"}),
            later
        ))
        .is_some()
    );
}

#[test]
fn fill_rate_limit_per_origin() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, true, T0);
    for i in 0..MAX_FILLS_PER_WINDOW as u64 {
        assert_eq!(
            h.fill(c, &g, "https://github.com", FillKind::Login, T0 + i)["filled"],
            true
        );
    }
    assert_eq!(
        h.fill(c, &g, "https://github.com", FillKind::Login, T0 + 10)["err"],
        "rate_limited"
    );
    // Codes are counted on their own; the window slides.
    assert_eq!(
        h.fill(c, &g, "https://github.com", FillKind::Totp, T0 + 10)["filled"],
        true
    );
    assert_eq!(
        h.fill(
            c,
            &g,
            "https://github.com",
            FillKind::Login,
            T0 + FILL_WINDOW_MS
        )["filled"],
        true
    );
}

#[test]
fn disconnect_agent_closes_its_connections() {
    let mut h = H::new();
    let c = h.conn();
    let g = h.grant(c, "gh", Scope::Session, false, T0);
    let id = h.agent.id.clone();
    let fx = h.b.remove_agent(&h.v, &id, T0).unwrap();
    assert!(fx.contains(&Effect::Close { conn: c }));
    assert!(h.b.grants(T0).is_empty());
    assert!(h.b.agents(&h.v).unwrap().is_empty());
    let c2 = h.b.connect(PeerInfo::default());
    assert_eq!(
        err(&h.call(c2, json!({"op": "hello", "v": 1, "agent": id}), T0)),
        "unknown_agent"
    );
    let _ = g;
    let actions: Vec<_> =
        h.b.audit_log(&h.v)
            .unwrap()
            .iter()
            .map(|e| e.action)
            .collect();
    assert_eq!(actions.first(), Some(&AuditAction::Disconnected));
    assert_eq!(actions.last(), Some(&AuditAction::Connected));
}

#[test]
fn records_are_kept_by_name() {
    let h = H::new();
    let recs = h.v.records.borrow();
    assert!(records::decode_agents(&recs[AGENTS_RECORD]).is_some());
    assert!(records::decode_audit(&recs[AUDIT_RECORD]).is_some());
}

/// Every byte an agent connection receives, joined.
fn agent_bytes(fx: &[Effect]) -> String {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Send { json, .. } => Some(String::from_utf8_lossy(json).into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn secret_forms(s: &str) -> Vec<String> {
    let b64 = |bytes: &[u8]| {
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
    };
    let json_escaped = serde_json::to_string(s).unwrap();
    vec![
        s.to_owned(),
        json_escaped[1..json_escaped.len() - 1].to_owned(),
        b64(s.as_bytes()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Random vault contents, every tool, every path: no reply to the agent contains a password,
    /// a code or an unmasked username, in plain, JSON-escaped or base64 form.
    #[test]
    fn no_secret_in_any_agent_reply(
        password in "[ -~]{8,40}",
        username in "[a-z0-9._]{4,16}@[a-z]{4,10}\\.(com|org)",
        code in "[0-9]{6}",
        title in "[A-Za-z ]{3,20}",
    ) {
        let v = FakeVault::with(vec![(
            login("item1", &title, &username, &["https://site.example/login"], true),
            password.clone(),
            code.clone(),
        )]);
        let mut h = H::with(v);
        let c = h.conn();
        let mut all = Vec::new();
        all.extend(h.call(c, json!({"op": "list", "site": "site.example"}), T0));
        let fx = h.call(c, json!({"op": "list"}), T0);
        if let Some(p) = consent(&fx) { all.extend(h.b.answer_consent(&h.v, p.ticket, true, T0)); }
        all.extend(fx);
        let fx = h.call(c, json!({"op": "request_access", "ref": "item1", "purpose": format!("p {password}"), "totp": true}), T0);
        let p = ask(&fx).unwrap();
        all.extend(fx);
        let fx = h.b.answer_access(&h.v, p.ticket, Decision::Allow { origin: p.origins[0].clone(), scope: Scope::Session, totp: true }, T0);
        let g = sent(&fx)[0]["grant_id"].as_str().unwrap().to_owned();
        all.extend(fx);
        for (op, kind) in [("fill", FillKind::Login), ("totp_fill", FillKind::Totp)] {
            let fx = h.call(c, json!({"op": op, "grant_id": g, "origin": "https://site.example"}), T0);
            let o = fill_order(&fx).unwrap();
            prop_assert_eq!(o.kind, kind);
            all.extend(fx);
            h.b.route(&o.call_id, 1, false);
            let (s, fx) = h.b.agent_fill(&h.v, 1, &o.call_id, "https://site.example", &[], 1, T0);
            prop_assert!(s.is_ok());
            all.extend(fx);
            all.extend(h.b.fill_result(&h.v, 1, &o.call_id, true, "", T0));
        }
        all.extend(h.call(c, json!({"op": "fill", "grant_id": g, "origin": "http://site.example"}), T0));
        all.extend(h.b.lock());
        let bytes = agent_bytes(&all);
        // The purpose is the agent's own text and comes back nowhere either.
        for secret in [&password, &code, &username] {
            for form in secret_forms(secret) {
                prop_assert!(!bytes.contains(&form), "{form:?} leaked in {bytes}");
            }
        }
        // Nor in the audit log.
        let log = format!("{:?}", h.b.audit_log(&h.v).unwrap());
        prop_assert!(!log.contains(&password) && !log.contains(&code));
    }
}
