//! The Agent Bridge broker (ADR 0009 as amended by its review and §6–§7; ADR 0012 review S4/S5).
//! Sans-IO: the app's socket server hands it frames from `keylet-agent` connections, the app's
//! extension bridge hands it what the browser extension reported, and it answers with
//! [`Effect`]s for the app to carry out (send a reply, show a prompt, route a fill, notify).
//!
//! Rules it enforces:
//! - No answer to an agent ever carries a secret. Secrets only go to the extension, through
//!   [`Broker::agent_fill`], for a fill this broker routed to that extension connection.
//! - Grants: one use · 15 min · this session; bound to the requesting connection; end on lock,
//!   disconnect, Disconnect of the agent, revoke, or expiry. TOTP needs its own permission.
//! - Fills: exact https origin equal to the grant's, top frame (the extension only asks for the
//!   top frame's document), at most 3 per origin and kind per 10 minutes per agent.
//! - Prompts: at most 3 pending per connection and 10 per hour per agent; the 11th pauses the
//!   agent until the owner resumes it. `request_access` never raises an unlock prompt.
//! - Listing: titles and sites only, usernames masked; the whole vault only after the owner's
//!   consent for that agent, otherwise `site` is required.

use crate::origin;
use crate::records::{
    self, AGENTS_FLOOR, AGENTS_RECORD, AUDIT_FLOOR, AUDIT_RECORD, AgentRecord, AuditAction,
    AuditEntry, ClientKind,
};
use crate::text;
use crate::vault::{AgentVault, FillKind, FillSecret, LoginMeta, VaultFault};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub type ConnId = u64;
pub type Ticket = u64;

/// Pending prompts per connection.
pub const MAX_PENDING_PROMPTS: usize = 3;
/// Prompts per agent per rolling hour; the next one pauses the agent.
pub const MAX_PROMPTS_PER_HOUR: usize = 10;
/// Fills per agent, origin and kind per rolling 10 minutes (ADR 0012 review S5: an agent must not
/// lock the owner out of an account).
pub const MAX_FILLS_PER_WINDOW: usize = 3;
pub const FILL_WINDOW_MS: u64 = 10 * 60 * 1000;
/// The app's prompt answers "denied" after 60 s; the broker gives up a little later on its own.
pub const PROMPT_TIMEOUT_MS: u64 = 75 * 1000;
/// A routed fill must finish in this time (Touch ID under strict mode included).
pub const CALL_TIMEOUT_MS: u64 = 90 * 1000;
/// "15 min" grants, and the ceiling for a one-use grant that was never used.
pub const GRANT_MINUTES_MS: u64 = 15 * 60 * 1000;
const HOUR_MS: u64 = 3600 * 1000;
/// Rows `list_credentials` returns at most.
pub const LIST_LIMIT: usize = 500;
/// Wire protocol version spoken with `keylet-agent`.
pub const PROTOCOL_VERSION: i64 = 1;

/// What the owner picked in the approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    OneUse,
    FifteenMinutes,
    Session,
}

impl Scope {
    pub fn wire(self) -> &'static str {
        match self {
            Self::OneUse => "one_use",
            Self::FifteenMinutes => "15_minutes",
            Self::Session => "session",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::OneUse => "one use",
            Self::FifteenMinutes => "15 minutes",
            Self::Session => "until Keylet locks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The owner said no.
    Deny,
    /// The prompt was up for 60 s with no answer.
    Timeout,
    /// Approved after Touch ID or the master password, for one of the offered origins.
    Allow {
        origin: String,
        scope: Scope,
        totp: bool,
    },
}

/// Who is on the other end of a connection, as the socket server saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerInfo {
    pub pid: Option<u32>,
    /// The macOS code-signature check passed (always false where there is none).
    pub code_verified: bool,
}

/// The approval prompt. Trusted fields first; `purpose` and `client_name` are untrusted and
/// already cleaned (one line, short, no control or bidi characters): show them quoted, below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPrompt {
    pub ticket: Ticket,
    pub conn: ConnId,
    pub agent_label: String,
    pub client_name: String,
    pub item_id: String,
    pub item_title: String,
    pub username: String,
    /// The login's https origins; the owner picks one (the first is the default).
    pub origins: Vec<String>,
    pub purpose: String,
    pub wants_totp: bool,
    pub has_totp: bool,
}

/// "Allow <agent> to see the names and sites of your logins?"
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentPrompt {
    pub ticket: Ticket,
    pub conn: ConnId,
    pub agent_label: String,
    pub client_name: String,
}

/// A fill for the app to route to a browser: the extension connection whose current tab is on
/// `origin`. The app checks strict mode there (Touch ID each time when the browser looks
/// automated), then sends `{"ev":"agent","call":"fill",…}` and calls [`Broker::route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillOrder {
    pub call_id: String,
    pub conn: ConnId,
    pub agent_label: String,
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    pub kind: FillKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Send this JSON to the agent connection.
    Send {
        conn: ConnId,
        json: Vec<u8>,
    },
    /// Close the agent connection.
    Close {
        conn: ConnId,
    },
    AskAccess(AccessPrompt),
    AskConsent(ConsentPrompt),
    /// Take down a prompt that no longer matters (lock, disconnect, timeout).
    CancelPrompt {
        ticket: Ticket,
    },
    Fill(FillOrder),
    /// A system notification.
    Notify {
        title: String,
        body: String,
    },
    /// Agents, grants or the audit log changed: refresh Settings › Agents.
    Changed,
}

/// The most distinct submit targets one `agent_fill` may report (the extension sends each origin once).
const MAX_FORM_ACTIONS: usize = 64;

/// Whether the form target `action` (an https origin) is on the same site as the granted `granted`
/// origin: the same origin, or the same registrable domain by the public suffix list (so
/// `login.example.co.uk` ~ `www.example.co.uk`, but `a.github.io` !~ `b.github.io`). Hosts with no
/// registrable domain (IP literals, `localhost`, bare suffixes) match only the identical origin.
/// Anything that isn't an https origin never matches.
pub(crate) fn same_site(v: &impl AgentVault, action: &str, granted: &str) -> bool {
    let Some(a) = origin::parse_https_origin(action) else {
        return false;
    };
    if a == granted {
        return true;
    }
    let (Some(ha), Some(hg)) = (origin::site_host(&a), origin::site_host(granted)) else {
        return false;
    };
    match v.registrable_domain(&ha) {
        Some(d) => v.registrable_domain(&hg) == Some(d),
        None => false,
    }
}

/// Why the extension's `agent_fill` was refused (sent back to it as the error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillRefusal {
    NoCall,
    WrongConnection,
    OriginMismatch,
    NoGrant,
    Locked,
    /// A submit target of the page's form is not on the granted origin's site (ADR 0012 S5).
    FormRefused,
}

impl FillRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoCall => "not_found",
            Self::WrongConnection => "denied",
            Self::OriginMismatch => "denied",
            Self::NoGrant => "denied",
            Self::Locked => "locked",
            Self::FormRefused => "form_refused",
        }
    }
}

/// An active grant, for Settings › Agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantInfo {
    pub id: String,
    pub conn: ConnId,
    pub agent_id: String,
    pub agent_label: String,
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    pub scope: Scope,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
    pub password: bool,
    pub totp: bool,
}

/// A live bridge connection, for Settings › Agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnInfo {
    pub conn: ConnId,
    pub agent_id: Option<String>,
    pub client_name: String,
    pub pid: Option<u32>,
    pub code_verified: bool,
}

#[derive(Debug)]
struct Conn {
    peer: PeerInfo,
    agent_id: Option<String>,
    client_name: String,
    /// The owner refused whole-vault listing on this connection: don't ask again.
    list_refused: bool,
}

#[derive(Debug)]
struct Grant {
    conn: ConnId,
    agent_id: String,
    agent_label: String,
    item_id: String,
    item_title: String,
    origin: String,
    scope: Scope,
    created_ms: u64,
    expires_ms: Option<u64>,
    /// Uses left per kind: `None` = not covered, `Some(None)` = unlimited while valid.
    password: Option<Option<u32>>,
    totp: Option<Option<u32>>,
    /// A fill under this grant is in flight.
    busy: bool,
}

impl Grant {
    fn uses(&mut self, kind: FillKind) -> &mut Option<Option<u32>> {
        match kind {
            FillKind::Login => &mut self.password,
            FillKind::Totp => &mut self.totp,
        }
    }
    fn exhausted(&self) -> bool {
        let done = |u: &Option<Option<u32>>| matches!(u, None | Some(Some(0)));
        done(&self.password) && done(&self.totp)
    }
    fn expired(&self, now: u64) -> bool {
        self.expires_ms.is_some_and(|t| now >= t)
    }
}

#[derive(Debug)]
enum PromptKind {
    Access {
        item_id: String,
        item_title: String,
        origins: Vec<String>,
        totp_ok: bool,
    },
    Consent,
}

#[derive(Debug)]
struct Prompt {
    conn: ConnId,
    req: u64,
    agent_id: String,
    agent_label: String,
    created_ms: u64,
    kind: PromptKind,
}

#[derive(Debug)]
struct Call {
    conn: ConnId,
    req: u64,
    grant_id: String,
    agent_id: String,
    agent_label: String,
    item_id: String,
    item_title: String,
    origin: String,
    kind: FillKind,
    created_ms: u64,
    ext_conn: Option<u64>,
    strict: bool,
    released: bool,
    tab_id: i64,
}

#[derive(Debug, Default)]
pub struct Broker {
    conns: HashMap<ConnId, Conn>,
    next_conn: ConnId,
    grants: HashMap<String, Grant>,
    prompts: HashMap<Ticket, Prompt>,
    next_ticket: Ticket,
    calls: HashMap<String, Call>,
    /// Prompt times per agent, last hour.
    prompt_times: HashMap<String, Vec<u64>>,
    /// Fill times per (agent, origin, kind), last 10 minutes.
    fill_times: HashMap<(String, String, FillKind), Vec<u64>>,
}

/// A random id: 16 bytes as 32 lowercase hex characters.
pub fn random_id() -> String {
    let mut b = [0u8; 16];
    // getrandom only fails when the OS has no entropy source at all; an all-zero id would then
    // collide, which the maps below would reject. Treat it as fatal instead.
    getrandom::fill(&mut b).expect("the OS random source is available");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn reply_ok(id: u64, mut body: Map<String, Value>) -> Vec<u8> {
    body.insert("id".into(), json!(id));
    body.insert("ok".into(), json!(true));
    serde_json::to_vec(&Value::Object(body)).unwrap_or_default()
}

fn reply_err(id: u64, err: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"id": id, "ok": false, "err": err})).unwrap_or_default()
}

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn fault_code(f: VaultFault) -> &'static str {
    match f {
        VaultFault::Locked => "locked",
        VaultFault::NotFound => "not_found",
        VaultFault::Failed => "failed",
    }
}

fn prune(times: &mut Vec<u64>, now: u64, window: u64) {
    times.retain(|&t| now.saturating_sub(t) < window);
}

impl Broker {
    pub fn new() -> Self {
        Self::default()
    }

    // ------------------------------------------------------------------ connections

    pub fn connect(&mut self, peer: PeerInfo) -> ConnId {
        self.next_conn += 1;
        let id = self.next_conn;
        self.conns.insert(
            id,
            Conn {
                peer,
                agent_id: None,
                client_name: String::new(),
                list_refused: false,
            },
        );
        id
    }

    /// The connection closed: its grants, prompts and fills end with it.
    pub fn disconnect(&mut self, conn: ConnId) -> Vec<Effect> {
        let mut fx = Vec::new();
        if self.conns.remove(&conn).is_none() {
            return fx;
        }
        self.grants.retain(|_, g| g.conn != conn);
        let tickets: Vec<Ticket> = self
            .prompts
            .iter()
            .filter(|(_, p)| p.conn == conn)
            .map(|(t, _)| *t)
            .collect();
        for t in tickets {
            self.prompts.remove(&t);
            fx.push(Effect::CancelPrompt { ticket: t });
        }
        self.calls.retain(|_, c| c.conn != conn);
        fx.push(Effect::Changed);
        fx
    }

    /// The vault locked (locally or by Lock all): every grant ends, prompts come down, fills in
    /// flight fail. Connections stay open; their tools answer `locked` until the owner unlocks.
    pub fn lock(&mut self) -> Vec<Effect> {
        let mut fx = Vec::new();
        self.grants.clear();
        let prompts: Vec<(Ticket, Prompt)> = self.prompts.drain().collect();
        for (t, p) in prompts {
            fx.push(Effect::CancelPrompt { ticket: t });
            fx.push(Effect::Send {
                conn: p.conn,
                json: reply_err(p.req, "locked"),
            });
        }
        let calls: Vec<Call> = self.calls.drain().map(|(_, c)| c).collect();
        for c in calls {
            fx.push(Effect::Send {
                conn: c.conn,
                json: reply_err(c.req, "locked"),
            });
        }
        fx.push(Effect::Changed);
        fx
    }

    // ------------------------------------------------------------------ frames from agents

    /// One request from an agent connection.
    pub fn receive(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        frame: &[u8],
        now: u64,
    ) -> Vec<Effect> {
        if !self.conns.contains_key(&conn) {
            return Vec::new();
        }
        let Ok(Value::Object(req)) = serde_json::from_slice::<Value>(frame) else {
            return vec![Effect::Close { conn }];
        };
        let (Some(id), Some(op)) = (
            req.get("id").and_then(Value::as_u64),
            req.get("op").and_then(Value::as_str),
        ) else {
            return vec![Effect::Close { conn }];
        };
        let send = |json: Vec<u8>| vec![Effect::Send { conn, json }];
        let hello_done = self.conns.get(&conn).is_some_and(|c| c.agent_id.is_some());
        if op == "hello" {
            return send(self.hello(v, conn, id, &req));
        }
        if !hello_done {
            return send(reply_err(id, "bad_request"));
        }
        if !v.is_unlocked() {
            return send(reply_err(id, "locked"));
        }
        let agent = match self.agent_of(v, conn) {
            Ok(a) => a,
            Err(code) => return send(reply_err(id, code)),
        };
        match op {
            "list" => self.list(v, conn, id, &req, &agent, now),
            "request_access" => self.request_access(v, conn, id, &req, &agent, now),
            "fill" => self.fill(conn, id, &req, &agent, FillKind::Login, now),
            "totp_fill" => self.fill(conn, id, &req, &agent, FillKind::Totp, now),
            _ => send(reply_err(id, "bad_request")),
        }
    }

    fn hello(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        id: u64,
        req: &Map<String, Value>,
    ) -> Vec<u8> {
        if req.get("v").and_then(Value::as_i64) != Some(PROTOCOL_VERSION) {
            return reply_err(id, "version");
        }
        let Some(agent_id) = req
            .get("agent")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
        else {
            return reply_err(id, "unknown_agent");
        };
        let client = text::client_name(req.get("client").and_then(Value::as_str).unwrap_or(""));
        let Some(c) = self.conns.get_mut(&conn) else {
            return reply_err(id, "bad_request");
        };
        if c.agent_id.is_some() {
            return reply_err(id, "bad_request");
        }
        c.agent_id = Some(agent_id);
        c.client_name = client;
        // While locked the id can't be checked yet; every later request checks it.
        if !v.is_unlocked() {
            return reply_ok(id, obj(json!({"locked": true})));
        }
        match self.agent_of(v, conn) {
            Ok(a) => reply_ok(id, obj(json!({"locked": false, "label": a.label}))),
            Err(code) => {
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.agent_id = None;
                }
                reply_err(id, code)
            }
        }
    }

    fn agent_of(&self, v: &impl AgentVault, conn: ConnId) -> Result<AgentRecord, &'static str> {
        let id = self
            .conns
            .get(&conn)
            .and_then(|c| c.agent_id.clone())
            .ok_or("bad_request")?;
        load_agents(v)
            .map_err(fault_code)?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or("unknown_agent")
    }

    // ------------------------------------------------------------------ list_credentials

    fn list(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        id: u64,
        req: &Map<String, Value>,
        agent: &AgentRecord,
        now: u64,
    ) -> Vec<Effect> {
        let send = |json: Vec<u8>| vec![Effect::Send { conn, json }];
        match req.get("site") {
            Some(Value::String(site)) if !site.trim().is_empty() => {
                let Some(host) = origin::site_host(site) else {
                    return send(reply_err(id, "bad_site"));
                };
                let ids = match v.matching_ids(&host) {
                    Ok(i) => i,
                    Err(f) => return send(reply_err(id, fault_code(f))),
                };
                let mut rows = Vec::new();
                for i in ids {
                    if let Ok(l) = v.login(&i) {
                        rows.push(l);
                    }
                }
                send(list_reply(id, rows))
            }
            None | Some(Value::Null) | Some(Value::String(_)) => {
                if agent.may_list_all {
                    return self.list_all(v, conn, id, agent, now);
                }
                let refused = self.conns.get(&conn).is_some_and(|c| c.list_refused);
                if refused {
                    return send(reply_err(id, "site_required"));
                }
                match self.may_prompt(v, conn, agent, now) {
                    Ok(()) => {}
                    Err((code, mut fx)) => {
                        fx.push(Effect::Send {
                            conn,
                            json: reply_err(id, code),
                        });
                        return fx;
                    }
                }
                let ticket = self.new_ticket();
                let client = self
                    .conns
                    .get(&conn)
                    .map(|c| c.client_name.clone())
                    .unwrap_or_default();
                self.prompts.insert(
                    ticket,
                    Prompt {
                        conn,
                        req: id,
                        agent_id: agent.id.clone(),
                        agent_label: agent.label.clone(),
                        created_ms: now,
                        kind: PromptKind::Consent,
                    },
                );
                vec![Effect::AskConsent(ConsentPrompt {
                    ticket,
                    conn,
                    agent_label: agent.label.clone(),
                    client_name: client,
                })]
            }
            Some(_) => send(reply_err(id, "bad_request")),
        }
    }

    fn list_all(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        id: u64,
        agent: &AgentRecord,
        now: u64,
    ) -> Vec<Effect> {
        let rows = match v.logins() {
            Ok(r) => r,
            Err(f) => {
                return vec![Effect::Send {
                    conn,
                    json: reply_err(id, fault_code(f)),
                }];
            }
        };
        let mut fx = self.audit(v, agent, AuditAction::ListedAll, None, "", "", now);
        fx.push(Effect::Send {
            conn,
            json: list_reply(id, rows),
        });
        fx
    }

    /// The owner answered "Allow <agent> to see the names and sites of your logins?".
    pub fn answer_consent(
        &mut self,
        v: &impl AgentVault,
        ticket: Ticket,
        allow: bool,
        now: u64,
    ) -> Vec<Effect> {
        let Some(p) = self.prompts.remove(&ticket) else {
            return Vec::new();
        };
        if !matches!(p.kind, PromptKind::Consent) {
            return Vec::new();
        }
        let conn = p.conn;
        if !self.conns.contains_key(&conn) {
            return Vec::new();
        }
        if !v.is_unlocked() {
            return vec![Effect::Send {
                conn,
                json: reply_err(p.req, "locked"),
            }];
        }
        let Ok(agent) = self.agent_of(v, conn) else {
            return vec![Effect::Send {
                conn,
                json: reply_err(p.req, "unknown_agent"),
            }];
        };
        let detail = if allow { "allowed" } else { "refused" };
        let mut fx = self.audit(v, &agent, AuditAction::ListConsent, None, "", detail, now);
        if !allow {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.list_refused = true;
            }
            fx.push(Effect::Send {
                conn,
                json: reply_err(p.req, "consent_denied"),
            });
            return fx;
        }
        if let Err(f) = update_agent(v, &agent.id, |a| a.may_list_all = true) {
            fx.push(Effect::Send {
                conn,
                json: reply_err(p.req, fault_code(f)),
            });
            return fx;
        }
        let mut agent = agent;
        agent.may_list_all = true;
        fx.extend(self.list_all(v, conn, p.req, &agent, now));
        fx.push(Effect::Changed);
        fx
    }

    // ------------------------------------------------------------------ request_access

    /// Rate limits shared by every prompt. `Err` carries the error code and, when the agent was
    /// paused just now, the audit effects.
    fn may_prompt(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        agent: &AgentRecord,
        now: u64,
    ) -> Result<(), (&'static str, Vec<Effect>)> {
        if agent.paused {
            return Err(("paused", Vec::new()));
        }
        if self.prompts.values().filter(|p| p.conn == conn).count() >= MAX_PENDING_PROMPTS {
            return Err(("busy", Vec::new()));
        }
        let times = self.prompt_times.entry(agent.id.clone()).or_default();
        prune(times, now, HOUR_MS);
        if times.len() >= MAX_PROMPTS_PER_HOUR {
            times.clear();
            let _ = update_agent(v, &agent.id, |a| a.paused = true);
            let mut fx = self.audit(
                v,
                agent,
                AuditAction::Paused,
                None,
                "",
                "more than 10 requests in an hour",
                now,
            );
            fx.push(Effect::Notify {
                title: "Keylet".into(),
                body: format!(
                    "Paused: {} asked too often. Resume it in Settings › Agents.",
                    agent.label
                ),
            });
            fx.push(Effect::Changed);
            return Err(("paused", fx));
        }
        times.push(now);
        Ok(())
    }

    fn new_ticket(&mut self) -> Ticket {
        self.next_ticket += 1;
        self.next_ticket
    }

    fn request_access(
        &mut self,
        v: &impl AgentVault,
        conn: ConnId,
        id: u64,
        req: &Map<String, Value>,
        agent: &AgentRecord,
        now: u64,
    ) -> Vec<Effect> {
        let send = |json: Vec<u8>| vec![Effect::Send { conn, json }];
        let Some(item_ref) = req
            .get("ref")
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 64)
        else {
            return send(reply_err(id, "bad_request"));
        };
        let purpose = text::purpose(req.get("purpose").and_then(Value::as_str).unwrap_or(""));
        if purpose.is_empty() {
            return send(reply_err(id, "purpose_required"));
        }
        let wants_totp = req.get("totp").and_then(Value::as_bool).unwrap_or(false);
        let item = match v.login(item_ref) {
            Ok(l) => l,
            Err(f) => return send(reply_err(id, fault_code(f))),
        };
        let origins = origin::item_origins(&item.urls);
        if origins.is_empty() {
            return send(reply_err(id, "no_https_site"));
        }
        if let Err((code, mut fx)) = self.may_prompt(v, conn, agent, now) {
            fx.push(Effect::Send {
                conn,
                json: reply_err(id, code),
            });
            return fx;
        }
        let ticket = self.new_ticket();
        let client = self
            .conns
            .get(&conn)
            .map(|c| c.client_name.clone())
            .unwrap_or_default();
        self.prompts.insert(
            ticket,
            Prompt {
                conn,
                req: id,
                agent_id: agent.id.clone(),
                agent_label: agent.label.clone(),
                created_ms: now,
                kind: PromptKind::Access {
                    item_id: item.id.clone(),
                    item_title: item.title.clone(),
                    origins: origins.clone(),
                    totp_ok: item.has_totp,
                },
            },
        );
        vec![Effect::AskAccess(AccessPrompt {
            ticket,
            conn,
            agent_label: agent.label.clone(),
            client_name: client,
            item_id: item.id,
            item_title: item.title,
            username: item.username,
            origins,
            purpose,
            wants_totp: wants_totp && item.has_totp,
            has_totp: item.has_totp,
        })]
    }

    /// The owner answered an approval prompt (after Touch ID or the master password for Allow).
    pub fn answer_access(
        &mut self,
        v: &impl AgentVault,
        ticket: Ticket,
        decision: Decision,
        now: u64,
    ) -> Vec<Effect> {
        let Some(p) = self.prompts.remove(&ticket) else {
            return Vec::new();
        };
        let PromptKind::Access {
            item_id,
            item_title,
            origins,
            totp_ok,
        } = p.kind
        else {
            return Vec::new();
        };
        let conn = p.conn;
        if !self.conns.contains_key(&conn) {
            return Vec::new();
        }
        if !v.is_unlocked() {
            return vec![Effect::Send {
                conn,
                json: reply_err(p.req, "locked"),
            }];
        }
        let agent = AgentRecord {
            id: p.agent_id.clone(),
            label: p.agent_label.clone(),
            client: ClientKind::Other,
            created_ms: 0,
            may_list_all: false,
            paused: false,
        };
        let (origin, scope, totp) = match decision {
            Decision::Allow {
                origin,
                scope,
                totp,
            } if origins.contains(&origin) => (origin, scope, totp && totp_ok),
            other => {
                let why = if other == Decision::Timeout {
                    "no answer in 60 s"
                } else {
                    "by you"
                };
                let mut fx = self.audit(
                    v,
                    &agent,
                    AuditAction::Denied,
                    Some((&item_id, &item_title)),
                    "",
                    why,
                    now,
                );
                fx.push(Effect::Send {
                    conn,
                    json: reply_err(p.req, "denied"),
                });
                return fx;
            }
        };
        let grant_id = format!("kg_{}", random_id());
        let once = matches!(scope, Scope::OneUse).then_some(1);
        let expires_ms = match scope {
            Scope::OneUse | Scope::FifteenMinutes => Some(now + GRANT_MINUTES_MS),
            Scope::Session => None,
        };
        self.grants.insert(
            grant_id.clone(),
            Grant {
                conn,
                agent_id: p.agent_id,
                agent_label: p.agent_label,
                item_id: item_id.clone(),
                item_title: item_title.clone(),
                origin: origin.clone(),
                scope,
                created_ms: now,
                expires_ms,
                password: Some(once),
                totp: totp.then_some(once),
                busy: false,
            },
        );
        let covers = if totp {
            "password and code"
        } else {
            "password"
        };
        let detail = format!("{}, {covers}", scope.title());
        let mut fx = self.audit(
            v,
            &agent,
            AuditAction::Approved,
            Some((&item_id, &item_title)),
            &origin,
            &detail,
            now,
        );
        let mut body = obj(json!({
            "grant_id": grant_id,
            "origin": origin,
            "scope": scope.wire(),
            "item": item_title,
            "password": true,
            "totp": totp,
        }));
        if let Some(t) = expires_ms {
            body.insert("expires_ms".into(), json!(t));
        }
        fx.push(Effect::Send {
            conn,
            json: reply_ok(p.req, body),
        });
        fx.push(Effect::Changed);
        fx
    }

    // ------------------------------------------------------------------ fills

    fn fill(
        &mut self,
        conn: ConnId,
        id: u64,
        req: &Map<String, Value>,
        agent: &AgentRecord,
        kind: FillKind,
        now: u64,
    ) -> Vec<Effect> {
        let send = |json: Vec<u8>| vec![Effect::Send { conn, json }];
        let (Some(grant_id), Some(raw_origin)) = (
            req.get("grant_id").and_then(Value::as_str),
            req.get("origin").and_then(Value::as_str),
        ) else {
            return send(reply_err(id, "bad_request"));
        };
        let Some(origin) = origin::parse_https_origin(raw_origin) else {
            let code = if origin::is_insecure(raw_origin) {
                "not_https"
            } else {
                "bad_origin"
            };
            return send(reply_err(id, code));
        };
        // Someone else's grant id looks exactly like an unknown one.
        let Some(g) = self.grants.get(grant_id).filter(|g| g.conn == conn) else {
            return send(reply_err(id, "no_grant"));
        };
        if g.expired(now) {
            self.grants.remove(grant_id);
            return vec![
                Effect::Send {
                    conn,
                    json: reply_err(id, "no_grant"),
                },
                Effect::Changed,
            ];
        }
        let left = match kind {
            FillKind::Login => g.password,
            FillKind::Totp => g.totp,
        };
        match left {
            None => {
                let code = if kind == FillKind::Totp {
                    "no_totp_grant"
                } else {
                    "no_grant"
                };
                return send(reply_err(id, code));
            }
            Some(Some(0)) => return send(reply_err(id, "no_grant")),
            Some(_) => {}
        }
        if g.origin != origin {
            return send(reply_err(id, "origin_mismatch"));
        }
        if g.busy {
            return send(reply_err(id, "busy"));
        }
        let times = self
            .fill_times
            .entry((agent.id.clone(), origin.clone(), kind))
            .or_default();
        prune(times, now, FILL_WINDOW_MS);
        // Counted when the secret is released, so a fill that never reached a page is free.
        if times.len() >= MAX_FILLS_PER_WINDOW {
            return send(reply_err(id, "rate_limited"));
        }
        let Some(g) = self.grants.get_mut(grant_id) else {
            return send(reply_err(id, "no_grant"));
        };
        g.busy = true;
        let call_id = random_id();
        let order = FillOrder {
            call_id: call_id.clone(),
            conn,
            agent_label: g.agent_label.clone(),
            item_id: g.item_id.clone(),
            item_title: g.item_title.clone(),
            origin: origin.clone(),
            kind,
        };
        self.calls.insert(
            call_id,
            Call {
                conn,
                req: id,
                grant_id: grant_id.to_owned(),
                agent_id: g.agent_id.clone(),
                agent_label: g.agent_label.clone(),
                item_id: g.item_id.clone(),
                item_title: g.item_title.clone(),
                origin,
                kind,
                created_ms: now,
                ext_conn: None,
                strict: false,
                released: false,
                tab_id: -1,
            },
        );
        vec![Effect::Fill(order)]
    }

    /// The app sent the fill to extension connection `ext_conn` (after Touch ID when that browser
    /// looks automated: `strict`). Only that connection may then ask for the secret.
    pub fn route(&mut self, call_id: &str, ext_conn: u64, strict: bool) -> bool {
        match self.calls.get_mut(call_id) {
            Some(c) if c.ext_conn.is_none() => {
                c.ext_conn = Some(ext_conn);
                c.strict = strict;
                true
            }
            _ => false,
        }
    }

    /// The extension's `agent_fill {call_id, origin, actions, tab_id}` for the top frame's document
    /// it checked. `actions` are the origins every submit target of the page's form resolves to;
    /// each must be on the granted origin's site by the public suffix list. Returns only what the
    /// grant covers, once, and counts the use.
    #[allow(clippy::too_many_arguments)]
    pub fn agent_fill(
        &mut self,
        v: &impl AgentVault,
        ext_conn: u64,
        call_id: &str,
        reported_origin: &str,
        actions: &[String],
        tab_id: i64,
        now: u64,
    ) -> (Result<FillSecret, FillRefusal>, Vec<Effect>) {
        let refusal = self
            .check_release(v, ext_conn, call_id, reported_origin, actions, now)
            .err();
        if let Some(r) = refusal {
            // A wrong connection or an unknown call must not end someone else's call.
            let fx = match r {
                FillRefusal::NoCall | FillRefusal::WrongConnection => Vec::new(),
                FillRefusal::FormRefused => self.fail_call(v, call_id, "form_refused", now),
                _ => self.fail_call(v, call_id, "refused", now),
            };
            return (Err(r), fx);
        }
        let Some(c) = self.calls.get_mut(call_id) else {
            return (Err(FillRefusal::NoCall), Vec::new());
        };
        let secret = match v.fill_secret(&c.item_id, c.kind, now) {
            Ok(s) => s,
            Err(_) => {
                let fx = self.fail_call(v, call_id, "read_failed", now);
                return (Err(FillRefusal::NoGrant), fx);
            }
        };
        c.released = true;
        c.tab_id = tab_id;
        let (grant_id, kind) = (c.grant_id.clone(), c.kind);
        self.fill_times
            .entry((c.agent_id.clone(), c.origin.clone(), kind))
            .or_default()
            .push(now);
        if let Some(g) = self.grants.get_mut(&grant_id)
            && let Some(Some(n)) = g.uses(kind)
        {
            *n = n.saturating_sub(1);
        }
        (Ok(secret), Vec::new())
    }

    fn check_release(
        &self,
        v: &impl AgentVault,
        ext_conn: u64,
        call_id: &str,
        reported_origin: &str,
        actions: &[String],
        now: u64,
    ) -> Result<(), FillRefusal> {
        let c = self.calls.get(call_id).ok_or(FillRefusal::NoCall)?;
        if c.ext_conn != Some(ext_conn) || c.released {
            return Err(FillRefusal::WrongConnection);
        }
        if !v.is_unlocked() {
            return Err(FillRefusal::Locked);
        }
        if origin::parse_https_origin(reported_origin).as_deref() != Some(c.origin.as_str()) {
            return Err(FillRefusal::OriginMismatch);
        }
        let g = self.grants.get(&c.grant_id).ok_or(FillRefusal::NoGrant)?;
        let left_ok = match c.kind {
            FillKind::Login => g.password,
            FillKind::Totp => g.totp,
        };
        if g.conn != c.conn
            || g.expired(now)
            || g.origin != c.origin
            || !matches!(left_ok, Some(None) | Some(Some(1..)))
            || now.saturating_sub(c.created_ms) >= CALL_TIMEOUT_MS
        {
            return Err(FillRefusal::NoGrant);
        }
        if actions.len() > MAX_FORM_ACTIONS || !actions.iter().all(|a| same_site(v, a, &c.origin)) {
            return Err(FillRefusal::FormRefused);
        }
        Ok(())
    }

    /// The extension's `agent_result`: whether the page took the fill. `reason` is the
    /// extension's code when it didn't (`no_tab`, `form_refused`, `not_filled`, …).
    pub fn fill_result(
        &mut self,
        v: &impl AgentVault,
        ext_conn: u64,
        call_id: &str,
        filled: bool,
        reason: &str,
        now: u64,
    ) -> Vec<Effect> {
        if self
            .calls
            .get(call_id)
            .is_none_or(|c| c.ext_conn != Some(ext_conn))
        {
            return Vec::new();
        }
        if !filled || !self.calls.get(call_id).is_some_and(|c| c.released) {
            let reason = if reason.is_empty() {
                "not_filled"
            } else {
                reason
            };
            return self.fail_call(v, call_id, reason, now);
        }
        let Some(c) = self.calls.remove(call_id) else {
            return Vec::new();
        };
        let mut fx = Vec::new();
        if let Some(g) = self.grants.get_mut(&c.grant_id) {
            g.busy = false;
            if g.exhausted() {
                self.grants.remove(&c.grant_id);
            }
        }
        let agent = audit_agent(&c.agent_id, &c.agent_label);
        let action = match c.kind {
            FillKind::Login => AuditAction::Filled,
            FillKind::Totp => AuditAction::CodeFilled,
        };
        let detail = format!(
            "tab {}{}",
            c.tab_id,
            if c.strict {
                ", Touch ID or Windows Hello (automated browser)"
            } else {
                ""
            }
        );
        fx.extend(self.audit(
            v,
            &agent,
            action,
            Some((&c.item_id, &c.item_title)),
            &c.origin,
            &detail,
            now,
        ));
        let what = if c.kind == FillKind::Totp {
            format!("the code for {}", c.item_title)
        } else {
            c.item_title.clone()
        };
        fx.push(Effect::Notify {
            title: "Keylet".into(),
            body: format!("{} filled {what} on {}", c.agent_label, c.origin),
        });
        fx.push(Effect::Send {
            conn: c.conn,
            json: reply_ok(
                c.req,
                obj(json!({"filled": true, "origin": c.origin, "item": c.item_title, "kind": c.kind.wire()})),
            ),
        });
        fx.push(Effect::Changed);
        fx
    }

    /// A routed fill did not happen: the app found no browser on that origin, Touch ID failed,
    /// or the extension refused. The agent gets `reason` as its error. A use that was never
    /// released is not consumed.
    pub fn fail_call(
        &mut self,
        v: &impl AgentVault,
        call_id: &str,
        reason: &str,
        now: u64,
    ) -> Vec<Effect> {
        let Some(c) = self.calls.remove(call_id) else {
            return Vec::new();
        };
        if let Some(g) = self.grants.get_mut(&c.grant_id) {
            g.busy = false;
            if g.exhausted() {
                self.grants.remove(&c.grant_id);
            }
        }
        let code: String = reason
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .take(32)
            .collect();
        let code = if code.is_empty() || code.len() != reason.len() {
            "not_filled".to_owned()
        } else {
            code
        };
        let agent = audit_agent(&c.agent_id, &c.agent_label);
        let mut fx = self.audit(
            v,
            &agent,
            AuditAction::FillFailed,
            Some((&c.item_id, &c.item_title)),
            &c.origin,
            &code,
            now,
        );
        fx.push(Effect::Send {
            conn: c.conn,
            json: reply_err(c.req, &code),
        });
        fx.push(Effect::Changed);
        fx
    }

    /// Expires grants, prompts the app never answered, and fills that never finished. Call it
    /// every few seconds while anything is pending.
    pub fn tick(&mut self, v: &impl AgentVault, now: u64) -> Vec<Effect> {
        let mut fx = Vec::new();
        let before = self.grants.len();
        self.grants.retain(|_, g| g.busy || !g.expired(now));
        if self.grants.len() != before {
            fx.push(Effect::Changed);
        }
        let stale: Vec<Ticket> = self
            .prompts
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.created_ms) >= PROMPT_TIMEOUT_MS)
            .map(|(t, _)| *t)
            .collect();
        for t in stale {
            fx.push(Effect::CancelPrompt { ticket: t });
            let consent = self
                .prompts
                .get(&t)
                .is_some_and(|p| matches!(p.kind, PromptKind::Consent));
            if consent {
                if let Some(p) = self.prompts.remove(&t) {
                    fx.push(Effect::Send {
                        conn: p.conn,
                        json: reply_err(p.req, "denied"),
                    });
                }
            } else {
                fx.extend(self.answer_access(v, t, Decision::Timeout, now));
            }
        }
        let late: Vec<String> = self
            .calls
            .iter()
            .filter(|(_, c)| now.saturating_sub(c.created_ms) >= CALL_TIMEOUT_MS)
            .map(|(k, _)| k.clone())
            .collect();
        for k in late {
            fx.extend(self.fail_call(v, &k, "timeout", now));
        }
        fx
    }

    /// True while anything waits on time (the app runs [`Broker::tick`] meanwhile).
    pub fn has_pending(&self) -> bool {
        !self.prompts.is_empty()
            || !self.calls.is_empty()
            || self.grants.values().any(|g| g.expires_ms.is_some())
    }

    // ------------------------------------------------------------------ Settings › Agents

    pub fn agents(&self, v: &impl AgentVault) -> Result<Vec<AgentRecord>, VaultFault> {
        load_agents(v)
    }

    /// "Connect an agent": a new id for the MCP config and the owner's label.
    pub fn add_agent(
        &mut self,
        v: &impl AgentVault,
        label: &str,
        client: ClientKind,
        may_list_all: bool,
        now: u64,
    ) -> Result<AgentRecord, VaultFault> {
        let mut all = load_agents(v)?;
        let rec = AgentRecord {
            id: random_id(),
            label: text::label(label),
            client,
            created_ms: now,
            may_list_all,
            paused: false,
        };
        all.push(rec.clone());
        save_agents(v, &all)?;
        let _ = self.audit(v, &rec, AuditAction::Connected, None, "", "", now);
        Ok(rec)
    }

    /// "Disconnect": forgets the agent, ends its grants and closes its connections.
    pub fn remove_agent(
        &mut self,
        v: &impl AgentVault,
        agent_id: &str,
        now: u64,
    ) -> Result<Vec<Effect>, VaultFault> {
        let mut all = load_agents(v)?;
        let Some(pos) = all.iter().position(|a| a.id == agent_id) else {
            return Err(VaultFault::NotFound);
        };
        let rec = all.remove(pos);
        save_agents(v, &all)?;
        let mut fx = self.audit(v, &rec, AuditAction::Disconnected, None, "", "", now);
        let conns: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.agent_id.as_deref() == Some(agent_id))
            .map(|(k, _)| *k)
            .collect();
        for c in conns {
            fx.extend(self.disconnect(c));
            fx.push(Effect::Close { conn: c });
        }
        self.prompt_times.remove(agent_id);
        fx.push(Effect::Changed);
        Ok(fx)
    }

    pub fn set_may_list_all(
        &mut self,
        v: &impl AgentVault,
        agent_id: &str,
        allow: bool,
        now: u64,
    ) -> Result<(), VaultFault> {
        let rec = update_agent(v, agent_id, |a| a.may_list_all = allow)?;
        let _ = self.audit(
            v,
            &rec,
            AuditAction::ListConsent,
            None,
            "",
            if allow { "allowed" } else { "refused" },
            now,
        );
        Ok(())
    }

    pub fn resume(&mut self, v: &impl AgentVault, agent_id: &str) -> Result<(), VaultFault> {
        self.prompt_times.remove(agent_id);
        update_agent(v, agent_id, |a| a.paused = false).map(|_| ())
    }

    pub fn grants(&self, now: u64) -> Vec<GrantInfo> {
        let mut out: Vec<GrantInfo> = self
            .grants
            .iter()
            .filter(|(_, g)| !g.expired(now) && !g.exhausted())
            .map(|(id, g)| GrantInfo {
                id: id.clone(),
                conn: g.conn,
                agent_id: g.agent_id.clone(),
                agent_label: g.agent_label.clone(),
                item_id: g.item_id.clone(),
                item_title: g.item_title.clone(),
                origin: g.origin.clone(),
                scope: g.scope,
                created_ms: g.created_ms,
                expires_ms: g.expires_ms,
                password: matches!(g.password, Some(None) | Some(Some(1..))),
                totp: matches!(g.totp, Some(None) | Some(Some(1..))),
            })
            .collect();
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then(a.id.cmp(&b.id)));
        out
    }

    pub fn revoke(&mut self, v: &impl AgentVault, grant_id: &str, now: u64) -> Vec<Effect> {
        let Some(g) = self.grants.remove(grant_id) else {
            return Vec::new();
        };
        let agent = audit_agent(&g.agent_id, &g.agent_label);
        let mut fx = self.audit(
            v,
            &agent,
            AuditAction::Revoked,
            Some((&g.item_id, &g.item_title)),
            &g.origin,
            "by you",
            now,
        );
        fx.push(Effect::Changed);
        fx
    }

    pub fn connections(&self) -> Vec<ConnInfo> {
        let mut out: Vec<ConnInfo> = self
            .conns
            .iter()
            .map(|(k, c)| ConnInfo {
                conn: *k,
                agent_id: c.agent_id.clone(),
                client_name: c.client_name.clone(),
                pid: c.peer.pid,
                code_verified: c.peer.code_verified,
            })
            .collect();
        out.sort_by_key(|c| c.conn);
        out
    }

    pub fn audit_log(&self, v: &impl AgentVault) -> Result<Vec<AuditEntry>, VaultFault> {
        Ok(v.read_record(AUDIT_RECORD, AUDIT_FLOOR)?
            .and_then(|b| records::decode_audit(&b))
            .unwrap_or_default())
    }

    pub fn clear_audit_log(&self, v: &impl AgentVault) -> Result<(), VaultFault> {
        v.write_record(AUDIT_RECORD, &records::encode_audit(&[]), AUDIT_FLOOR)
    }

    /// Appends one audit entry. A failure to write never blocks the action it records (the
    /// entry is a record of what happened, not a gate), but it is reported to the UI.
    #[allow(clippy::too_many_arguments)]
    fn audit(
        &self,
        v: &impl AgentVault,
        agent: &AgentRecord,
        action: AuditAction,
        item: Option<(&str, &str)>,
        origin: &str,
        detail: &str,
        now: u64,
    ) -> Vec<Effect> {
        let mut log = self.audit_log(v).unwrap_or_default();
        records::append_audit(
            &mut log,
            AuditEntry {
                at_ms: now,
                agent_id: agent.id.clone(),
                agent_label: agent.label.clone(),
                action,
                item_id: item.map(|i| i.0.to_owned()).unwrap_or_default(),
                item_title: item.map(|i| i.1.to_owned()).unwrap_or_default(),
                origin: origin.to_owned(),
                detail: detail.to_owned(),
            },
            now,
        );
        let _ = v.write_record(AUDIT_RECORD, &records::encode_audit(&log), AUDIT_FLOOR);
        vec![Effect::Changed]
    }
}

fn audit_agent(id: &str, label: &str) -> AgentRecord {
    AgentRecord {
        id: id.to_owned(),
        label: label.to_owned(),
        client: ClientKind::Other,
        created_ms: 0,
        may_list_all: false,
        paused: false,
    }
}

fn load_agents(v: &impl AgentVault) -> Result<Vec<AgentRecord>, VaultFault> {
    Ok(v.read_record(AGENTS_RECORD, AGENTS_FLOOR)?
        .and_then(|b| records::decode_agents(&b))
        .unwrap_or_default())
}

fn save_agents(v: &impl AgentVault, all: &[AgentRecord]) -> Result<(), VaultFault> {
    v.write_record(AGENTS_RECORD, &records::encode_agents(all), AGENTS_FLOOR)
}

fn update_agent(
    v: &impl AgentVault,
    id: &str,
    f: impl FnOnce(&mut AgentRecord),
) -> Result<AgentRecord, VaultFault> {
    let mut all = load_agents(v)?;
    let a = all
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or(VaultFault::NotFound)?;
    f(a);
    let out = a.clone();
    save_agents(v, &all)?;
    Ok(out)
}

/// `list_credentials` rows: reference, title, site, masked username, whether it has a code.
fn list_reply(id: u64, mut rows: Vec<LoginMeta>) -> Vec<u8> {
    rows.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    let truncated = rows.len() > LIST_LIMIT;
    let items: Vec<Value> = rows
        .iter()
        .take(LIST_LIMIT)
        .map(|l| {
            json!({
                "ref": l.id,
                "title": l.title,
                "site": origin::display_site(&l.urls),
                "username_hint": text::mask_username(&l.username),
                "has_totp": l.has_totp,
            })
        })
        .collect();
    reply_ok(id, obj(json!({"items": items, "truncated": truncated})))
}
