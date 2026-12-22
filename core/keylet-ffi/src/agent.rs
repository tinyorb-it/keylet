//! The Agent Bridge (ADR 0009) across the boundary: `keylet_agent_host::Broker` over this vault.
//! The Mac app runs the socket, the prompts and the browser routing; every rule (grants, rate
//! limits, origins, what an answer may contain, the encrypted audit log) is enforced here.

use std::sync::{Arc, Mutex, MutexGuard};

use keylet_agent_host as host;
use keylet_agent_host::{AgentVault, FillKind, FillSecret, LoginMeta, VaultFault};

use crate::{ItemKind, KeyletError, KeyletVault, internal};

// ---------------------------------------------------------------------------------------------
// The vault as the broker sees it
// ---------------------------------------------------------------------------------------------

struct VaultView<'a>(&'a KeyletVault);

fn fault(e: KeyletError) -> VaultFault {
    match e {
        KeyletError::Locked => VaultFault::Locked,
        KeyletError::NotFound | KeyletError::WrongItemKind => VaultFault::NotFound,
        _ => VaultFault::Failed,
    }
}

impl AgentVault for VaultView<'_> {
    fn is_unlocked(&self) -> bool {
        self.0.is_unlocked()
    }

    fn logins(&self) -> Result<Vec<LoginMeta>, VaultFault> {
        let ids: Vec<String> = self
            .0
            .list()
            .map_err(fault)?
            .into_iter()
            .filter(|s| s.kind == ItemKind::Login && !s.trashed)
            .map(|s| s.id)
            .collect();
        Ok(ids.iter().filter_map(|id| self.login(id).ok()).collect())
    }

    fn login(&self, id: &str) -> Result<LoginMeta, VaultFault> {
        let r = self.0.get(id.to_owned()).map_err(fault)?;
        if r.trashed_ms.is_some() {
            return Err(VaultFault::NotFound);
        }
        Ok(LoginMeta {
            id: r.id.clone(),
            title: r.title.clone(),
            username: r.username.clone(),
            urls: r.urls.clone(),
            has_totp: r.totp.as_deref().is_some_and(|t| !t.trim().is_empty()),
        })
    }

    fn registrable_domain(&self, host: &str) -> Option<String> {
        keylet_vault::registrable_domain(host).map(str::to_owned)
    }

    fn matching_ids(&self, host: &str) -> Result<Vec<String>, VaultFault> {
        Ok(self
            .0
            .matches_for_host(host.to_owned())
            .map_err(fault)?
            .into_iter()
            .filter(|s| s.kind == ItemKind::Login && !s.trashed)
            .map(|s| s.id)
            .collect())
    }

    fn fill_secret(&self, id: &str, kind: FillKind, now_ms: u64) -> Result<FillSecret, VaultFault> {
        match kind {
            FillKind::Login => {
                let r = self.0.get(id.to_owned()).map_err(fault)?;
                Ok(FillSecret {
                    username: r.username.clone(),
                    password: r.password.clone(),
                    totp: String::new(),
                })
            }
            FillKind::Totp => {
                let code = self
                    .0
                    .totp(id.to_owned(), now_ms / 1000)
                    .map_err(fault)?
                    .ok_or(VaultFault::NotFound)?;
                Ok(FillSecret {
                    username: String::new(),
                    password: String::new(),
                    totp: code.code,
                })
            }
        }
    }

    fn read_record(&self, name: &str, floor: usize) -> Result<Option<Vec<u8>>, VaultFault> {
        self.0
            .with_unlocked(|v| v.local_record(name, floor))
            .map(|o| o.map(|z| z.to_vec()))
            .map_err(fault)
    }

    fn write_record(&self, name: &str, bytes: &[u8], floor: usize) -> Result<(), VaultFault> {
        self.0
            .with_unlocked(|v| v.put_local_record(name, bytes, floor))
            .map_err(fault)
    }
}

// ---------------------------------------------------------------------------------------------
// Records that cross the boundary
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct AgentPeer {
    pub pid: Option<u32>,
    /// The macOS code-signature check of the peer passed.
    pub code_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AgentScope {
    OneUse,
    FifteenMinutes,
    Session,
}

impl From<AgentScope> for host::Scope {
    fn from(s: AgentScope) -> Self {
        match s {
            AgentScope::OneUse => Self::OneUse,
            AgentScope::FifteenMinutes => Self::FifteenMinutes,
            AgentScope::Session => Self::Session,
        }
    }
}

impl From<host::Scope> for AgentScope {
    fn from(s: host::Scope) -> Self {
        match s {
            host::Scope::OneUse => Self::OneUse,
            host::Scope::FifteenMinutes => Self::FifteenMinutes,
            host::Scope::Session => Self::Session,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AgentDecision {
    Deny,
    Timeout,
    Allow {
        origin: String,
        scope: AgentScope,
        totp: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AgentFillKind {
    Login,
    Totp,
}

impl From<FillKind> for AgentFillKind {
    fn from(k: FillKind) -> Self {
        match k {
            FillKind::Login => Self::Login,
            FillKind::Totp => Self::Totp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AgentClient {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    Other,
}

impl From<AgentClient> for host::ClientKind {
    fn from(c: AgentClient) -> Self {
        match c {
            AgentClient::ClaudeCode => Self::ClaudeCode,
            AgentClient::ClaudeDesktop => Self::ClaudeDesktop,
            AgentClient::Cursor => Self::Cursor,
            AgentClient::Other => Self::Other,
        }
    }
}

impl From<host::ClientKind> for AgentClient {
    fn from(c: host::ClientKind) -> Self {
        match c {
            host::ClientKind::ClaudeCode => Self::ClaudeCode,
            host::ClientKind::ClaudeDesktop => Self::ClaudeDesktop,
            host::ClientKind::Cursor => Self::Cursor,
            host::ClientKind::Other => Self::Other,
        }
    }
}

/// The approval prompt. `purpose` and `client_name` are untrusted (already one clean line):
/// show them quoted, below the trusted fields.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentAccessPrompt {
    pub ticket: u64,
    pub conn: u64,
    pub agent_label: String,
    pub client_name: String,
    pub item_id: String,
    pub item_title: String,
    pub username: String,
    pub origins: Vec<String>,
    pub purpose: String,
    pub wants_totp: bool,
    pub has_totp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentConsentPrompt {
    pub ticket: u64,
    pub conn: u64,
    pub agent_label: String,
    pub client_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentFillOrder {
    pub call_id: String,
    pub conn: u64,
    pub agent_label: String,
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    pub kind: AgentFillKind,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AgentEffect {
    Send { conn: u64, json: Vec<u8> },
    Close { conn: u64 },
    AskAccess { prompt: AgentAccessPrompt },
    AskConsent { prompt: AgentConsentPrompt },
    CancelPrompt { ticket: u64 },
    Fill { order: AgentFillOrder },
    Notify { title: String, body: String },
    Changed,
}

impl From<host::Effect> for AgentEffect {
    fn from(e: host::Effect) -> Self {
        match e {
            host::Effect::Send { conn, json } => Self::Send { conn, json },
            host::Effect::Close { conn } => Self::Close { conn },
            host::Effect::AskAccess(p) => Self::AskAccess {
                prompt: AgentAccessPrompt {
                    ticket: p.ticket,
                    conn: p.conn,
                    agent_label: p.agent_label,
                    client_name: p.client_name,
                    item_id: p.item_id,
                    item_title: p.item_title,
                    username: p.username,
                    origins: p.origins,
                    purpose: p.purpose,
                    wants_totp: p.wants_totp,
                    has_totp: p.has_totp,
                },
            },
            host::Effect::AskConsent(p) => Self::AskConsent {
                prompt: AgentConsentPrompt {
                    ticket: p.ticket,
                    conn: p.conn,
                    agent_label: p.agent_label,
                    client_name: p.client_name,
                },
            },
            host::Effect::CancelPrompt { ticket } => Self::CancelPrompt { ticket },
            host::Effect::Fill(o) => Self::Fill {
                order: AgentFillOrder {
                    call_id: o.call_id,
                    conn: o.conn,
                    agent_label: o.agent_label,
                    item_id: o.item_id,
                    item_title: o.item_title,
                    origin: o.origin,
                    kind: o.kind.into(),
                },
            },
            host::Effect::Notify { title, body } => Self::Notify { title, body },
            host::Effect::Changed => Self::Changed,
        }
    }
}

fn effects(fx: Vec<host::Effect>) -> Vec<AgentEffect> {
    fx.into_iter().map(Into::into).collect()
}

/// What the extension's `agent_fill` gets: only the fields the grant covers (the others are
/// empty). Never printed.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentFillSecret {
    pub username: String,
    pub password: String,
    pub totp: String,
}

impl std::fmt::Debug for AgentFillSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentFillSecret { [redacted] }")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentReleaseResult {
    /// Set when the fill may go ahead.
    pub secret: Option<AgentFillSecret>,
    /// The error code for the extension otherwise (`not_found`, `denied`, `locked`).
    pub error: Option<String>,
    pub effects: Vec<AgentEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentInfo {
    pub id: String,
    pub label: String,
    pub client: AgentClient,
    pub created_ms: u64,
    pub may_list_all: bool,
    pub paused: bool,
}

impl From<host::AgentRecord> for AgentInfo {
    fn from(a: host::AgentRecord) -> Self {
        Self {
            id: a.id,
            label: a.label,
            client: a.client.into(),
            created_ms: a.created_ms,
            may_list_all: a.may_list_all,
            paused: a.paused,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentGrantInfo {
    pub id: String,
    pub conn: u64,
    pub agent_id: String,
    pub agent_label: String,
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    pub scope: AgentScope,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
    pub password: bool,
    pub totp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentConnectionInfo {
    pub conn: u64,
    pub agent_id: Option<String>,
    pub client_name: String,
    pub pid: Option<u32>,
    pub code_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AgentAuditRecord {
    pub at_ms: u64,
    pub agent_id: String,
    pub agent_label: String,
    /// Short English action name ("Approved", "Filled", …).
    pub action: String,
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    pub detail: String,
}

// ---------------------------------------------------------------------------------------------
// The broker object
// ---------------------------------------------------------------------------------------------

/// One per app: the bridge state for every `keylet-agent` connection. Thread-safe; every call
/// serialises on one mutex and runs in microseconds (the only slow part, the audit log write,
/// is one small envelope).
#[derive(uniffi::Object)]
pub struct AgentBroker {
    vault: Arc<KeyletVault>,
    inner: Mutex<host::Broker>,
}

impl AgentBroker {
    fn b(&self) -> Result<MutexGuard<'_, host::Broker>, KeyletError> {
        self.inner
            .lock()
            .map_err(|_| internal("agent broker unavailable"))
    }
}

fn vf(f: VaultFault) -> KeyletError {
    match f {
        VaultFault::Locked => KeyletError::Locked,
        VaultFault::NotFound => KeyletError::NotFound,
        VaultFault::Failed => internal("the agent records could not be read or written"),
    }
}

#[uniffi::export]
impl AgentBroker {
    #[uniffi::constructor]
    pub fn new(vault: Arc<KeyletVault>) -> Arc<Self> {
        Arc::new(Self {
            vault,
            inner: Mutex::new(host::Broker::new()),
        })
    }

    pub fn connect(&self, peer: AgentPeer) -> Result<u64, KeyletError> {
        Ok(self.b()?.connect(host::PeerInfo {
            pid: peer.pid,
            code_verified: peer.code_verified,
        }))
    }

    pub fn disconnect(&self, conn: u64) -> Result<Vec<AgentEffect>, KeyletError> {
        Ok(effects(self.b()?.disconnect(conn)))
    }

    /// One frame (JSON, without its length) from an agent connection.
    pub fn receive(
        &self,
        conn: u64,
        frame: Vec<u8>,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.receive(&v, conn, &frame, now_ms)))
    }

    pub fn answer_access(
        &self,
        ticket: u64,
        decision: AgentDecision,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let d = match decision {
            AgentDecision::Deny => host::Decision::Deny,
            AgentDecision::Timeout => host::Decision::Timeout,
            AgentDecision::Allow {
                origin,
                scope,
                totp,
            } => host::Decision::Allow {
                origin,
                scope: scope.into(),
                totp,
            },
        };
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.answer_access(&v, ticket, d, now_ms)))
    }

    pub fn answer_consent(
        &self,
        ticket: u64,
        allow: bool,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.answer_consent(&v, ticket, allow, now_ms)))
    }

    /// The app sent fill `call_id` to extension connection `ext_conn`.
    pub fn route(&self, call_id: String, ext_conn: u64, strict: bool) -> Result<bool, KeyletError> {
        Ok(self.b()?.route(&call_id, ext_conn, strict))
    }

    /// The extension's `agent_fill` from connection `ext_conn`.
    pub fn agent_fill(
        &self,
        ext_conn: u64,
        call_id: String,
        origin: String,
        actions: Vec<String>,
        tab_id: i64,
        now_ms: u64,
    ) -> Result<AgentReleaseResult, KeyletError> {
        let v = VaultView(&self.vault);
        let (r, fx) = self
            .b()?
            .agent_fill(&v, ext_conn, &call_id, &origin, &actions, tab_id, now_ms);
        Ok(match r {
            Ok(s) => AgentReleaseResult {
                secret: Some(AgentFillSecret {
                    username: s.username.clone(),
                    password: s.password.clone(),
                    totp: s.totp.clone(),
                }),
                error: None,
                effects: effects(fx),
            },
            Err(e) => AgentReleaseResult {
                secret: None,
                error: Some(e.code().to_owned()),
                effects: effects(fx),
            },
        })
    }

    /// The extension's `agent_result` from connection `ext_conn`.
    pub fn fill_result(
        &self,
        ext_conn: u64,
        call_id: String,
        filled: bool,
        reason: String,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.fill_result(
            &v, ext_conn, &call_id, filled, &reason, now_ms,
        )))
    }

    /// The app could not carry out the fill (`no_browser`, `presence_failed`).
    pub fn fail_call(
        &self,
        call_id: String,
        reason: String,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.fail_call(&v, &call_id, &reason, now_ms)))
    }

    pub fn tick(&self, now_ms: u64) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.tick(&v, now_ms)))
    }

    pub fn has_pending(&self) -> Result<bool, KeyletError> {
        Ok(self.b()?.has_pending())
    }

    /// The vault locked: every grant ends.
    pub fn locked(&self) -> Result<Vec<AgentEffect>, KeyletError> {
        Ok(effects(self.b()?.lock()))
    }

    pub fn agents(&self) -> Result<Vec<AgentInfo>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(self
            .b()?
            .agents(&v)
            .map_err(vf)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn add_agent(
        &self,
        label: String,
        client: AgentClient,
        may_list_all: bool,
        now_ms: u64,
    ) -> Result<AgentInfo, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(self
            .b()?
            .add_agent(&v, &label, client.into(), may_list_all, now_ms)
            .map_err(vf)?
            .into())
    }

    pub fn remove_agent(
        &self,
        agent_id: String,
        now_ms: u64,
    ) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(
            self.b()?.remove_agent(&v, &agent_id, now_ms).map_err(vf)?,
        ))
    }

    pub fn set_may_list_all(
        &self,
        agent_id: String,
        allow: bool,
        now_ms: u64,
    ) -> Result<(), KeyletError> {
        let v = VaultView(&self.vault);
        self.b()?
            .set_may_list_all(&v, &agent_id, allow, now_ms)
            .map_err(vf)
    }

    pub fn resume(&self, agent_id: String) -> Result<(), KeyletError> {
        let v = VaultView(&self.vault);
        self.b()?.resume(&v, &agent_id).map_err(vf)
    }

    pub fn grants(&self, now_ms: u64) -> Result<Vec<AgentGrantInfo>, KeyletError> {
        Ok(self
            .b()?
            .grants(now_ms)
            .into_iter()
            .map(|g| AgentGrantInfo {
                id: g.id,
                conn: g.conn,
                agent_id: g.agent_id,
                agent_label: g.agent_label,
                item_id: g.item_id,
                item_title: g.item_title,
                origin: g.origin,
                scope: g.scope.into(),
                created_ms: g.created_ms,
                expires_ms: g.expires_ms,
                password: g.password,
                totp: g.totp,
            })
            .collect())
    }

    pub fn revoke(&self, grant_id: String, now_ms: u64) -> Result<Vec<AgentEffect>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(effects(self.b()?.revoke(&v, &grant_id, now_ms)))
    }

    pub fn connections(&self) -> Result<Vec<AgentConnectionInfo>, KeyletError> {
        Ok(self
            .b()?
            .connections()
            .into_iter()
            .map(|c| AgentConnectionInfo {
                conn: c.conn,
                agent_id: c.agent_id,
                client_name: c.client_name,
                pid: c.pid,
                code_verified: c.code_verified,
            })
            .collect())
    }

    /// Newest first.
    pub fn audit_log(&self) -> Result<Vec<AgentAuditRecord>, KeyletError> {
        let v = VaultView(&self.vault);
        Ok(self
            .b()?
            .audit_log(&v)
            .map_err(vf)?
            .into_iter()
            .map(|e| AgentAuditRecord {
                at_ms: e.at_ms,
                agent_id: e.agent_id,
                agent_label: e.agent_label,
                action: e.action.title().to_owned(),
                item_id: e.item_id,
                item_title: e.item_title,
                origin: e.origin,
                detail: e.detail,
            })
            .collect())
    }

    pub fn clear_audit_log(&self) -> Result<(), KeyletError> {
        let v = VaultView(&self.vault);
        self.b()?.clear_audit_log(&v).map_err(vf)
    }
}

/// The approval prompt's warning sentence (ADR 0009 review B1).
#[uniffi::export]
pub fn agent_prompt_notice(agent: String, origin: String, username: String) -> String {
    host::text::prompt_notice(&agent, &origin, &username)
}

/// The honest promise of v1, one sentence (ADR 0009 §7).
#[uniffi::export]
pub fn agent_promise() -> String {
    host::text::V1_PROMISE.to_owned()
}

/// Strict mode's promise, one sentence (ADR 0012 §9 phase 1).
#[uniffi::export]
pub fn agent_strict_promise() -> String {
    host::text::STRICT_PROMISE.to_owned()
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod tests;
