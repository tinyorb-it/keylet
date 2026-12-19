//! The Agent Bridge on Windows (ADR 0009 v1): the app's half of `keylet-agent`.
//!
//! A port of the Mac app's `AgentBridge` and `AppAgentHost`. Every rule (grants, rate limits, what
//! an answer may contain, the encrypted audit log) is `keylet_agent_host::Broker`, reached through
//! `keylet_ffi::AgentBroker`; this file only does what a broker can't:
//!
//! - the owner-only named pipe `keylet-ag-<SID>` (same DACL as the extension's pipe) and its frames;
//! - the approval prompts, shown in the main window and answered with Windows Hello or, when Hello
//!   is not there, the master password. A prompt denies itself after 60 s;
//! - the route of an approved fill to one browser: the extension connection whose active tab is on
//!   the granted origin, then `agent_fill` / `agent_result` on the extension channel, with strict
//!   mode's Windows Hello check first when the browser runs under automation.
//!
//! Nothing here ever holds a secret for longer than the call that hands it to the extension.

use crate::agent_config::{self, Target};
use crate::bridge::HubUi;
use crate::bridge::{Hub, VaultSlot};
use crate::error::{ApiError, ApiResult};
use crate::shell::Shell;
use crate::state::Verifier;
use interprocess::local_socket::traits::tokio::Listener as _;
use keylet_ext_host::server::{MAX_INBOUND_FRAME, bind, peer_ok, read_frame};
use keylet_ext_host::{AgentHandler, AgentRelease, BridgeCore, ServerConfig};
use keylet_ffi::{
    AgentAuditRecord, AgentBroker, AgentClient, AgentConnectionInfo, AgentDecision, AgentEffect,
    AgentFillKind, AgentFillOrder, AgentGrantInfo, AgentInfo, AgentPeer, AgentScope, KeyletVault,
};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, split};
use tokio::sync::{Notify, mpsc as tmpsc};
use zeroize::Zeroizing;

/// The extension bridge the app runs: where agent fills go.
pub type ExtCore = BridgeCore<VaultSlot, HubUi>;

/// How long a prompt waits for the owner before it denies itself (ADR 0009 section 4). Unit tests
/// wait two seconds, so the self-denial can be watched.
#[cfg(not(test))]
pub const PROMPT_WAIT: Duration = Duration::from_secs(60);
#[cfg(test)]
pub const PROMPT_WAIT: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 16;
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// The event a prompt is sent to the windows with, and the one that closes it.
pub const PROMPT_EVENT: &str = "agent-prompt";
pub const PROMPT_END_EVENT: &str = "agent-prompt-end";
/// Agents, grants, connections or the activity log changed.
pub const CHANGED_EVENT: &str = "agents-changed";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What a connection's writer is told.
enum Out {
    Frame(Vec<u8>),
    Close,
}

type Sink = tmpsc::UnboundedSender<Out>;

enum Kind {
    Access {
        ticket: u64,
    },
    Consent {
        ticket: u64,
    },
    /// Strict mode: the fill thread waits on this.
    Presence(mpsc::Sender<bool>),
}

/// A prompt the owner has not answered.
struct Waiting {
    kind: Kind,
    deadline: Instant,
    label: String,
    title: String,
    origins: Vec<String>,
    can_totp: bool,
}

/// The owner's answer to a prompt.
enum Answer {
    Deny,
    Timeout,
    Allow {
        origin: String,
        scope: AgentScope,
        totp: bool,
    },
}

/// Where the app's vault handle comes from (it opens the file on first use).
pub type VaultProvider = Arc<dyn Fn() -> Option<Arc<KeyletVault>> + Send + Sync>;

struct Core {
    hub: Arc<Hub>,
    shell: Arc<dyn Shell>,
    verifier: Arc<Mutex<Verifier>>,
    vault: Mutex<Option<VaultProvider>>,
    broker: Mutex<Option<(Arc<KeyletVault>, Arc<AgentBroker>)>>,
    sinks: Mutex<HashMap<u64, Sink>>,
    waiting: Mutex<HashMap<String, Waiting>>,
    ext: Mutex<Option<ExtCore>>,
    server: Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    ticking: AtomicBool,
    next_presence: AtomicU64,
}

/// The Agent Bridge. Cheap to clone.
#[derive(Clone)]
pub struct Agents(Arc<Core>);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Agents {
    pub fn new(hub: Arc<Hub>, shell: Arc<dyn Shell>, verifier: Arc<Mutex<Verifier>>) -> Self {
        Self(Arc::new(Core {
            hub,
            shell,
            verifier,
            vault: Mutex::new(None),
            broker: Mutex::new(None),
            sinks: Mutex::new(HashMap::new()),
            waiting: Mutex::new(HashMap::new()),
            ext: Mutex::new(None),
            server: Mutex::new(None),
            ticking: AtomicBool::new(false),
            next_presence: AtomicU64::new(1),
        }))
    }

    pub fn set_vault_provider(&self, p: VaultProvider) {
        *lock(&self.0.vault) = Some(p);
    }

    /// Starts the pipe server and takes the extension's agent ops. Runs inside the Tauri runtime's
    /// context. `namespace` is for tests (DEBUG builds). False when it can't run (the pipe is
    /// taken, say): the app carries on without the bridge.
    pub fn start(&self, namespace: Option<&str>, ext: ExtCore) -> bool {
        self.stop();
        let cfg = match server_config(namespace) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("keylet: agent bridge is off: {e}");
                return false;
            }
        };
        let core = Arc::clone(&self.0);
        let started = tauri::async_runtime::block_on(async move {
            let listener = bind(&cfg).map_err(|e| e.to_string())?;
            let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            Ok::<_, String>(tauri::async_runtime::spawn(async move {
                loop {
                    let Ok(stream) = listener.accept().await else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    if !peer_ok(&stream) || live.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                        continue;
                    }
                    live.fetch_add(1, Ordering::SeqCst);
                    let core = Arc::clone(&core);
                    let live = Arc::clone(&live);
                    tokio::spawn(async move {
                        serve(core, stream).await;
                        live.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            }))
        });
        match started {
            Ok(task) => {
                *lock(&self.0.server) = Some(task);
                ext.set_agent_handler(Some(Arc::new(Handler(Arc::clone(&self.0)))));
                *lock(&self.0.ext) = Some(ext);
                true
            }
            Err(e) => {
                eprintln!("keylet: agent bridge is off: {e}");
                false
            }
        }
    }

    pub fn stop(&self) {
        if let Some(t) = lock(&self.0.server).take() {
            t.abort();
        }
        if let Some(ext) = lock(&self.0.ext).take() {
            ext.set_agent_handler(None);
        }
        self.0.close_all();
        self.0.deny_all_waiting();
    }

    /// The vault locked: every grant ends, prompts close, pending calls fail (ADR 0009 section 3).
    pub fn locked(&self) {
        let broker = lock(&self.0.broker).as_ref().map(|(_, b)| Arc::clone(b));
        if let Some(b) = broker {
            self.0.run(b.locked().unwrap_or_default());
        }
        self.0.deny_all_waiting();
    }

    /// This device was removed and erased, or a new vault replaces the old: nothing of the old
    /// vault's agents, grants or connections may live on.
    pub fn reset(&self) {
        self.0.close_all();
        self.0.deny_all_waiting();
        *lock(&self.0.broker) = None;
        self.0.shell.emit(CHANGED_EVENT, serde_json::Value::Null);
    }

    // ------------------------------------------------------------ Settings > Agents

    fn broker(&self) -> ApiResult<Arc<AgentBroker>> {
        self.0.current_broker().ok_or_else(ApiError::locked)
    }

    pub fn overview(&self) -> ApiResult<Overview> {
        let b = self.broker()?;
        let connections = b.connections()?;
        let agents = b
            .agents()?
            .into_iter()
            .map(|a| {
                let connected = connections
                    .iter()
                    .any(|c| c.agent_id.as_deref() == Some(a.id.as_str()));
                AgentDto::new(a, connected)
            })
            .collect();
        Ok(Overview {
            agents,
            grants: b
                .grants(now_ms())?
                .into_iter()
                .map(GrantDto::from)
                .collect(),
            running: lock(&self.0.server).is_some(),
            promise: keylet_agent_host::text::V1_PROMISE.to_owned(),
            strict_promise: strict_promise(),
        })
    }

    pub fn audit(&self) -> ApiResult<Vec<AuditDto>> {
        Ok(self
            .broker()?
            .audit_log()?
            .into_iter()
            .map(AuditDto::from)
            .collect())
    }

    pub fn clear_audit(&self) -> ApiResult<()> {
        self.broker()?.clear_audit_log()?;
        self.0.changed();
        Ok(())
    }

    /// Settings > Connect an agent: adds the agent and returns the exact config to show.
    pub fn connect(&self, label: &str, client: &str) -> ApiResult<Connect> {
        let target = Target::parse(client).ok_or_else(|| {
            ApiError::bad_request("Choose Claude Code, Claude Desktop or Cursor.")
        })?;
        let label = label.trim();
        if label.is_empty()
            || label.chars().count() > keylet_agent_host::text::LABEL_MAX
            || label.chars().any(char::is_control)
        {
            return Err(ApiError::bad_request(
                "Give the agent a short name (up to 40 characters).",
            ));
        }
        let agent = self
            .broker()?
            .add_agent(label.to_owned(), target.client(), false, now_ms())?;
        self.0.changed();
        Ok(connect_info(AgentDto::new(agent, false), target))
    }

    /// The same text again, for an agent that exists (reopening the sheet).
    pub fn connect_info(&self, agent_id: &str, client: &str) -> ApiResult<Connect> {
        let target = Target::parse(client).ok_or_else(|| {
            ApiError::bad_request("Choose Claude Code, Claude Desktop or Cursor.")
        })?;
        let agent = self.find_agent(agent_id)?;
        Ok(connect_info(AgentDto::new(agent, false), target))
    }

    fn find_agent(&self, id: &str) -> ApiResult<AgentInfo> {
        self.broker()?
            .agents()?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(ApiError::not_found)
    }

    /// Writes the entry into the client's config file, which the owner just picked in the save
    /// dialog. Everything else in the file is kept.
    pub fn write_config(
        &self,
        agent_id: &str,
        client: &str,
        path: &str,
    ) -> ApiResult<WrittenConfig> {
        let target = Target::parse(client).ok_or_else(|| {
            ApiError::bad_request("Choose Claude Code, Claude Desktop or Cursor.")
        })?;
        self.find_agent(agent_id)?;
        let helper = agent_config::helper_path().to_string_lossy().into_owned();
        let name = agent_config::write(std::path::Path::new(path), target, &helper, agent_id)?;
        Ok(WrittenConfig {
            name,
            path: path.to_owned(),
        })
    }

    pub fn disconnect(&self, agent_id: &str) -> ApiResult<()> {
        let b = self.broker()?;
        let fx = b.remove_agent(agent_id.to_owned(), now_ms())?;
        self.0.run(fx);
        self.0.changed();
        Ok(())
    }

    pub fn set_may_list_all(&self, agent_id: &str, allow: bool) -> ApiResult<()> {
        self.broker()?
            .set_may_list_all(agent_id.to_owned(), allow, now_ms())?;
        self.0.changed();
        Ok(())
    }

    pub fn resume(&self, agent_id: &str) -> ApiResult<()> {
        self.broker()?.resume(agent_id.to_owned())?;
        self.0.changed();
        Ok(())
    }

    pub fn revoke(&self, grant_id: &str) -> ApiResult<()> {
        let fx = self.broker()?.revoke(grant_id.to_owned(), now_ms())?;
        self.0.run(fx);
        self.0.changed();
        Ok(())
    }

    pub fn connections(&self) -> ApiResult<Vec<AgentConnectionInfo>> {
        Ok(self.broker()?.connections()?)
    }

    // ------------------------------------------------------------ prompts

    /// The owner's answer to an `agent-prompt`. An Allow needs a fresh check of the person:
    /// Windows Hello, or the master password when Hello isn't available or was declined
    /// (`password_required`; a wrong one is `wrong_password`, and the prompt stays open).
    pub fn respond(
        &self,
        id: &str,
        allow: bool,
        origin: Option<String>,
        scope: Option<String>,
        totp: bool,
        password: Option<String>,
    ) -> ApiResult<()> {
        let password = password.map(Zeroizing::new).filter(|p| !p.is_empty());
        let (reason, answer) = {
            let g = lock(&self.0.waiting);
            let w = g
                .get(id)
                .ok_or_else(|| ApiError::new("not_found", "That request has already ended."))?;
            if !allow {
                (String::new(), Answer::Deny)
            } else {
                match &w.kind {
                    Kind::Access { .. } => {
                        let origin = origin
                            .filter(|o| w.origins.contains(o))
                            .or_else(|| w.origins.first().cloned())
                            .ok_or_else(|| ApiError::bad_request("Choose a website."))?;
                        let scope = match scope.as_deref() {
                            None | Some("one_use") => AgentScope::OneUse,
                            Some("fifteen_minutes") => AgentScope::FifteenMinutes,
                            Some("session") => AgentScope::Session,
                            Some(_) => return Err(ApiError::bad_request("Unknown scope.")),
                        };
                        (
                            format!("Let {} fill {} on {}", w.label, w.title, origin),
                            Answer::Allow {
                                origin,
                                scope,
                                totp: totp && w.can_totp,
                            },
                        )
                    }
                    Kind::Consent { .. } => (
                        format!(
                            "Let {} see the titles and sites of all your logins",
                            w.label
                        ),
                        Answer::Allow {
                            origin: String::new(),
                            scope: AgentScope::OneUse,
                            totp: false,
                        },
                    ),
                    Kind::Presence(_) => (
                        format!(
                            "Let {} fill {} on {} in a browser under automation",
                            w.label,
                            w.title,
                            w.origins.first().map_or("", String::as_str)
                        ),
                        Answer::Allow {
                            origin: String::new(),
                            scope: AgentScope::OneUse,
                            totp: false,
                        },
                    ),
                }
            }
        };
        if allow {
            self.verify_owner(&reason, password)?;
        }
        if self.0.finish(id, answer) {
            Ok(())
        } else {
            Err(ApiError::new(
                "not_found",
                "That request has already ended.",
            ))
        }
    }

    fn verify_owner(&self, reason: &str, password: Option<Zeroizing<String>>) -> ApiResult<()> {
        if let Some(p) = password {
            let v = self.0.vault_handle().ok_or_else(ApiError::locked)?;
            return match v.verify_password((*p).clone()) {
                Ok(true) => Ok(()),
                Ok(false) => Err(ApiError::new(
                    "wrong_password",
                    "That's not your master password.",
                )),
                Err(e) => Err(e.into()),
            };
        }
        let verify = lock(&self.0.verifier).clone();
        match verify(reason, self.0.shell.main_hwnd()) {
            Ok(true) => Ok(()),
            Ok(false) => Err(ApiError::new(
                "password_required",
                "Windows Hello was cancelled. Enter your master password to allow this.",
            )),
            Err(_) => Err(ApiError::new(
                "password_required",
                "Windows Hello isn't available. Enter your master password to allow this.",
            )),
        }
    }

    // ------------------------------------------------------------ connections (also for tests)

    /// A new agent connection; `None` when there is no vault. The pipe server calls this per
    /// stream.
    #[doc(hidden)]
    pub fn open_for_test(&self) -> Option<(u64, tmpsc::UnboundedReceiver<Vec<u8>>)> {
        let (tx, mut rx) = tmpsc::unbounded_channel::<Out>();
        let conn = self.0.open(tx)?;
        let (ftx, frx) = tmpsc::unbounded_channel::<Vec<u8>>();
        std::thread::spawn(move || {
            while let Some(o) = rx.blocking_recv() {
                match o {
                    Out::Frame(f) => {
                        if ftx.send(f).is_err() {
                            break;
                        }
                    }
                    Out::Close => break,
                }
            }
        });
        Some((conn, frx))
    }

    #[doc(hidden)]
    pub fn receive_for_test(&self, conn: u64, frame: &[u8]) {
        self.0.receive(conn, frame);
    }

    #[doc(hidden)]
    pub fn close_for_test(&self, conn: u64) {
        self.0.close(conn);
    }
}

/// The core's sentence about strict mode names the Mac's check; this PC's is Windows Hello.
fn strict_promise() -> String {
    keylet_agent_host::text::STRICT_PROMISE.replace("Touch ID", "Windows Hello")
}

fn connect_info(agent: AgentDto, target: Target) -> Connect {
    let helper = agent_config::helper_path().to_string_lossy().into_owned();
    let path = agent_config::user_dirs()
        .map(|(h, r)| target.config_path(&h, &r))
        .unwrap_or_default();
    Connect {
        snippet: agent_config::snippet(target, &helper, &agent.id),
        claude_command: (target == Target::ClaudeCode)
            .then(|| agent_config::claude_command(&helper, &agent.id)),
        config_path: path.to_string_lossy().into_owned(),
        client_name: target.name().to_owned(),
        helper,
        agent,
    }
}

fn server_config(namespace: Option<&str>) -> std::io::Result<ServerConfig> {
    Ok(ServerConfig {
        name: keylet_ext_host::agent_name(namespace)?,
        #[cfg(windows)]
        user_sid: Some(keylet_ext_host::address::current_user_sid()?),
        #[cfg(not(windows))]
        user_sid: None,
    })
}

// ---------------------------------------------------------------- the pipe

async fn serve(core: Arc<Core>, stream: interprocess::local_socket::tokio::Stream) {
    let (tx, mut rx) = tmpsc::unbounded_channel::<Out>();
    let Some(conn) = core.open(tx) else { return };
    let (mut rd, mut wr) = split(stream);
    let closed = Arc::new(Notify::new());
    let closed_w = Arc::clone(&closed);
    let writer = tokio::spawn(async move {
        while let Some(Out::Frame(f)) = rx.recv().await {
            let mut buf = Vec::with_capacity(4 + f.len());
            let n = u32::try_from(f.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(&n.to_be_bytes());
            buf.extend_from_slice(&f);
            let ok = matches!(
                tokio::time::timeout(SEND_TIMEOUT, async {
                    wr.write_all(&buf).await?;
                    wr.flush().await
                })
                .await,
                Ok(Ok(()))
            );
            if !ok {
                break;
            }
        }
        let _ = wr.shutdown().await;
        closed_w.notify_one();
    });
    loop {
        tokio::select! {
            () = closed.notified() => break,
            frame = read_frame(&mut rd, MAX_INBOUND_FRAME) => match frame {
                Ok(Some(f)) => core.receive(conn, &f),
                _ => break,
            },
        }
    }
    core.close(conn);
    let _ = writer.await;
}

// ---------------------------------------------------------------- the core

impl Core {
    fn vault_handle(&self) -> Option<Arc<KeyletVault>> {
        let p = lock(&self.vault).clone()?;
        p()
    }

    /// The broker for the current vault (made on first use). A new vault (created or joined)
    /// drops the old broker's connections, prompts and grants.
    fn current_broker(self: &Arc<Self>) -> Option<Arc<AgentBroker>> {
        let v = self.vault_handle()?;
        let replaced = {
            let mut g = lock(&self.broker);
            if let Some((bv, b)) = g.as_ref()
                && Arc::ptr_eq(bv, &v)
            {
                return Some(Arc::clone(b));
            }
            let had = g.is_some();
            let b = AgentBroker::new(Arc::clone(&v));
            *g = Some((v, Arc::clone(&b)));
            (had, b)
        };
        if replaced.0 {
            self.close_all();
            self.deny_all_waiting();
        }
        Some(replaced.1)
    }

    fn broker_now(&self) -> Option<Arc<AgentBroker>> {
        lock(&self.broker).as_ref().map(|(_, b)| Arc::clone(b))
    }

    fn changed(&self) {
        self.shell.emit(CHANGED_EVENT, serde_json::Value::Null);
    }

    fn open(self: &Arc<Self>, sink: Sink) -> Option<u64> {
        let b = self.current_broker()?;
        let conn = b
            .connect(AgentPeer {
                pid: None,
                // The pipe's DACL limits it to this user; there is no code-signature check here.
                code_verified: false,
            })
            .ok()?;
        lock(&self.sinks).insert(conn, sink);
        Some(conn)
    }

    fn receive(self: &Arc<Self>, conn: u64, frame: &[u8]) {
        let Some(b) = self.broker_now() else { return };
        let fx = b
            .receive(conn, frame.to_vec(), now_ms())
            .unwrap_or_default();
        self.run(fx);
    }

    fn close(self: &Arc<Self>, conn: u64) {
        lock(&self.sinks).remove(&conn);
        if let Some(b) = self.broker_now() {
            let fx = b.disconnect(conn).unwrap_or_default();
            self.run(fx);
        }
    }

    fn close_all(&self) {
        let sinks: Vec<Sink> = lock(&self.sinks).drain().map(|(_, s)| s).collect();
        for s in sinks {
            let _ = s.send(Out::Close);
        }
    }

    fn deny_all_waiting(self: &Arc<Self>) {
        let ids: Vec<String> = lock(&self.waiting).keys().cloned().collect();
        for id in ids {
            self.finish(&id, Answer::Deny);
        }
    }

    /// Carries out what the broker asked for.
    fn run(self: &Arc<Self>, effects: Vec<AgentEffect>) {
        for e in effects {
            match e {
                AgentEffect::Send { conn, json } => {
                    if let Some(s) = lock(&self.sinks).get(&conn) {
                        let _ = s.send(Out::Frame(json));
                    }
                }
                AgentEffect::Close { conn } => {
                    if let Some(s) = lock(&self.sinks).remove(&conn) {
                        let _ = s.send(Out::Close);
                    }
                }
                AgentEffect::AskAccess { prompt } => self.ask_access(prompt),
                AgentEffect::AskConsent { prompt } => self.ask_consent(prompt),
                AgentEffect::CancelPrompt { ticket } => {
                    let ids: Vec<String> = lock(&self.waiting)
                        .iter()
                        .filter(|(_, w)| {
                            matches!(&w.kind,
                                Kind::Access { ticket: t } | Kind::Consent { ticket: t } if *t == ticket)
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in ids {
                        self.drop_prompt(&id);
                    }
                }
                AgentEffect::Fill { order } => {
                    let core = Arc::clone(self);
                    std::thread::spawn(move || core.fill(&order));
                }
                AgentEffect::Notify { title, body } => {
                    std::thread::spawn(move || toast(&title, &body));
                }
                AgentEffect::Changed => self.changed(),
            }
        }
        self.start_ticker();
    }

    fn post(&self, id: &str, waiting: Waiting, payload: serde_json::Value) {
        lock(&self.waiting).insert(id.to_owned(), waiting);
        self.hub.post(id, PROMPT_EVENT, payload);
        self.shell.show_main();
    }

    fn deadline_ms() -> u64 {
        now_ms() + u64::try_from(PROMPT_WAIT.as_millis()).unwrap_or(60_000)
    }

    fn ask_access(&self, p: keylet_ffi::AgentAccessPrompt) {
        let id = format!("agent-{}", p.ticket);
        // The warning sentence names the website, so it follows the one the owner picks.
        let notices: serde_json::Map<String, serde_json::Value> = p
            .origins
            .iter()
            .map(|o| {
                (
                    o.clone(),
                    json!(keylet_agent_host::text::prompt_notice(
                        &p.agent_label,
                        o,
                        &p.username
                    )),
                )
            })
            .collect();
        let payload = json!({
            "id": id, "kind": "access",
            "agentLabel": p.agent_label, "clientName": p.client_name,
            "itemTitle": p.item_title, "username": p.username,
            "origins": p.origins, "purpose": p.purpose,
            "wantsTotp": p.wants_totp, "hasTotp": p.has_totp,
            "notices": notices, "deadlineMs": Self::deadline_ms(),
        });
        self.post(
            &id,
            Waiting {
                kind: Kind::Access { ticket: p.ticket },
                deadline: Instant::now() + PROMPT_WAIT,
                label: p.agent_label,
                title: p.item_title,
                origins: p.origins,
                can_totp: p.has_totp,
            },
            payload,
        );
    }

    fn ask_consent(&self, p: keylet_ffi::AgentConsentPrompt) {
        let id = format!("agent-{}", p.ticket);
        let payload = json!({
            "id": id, "kind": "consent",
            "agentLabel": p.agent_label, "clientName": p.client_name,
            "deadlineMs": Self::deadline_ms(),
        });
        self.post(
            &id,
            Waiting {
                kind: Kind::Consent { ticket: p.ticket },
                deadline: Instant::now() + PROMPT_WAIT,
                label: p.agent_label,
                title: String::new(),
                origins: Vec::new(),
                can_totp: false,
            },
            payload,
        );
    }

    /// Removes a prompt and tells the windows it is gone. `None` when it was already answered.
    fn drop_prompt(&self, id: &str) -> Option<Waiting> {
        let w = lock(&self.waiting).remove(id)?;
        self.hub.unpost(id);
        self.shell.emit(PROMPT_END_EVENT, json!({ "id": id }));
        Some(w)
    }

    /// Hands the owner's answer to whoever waits for it. False when the prompt had already ended.
    fn finish(self: &Arc<Self>, id: &str, answer: Answer) -> bool {
        let Some(w) = self.drop_prompt(id) else {
            return false;
        };
        match w.kind {
            Kind::Access { ticket } => {
                let d = match answer {
                    Answer::Deny => AgentDecision::Deny,
                    Answer::Timeout => AgentDecision::Timeout,
                    Answer::Allow {
                        origin,
                        scope,
                        totp,
                    } => AgentDecision::Allow {
                        origin,
                        scope,
                        totp,
                    },
                };
                if let Some(b) = self.broker_now() {
                    let fx = b.answer_access(ticket, d, now_ms()).unwrap_or_default();
                    self.run(fx);
                }
            }
            Kind::Consent { ticket } => {
                if let Some(b) = self.broker_now() {
                    let fx = b
                        .answer_consent(ticket, matches!(answer, Answer::Allow { .. }), now_ms())
                        .unwrap_or_default();
                    self.run(fx);
                }
            }
            Kind::Presence(tx) => {
                let _ = tx.send(matches!(answer, Answer::Allow { .. }));
            }
        }
        true
    }

    // ------------------------------------------------------------ timers

    /// Prompt and call timeouts and grant expiry run while anything is pending.
    fn start_ticker(self: &Arc<Self>) {
        if self.ticking.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak: Weak<Core> = Arc::downgrade(self);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(core) = weak.upgrade() else { return };
                if core.tick() {
                    continue;
                }
                core.ticking.store(false, Ordering::SeqCst);
                // Something may have arrived between the check and the store.
                if core.has_work() && !core.ticking.swap(true, Ordering::SeqCst) {
                    continue;
                }
                return;
            }
        });
    }

    fn has_work(&self) -> bool {
        !lock(&self.waiting).is_empty()
            || self
                .broker_now()
                .is_some_and(|b| b.has_pending().unwrap_or(false))
    }

    /// One tick. False, and the ticker ends, once nothing is pending.
    fn tick(self: &Arc<Self>) -> bool {
        if let Some(b) = self.broker_now() {
            let fx = b.tick(now_ms()).unwrap_or_default();
            self.run(fx);
        }
        let now = Instant::now();
        let expired: Vec<String> = lock(&self.waiting)
            .iter()
            .filter(|(_, w)| w.deadline <= now && !matches!(w.kind, Kind::Presence(_)))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.finish(&id, Answer::Timeout);
        }
        self.has_work()
    }

    // ------------------------------------------------------------ fills

    /// An approved fill: route it to the browser on that origin, with strict mode's check first
    /// when the browser runs under automation (ADR 0009 section 6).
    fn fill(self: &Arc<Self>, order: &AgentFillOrder) {
        let Some(b) = self.broker_now() else { return };
        let fail = |reason: &str| {
            let fx = b
                .fail_call(order.call_id.clone(), reason.to_owned(), now_ms())
                .unwrap_or_default();
            self.run(fx);
        };
        let Some(ext) = lock(&self.ext).clone() else {
            return fail("no_browser");
        };
        let Some(target) = ext.agent_target(&order.origin) else {
            return fail("no_browser");
        };
        if target.automated && !self.confirm_presence(order) {
            return fail("presence_failed");
        }
        if !b
            .route(order.call_id.clone(), target.connection, target.automated)
            .unwrap_or(false)
        {
            return;
        }
        let kind = match order.kind {
            AgentFillKind::Totp => "totp",
            AgentFillKind::Login => "login",
        };
        if !ext.send_agent_fill(target.connection, &order.call_id, &order.origin, kind) {
            fail("no_browser");
        }
    }

    /// Strict mode: Windows Hello (or the master password) for this one fill. Blocks up to 60 s.
    fn confirm_presence(self: &Arc<Self>, order: &AgentFillOrder) -> bool {
        let id = format!(
            "agent-p{}",
            self.next_presence.fetch_add(1, Ordering::Relaxed)
        );
        let (tx, rx) = mpsc::channel();
        let payload = json!({
            "id": id, "kind": "presence",
            "agentLabel": order.agent_label, "itemTitle": order.item_title,
            "origin": order.origin, "strictPromise": strict_promise(),
            "deadlineMs": Self::deadline_ms(),
        });
        self.post(
            &id,
            Waiting {
                kind: Kind::Presence(tx),
                deadline: Instant::now() + PROMPT_WAIT,
                label: order.agent_label.clone(),
                title: order.item_title.clone(),
                origins: vec![order.origin.clone()],
                can_totp: false,
            },
            payload,
        );
        let ok = rx.recv_timeout(PROMPT_WAIT) == Ok(true);
        self.drop_prompt(&id);
        ok
    }
}

/// What the extension channel asks of the bridge (`agent_fill`, `agent_result`).
struct Handler(Arc<Core>);

impl AgentHandler for Handler {
    fn release(
        &self,
        conn: keylet_ext_host::ConnId,
        call_id: &str,
        origin: &str,
        actions: &[String],
        tab_id: i64,
    ) -> AgentRelease {
        let Some(b) = self.0.broker_now() else {
            return AgentRelease::Refused("denied".into());
        };
        let Ok(r) = b.agent_fill(
            conn,
            call_id.to_owned(),
            origin.to_owned(),
            actions.to_vec(),
            tab_id,
            now_ms(),
        ) else {
            return AgentRelease::Refused("denied".into());
        };
        self.0.run(r.effects);
        match r.secret {
            Some(s) => AgentRelease::Secret {
                username: Zeroizing::new(s.username.clone()),
                password: Zeroizing::new(s.password.clone()),
                totp: Zeroizing::new(s.totp.clone()),
            },
            None => AgentRelease::Refused(r.error.unwrap_or_else(|| "denied".into())),
        }
    }

    fn result(&self, conn: keylet_ext_host::ConnId, call_id: &str, filled: bool, reason: &str) {
        let Some(b) = self.0.broker_now() else { return };
        let fx = b
            .fill_result(
                conn,
                call_id.to_owned(),
                filled,
                reason.to_owned(),
                now_ms(),
            )
            .unwrap_or_default();
        self.0.run(fx);
    }
}

// ---------------------------------------------------------------- notifications

/// "Claude Code filled GitHub on https://github.com", as a Windows toast. Best effort: Windows
/// may have notifications off, and a failure here must never touch the fill.
#[cfg(windows)]
fn toast(title: &str, body: &str) {
    const AUMID: &str = "app.keylet.Keylet";
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    };
    let _ = (|| -> windows::core::Result<()> {
        use windows::Data::Xml::Dom::XmlDocument;
        use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
        use windows::core::HSTRING;
        // An unpackaged app names itself to Windows once, under the current user only.
        if let Ok((key, _)) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .create_subkey(format!(r"Software\Classes\AppUserModelId\{AUMID}"))
        {
            let _ = key.set_value("DisplayName", &"Keylet");
        }
        let xml = format!(
            "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
            escape(title),
            escape(body)
        );
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(xml))?;
        let toast = ToastNotification::CreateToastNotification(&doc)?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)
    })();
}

#[cfg(not(windows))]
fn toast(_title: &str, _body: &str) {}

// ---------------------------------------------------------------- what the page sees

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentDto {
    pub id: String,
    pub label: String,
    /// `claude_code`, `claude_desktop`, `cursor` or `other`.
    pub client: &'static str,
    pub created_ms: u64,
    pub may_list_all: bool,
    pub paused: bool,
    pub connected: bool,
}

impl AgentDto {
    fn new(a: AgentInfo, connected: bool) -> Self {
        Self {
            id: a.id,
            label: a.label,
            client: match a.client {
                AgentClient::ClaudeCode => "claude_code",
                AgentClient::ClaudeDesktop => "claude_desktop",
                AgentClient::Cursor => "cursor",
                AgentClient::Other => "other",
            },
            created_ms: a.created_ms,
            may_list_all: a.may_list_all,
            paused: a.paused,
            connected,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantDto {
    pub id: String,
    pub agent_id: String,
    pub agent_label: String,
    pub item_title: String,
    pub origin: String,
    /// `one_use`, `fifteen_minutes` or `session`.
    pub scope: &'static str,
    pub created_ms: u64,
    pub expires_ms: Option<u64>,
    /// The grant covers the password (with the username).
    pub password: bool,
    /// The grant covers the one-time code.
    pub totp: bool,
}

impl From<AgentGrantInfo> for GrantDto {
    fn from(g: AgentGrantInfo) -> Self {
        Self {
            id: g.id,
            agent_id: g.agent_id,
            agent_label: g.agent_label,
            item_title: g.item_title,
            origin: g.origin,
            scope: match g.scope {
                AgentScope::OneUse => "one_use",
                AgentScope::FifteenMinutes => "fifteen_minutes",
                AgentScope::Session => "session",
            },
            created_ms: g.created_ms,
            expires_ms: g.expires_ms,
            password: g.password,
            totp: g.totp,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditDto {
    pub at_ms: u64,
    pub agent_label: String,
    pub action: String,
    pub item_title: String,
    pub origin: String,
    pub detail: String,
}

impl From<AgentAuditRecord> for AuditDto {
    fn from(a: AgentAuditRecord) -> Self {
        Self {
            at_ms: a.at_ms,
            agent_label: a.agent_label,
            action: a.action,
            item_title: a.item_title,
            origin: a.origin,
            detail: a.detail,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub agents: Vec<AgentDto>,
    pub grants: Vec<GrantDto>,
    /// The pipe server is listening.
    pub running: bool,
    /// ADR 0009 section 7, one sentence.
    pub promise: String,
    pub strict_promise: String,
}

/// What Connect shows: the exact config, and the file it goes in.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connect {
    pub agent: AgentDto,
    pub client_name: String,
    /// The MCP entry, as it will appear in the file.
    pub snippet: String,
    /// Claude Code's one-line alternative.
    pub claude_command: Option<String>,
    /// Where the client keeps its config (the save dialog opens there).
    pub config_path: String,
    /// `keylet-agent.exe`, next to this app.
    pub helper: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrittenConfig {
    /// The server name used in the file (`keylet`, or `keylet-2` when that was taken).
    pub name: String,
    pub path: String,
}
