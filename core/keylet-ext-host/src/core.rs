//! The ADR 0006 protocol: pairing (section 2), sessions (section 3) and requests (section 4).
//! Sans-IO: a transport hands it frames and connections, so tests drive it without a socket.
//! Port of `ExtensionBridgeCore.swift`; the JSON on the wire is the same.

use crate::origin::{ExtensionOrigin, is_http_url};
use crate::prefs::ExtensionPreferences;
use crate::ranking::{self, SiteSections};
use crate::store::{ExtStore, PairedBrowser, b64_decode, b64_encode};
use crate::usage::UsageStore;
use crate::vault::{
    BridgeError, BridgeUi, BridgeVault, CopyField, ItemSummary, LoginInput, PasskeyCaller,
    PasskeyCandidate, PasskeyCreateInput, VaultResult,
};
use keylet_ext::{KEM_PK_LEN, Responder, Session, StaticKey, open_accepted, pair_sas};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

/// One connection, as the core knows it.
pub type ConnId = u64;

/// One accepted connection, as the protocol sees it. Frames are unframed JSON; the transport adds
/// the length. Both methods must not block.
pub trait ConnSink: Send + Sync {
    fn send(&self, json: Vec<u8>);
    fn close(&self);
}

/// A report older than this, from an unfocused window, no longer counts.
pub const FOCUS_GRACE_MS: i64 = 2_000;
/// Logins per `list` page.
pub const PAGE_SIZE: usize = 50;

/// What the Agent Bridge (ADR 0009) answers to the extension's `agent_fill`: the granted fields
/// only, or a refusal code (letters, digits and `_`). Owner-initiated fills never come through
/// here.
pub enum AgentRelease {
    Secret {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        totp: Zeroizing<String>,
    },
    Refused(String),
}

/// The Agent Bridge's side of the extension channel. The core forwards `agent_fill` and
/// `agent_result` with the connection they came on; the handler checks that it routed that call to
/// that connection. Both methods run on the connection's frame task and must not block for long.
pub trait AgentHandler: Send + Sync {
    fn release(
        &self,
        conn: ConnId,
        call_id: &str,
        origin: &str,
        actions: &[String],
        tab_id: i64,
    ) -> AgentRelease;
    fn result(&self, conn: ConnId, call_id: &str, filled: bool, reason: &str);
}

/// The browser an agent fill goes to (see [`BridgeCore::agent_target`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentTarget {
    pub connection: ConnId,
    /// The browser runs under automation (strict mode: the app asks for Windows Hello each time).
    pub automated: bool,
}

/// The site the user is on, as the Pocket sees it: one browser's current tab (ADR 0006 section 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSite {
    /// The bridge connection that reported it; `request_fill` goes back to the same one.
    pub connection_id: ConnId,
    /// The paired browser's label ("Yab", "Chrome").
    pub browser_name: String,
    pub origin: ExtensionOrigin,
    /// The tab title, at most 120 characters. Display only.
    pub title: String,
}

impl BrowserSite {
    pub fn host(&self) -> &str {
        &self.origin.host
    }
}

struct ActiveSite {
    origin: Option<ExtensionOrigin>,
    focused: bool,
    title: String,
    reported_ms: i64,
}

enum Stage {
    Fresh,
    Pairing,
    /// `v2`: the session came from `open` v2, so its first valid frame pins the pairing.
    Session {
        session: Session,
        confirmed: bool,
        v2: bool,
    },
}

struct Conn {
    sink: Arc<dyn ConnSink>,
    stage: Stage,
    ext_pub: Option<String>,
    /// The app unlocked before this session's first valid frame, so the event is owed after it.
    owes_unlocked: bool,
    site: Option<ActiveSite>,
    /// The native-messaging host reported that its browser runs under automation (ADR 0009 strict
    /// mode). Set only by the host's own first frame.
    automation: bool,
    /// Any frame arrived; the host frame counts only as the very first one.
    got_frame: bool,
}

struct State {
    conns: HashMap<ConnId, Conn>,
    next_id: ConnId,
    pairing_pending: bool,
    /// Mirrors the app's lock state, set by the app on every change. Starts locked.
    locked: bool,
    last_prune_ms: i64,
    /// Settings > Autofill, answered by the `prefs` op (section 9), also while locked.
    prefs: ExtensionPreferences,
    /// The Agent Bridge, when it runs (ADR 0009). Without one `agent_fill` is a bad request.
    agent: Option<Arc<dyn AgentHandler>>,
    /// Refuse `open` v1 even while [`keylet_ext::V1_ACCEPTED`] (tests of the closed window).
    refuse_v1: bool,
    /// Paired extensions (base64url `E_s`) whose `open` v1 was refused since their last v2
    /// session: Settings > Browser asks the owner to update them (ADR 0013 Phase 5b). Memory only;
    /// an old extension retries, so the note comes back after a restart.
    update_needed: HashSet<String>,
}

struct Inner<V, U> {
    vault: Arc<V>,
    ui: Arc<U>,
    store: ExtStore,
    app_version: String,
    usage: Arc<UsageStore>,
    now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    state: Mutex<State>,
    /// Runs once inside `open`, after the keys are computed and before the session is installed:
    /// lets a test interleave `remove_paired` there (ADR 0013 Phase 5 review, S3).
    #[cfg(test)]
    open_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// The bridge protocol over a vault and the app's UI. Cheap to clone.
pub struct BridgeCore<V, U> {
    inner: Arc<Inner<V, U>>,
}

impl<V, U> Clone for BridgeCore<V, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

/// A failed request: the `err` string, and whether the shim must raise a `SecurityError`.
struct Fail {
    err: &'static str,
    security: bool,
}

impl Fail {
    const fn code(err: &'static str) -> Self {
        Self {
            err,
            security: false,
        }
    }
    const BAD: Self = Self::code("bad_request");
}

impl From<BridgeError> for Fail {
    fn from(e: BridgeError) -> Self {
        use BridgeError as E;
        match e {
            E::Locked => Self::code("locked"),
            E::NotFound => Self::code("not_found"),
            E::InvalidInput => Self::BAD,
            E::ReadOnly => Self::code("denied"),
            // The RP ID or origin check failed in core: the shim turns it into a SecurityError (section 7).
            E::PasskeyNotAllowed => Self {
                err: "bad_request",
                security: true,
            },
            E::PasskeyExcluded => Self::code("exists"),
            E::PasskeyUnsupported | E::PasskeyUserVerificationRequired => Self::BAD,
            E::PasskeyOccupied => Self::code("denied"),
            E::Other => Self::code("busy"),
        }
    }
}

type Req = Map<String, Value>;
type ReqResult = Result<Map<String, Value>, Fail>;

fn unix_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// `123 456`, zero-padded.
pub fn format_sas(sas: u32) -> String {
    let s = format!("{:06}", sas % 1_000_000);
    format!("{} {}", &s[..3], &s[3..])
}

/// A label for the list: at most 40 characters, no control characters.
fn clean_name(raw: Option<&str>) -> String {
    let kept: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let name = kept.trim();
    if name.is_empty() {
        "Browser".to_owned()
    } else {
        name.chars().take(40).collect()
    }
}

/// At most 120 characters, no control characters.
fn clean_title(raw: Option<&str>) -> String {
    raw.unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

fn bytes(v: Option<&Value>, count: usize) -> Option<Vec<u8>> {
    b64_decode(v?.as_str()?).filter(|d| d.len() == count)
}

fn str_of<'a>(req: &'a Req, key: &str) -> Result<&'a str, Fail> {
    req.get(key).and_then(Value::as_str).ok_or(Fail::BAD)
}

fn origin_of(req: &Req, key: &str) -> Result<ExtensionOrigin, Fail> {
    ExtensionOrigin::parse(str_of(req, key)?).ok_or(Fail::BAD)
}

fn binary(v: Option<&Value>) -> Result<Vec<u8>, Fail> {
    v.and_then(Value::as_str)
        .and_then(b64_decode)
        .ok_or(Fail::BAD)
}

fn binaries(v: Option<&Value>) -> Result<Vec<Vec<u8>>, Fail> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(list)) => list.iter().map(|s| binary(Some(s))).collect(),
        Some(_) => Err(Fail::BAD),
    }
}

fn row(s: &ItemSummary) -> Value {
    json!({"id": s.id, "title": s.title, "username": s.username, "has_totp": s.has_totp})
}

fn candidate_row(c: &PasskeyCandidate) -> Value {
    json!({
        "item_id": c.item_id, "credential_id": b64_encode(&c.credential_id),
        "title": c.title, "user_name": c.user_name,
    })
}

/// Resets `pairing_pending` however the pairing future ends.
struct PendingGuard<'a, V, U>(&'a Inner<V, U>);

impl<V, U> Drop for PendingGuard<'_, V, U> {
    fn drop(&mut self) {
        self.0.st().pairing_pending = false;
    }
}

impl<V, U> Inner<V, U> {
    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<V: BridgeVault, U: BridgeUi> BridgeCore<V, U> {
    pub fn new(vault: Arc<V>, ui: Arc<U>, store: ExtStore, app_version: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Inner {
                vault,
                ui,
                store,
                app_version: app_version.into(),
                usage: Arc::new(UsageStore::in_memory()),
                now_ms: Arc::new(unix_now_ms),
                state: Mutex::new(State {
                    conns: HashMap::new(),
                    next_id: 0,
                    pairing_pending: false,
                    locked: true,
                    last_prune_ms: i64::MIN / 2,
                    prefs: ExtensionPreferences::default(),
                    agent: None,
                    refuse_v1: false,
                    update_needed: HashSet::new(),
                }),
                #[cfg(test)]
                open_hook: Mutex::new(None),
            }),
        }
    }

    /// Where fills, copies and passkey sign-ins are counted. Call before sharing the core.
    #[must_use]
    pub fn with_usage(mut self, usage: Arc<UsageStore>) -> Self {
        if let Some(i) = Arc::get_mut(&mut self.inner) {
            i.usage = usage;
        }
        self
    }

    /// A clock in Unix milliseconds, for tests. Call before sharing the core.
    #[must_use]
    pub fn with_clock(mut self, now_ms: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        if let Some(i) = Arc::get_mut(&mut self.inner) {
            i.now_ms = Arc::new(now_ms);
        }
        self
    }

    /// See `Inner::open_hook`.
    #[cfg(test)]
    pub(crate) fn set_open_hook(&self, f: impl FnOnce() + Send + 'static) {
        *self.inner.open_hook.lock().unwrap() = Some(Box::new(f));
    }

    pub fn usage(&self) -> &Arc<UsageStore> {
        &self.inner.usage
    }

    fn now(&self) -> i64 {
        (self.inner.now_ms)()
    }

    // Transport side

    pub fn connect(&self, sink: Arc<dyn ConnSink>) -> ConnId {
        let mut st = self.inner.st();
        st.next_id += 1;
        let id = st.next_id;
        st.conns.insert(
            id,
            Conn {
                sink,
                stage: Stage::Fresh,
                ext_pub: None,
                owes_unlocked: false,
                site: None,
                automation: false,
                got_frame: false,
            },
        );
        id
    }

    /// Whether the browser behind connection `id` runs under automation, as its native-messaging
    /// host reported (ADR 0009 strict mode). False for an unknown connection.
    pub fn is_automated(&self, id: ConnId) -> bool {
        self.inner.st().conns.get(&id).is_some_and(|c| c.automation)
    }

    /// Plugs in the Agent Bridge (ADR 0009); `None` takes it out.
    pub fn set_agent_handler(&self, handler: Option<Arc<dyn AgentHandler>>) {
        self.inner.st().agent = handler;
    }

    /// The confirmed session whose latest `active_site` is exactly `origin`: focused first, then the
    /// most recently reported. `None` when no browser is on that origin.
    pub fn agent_target(&self, origin: &str) -> Option<AgentTarget> {
        let st = self.inner.st();
        let mut best: Option<(ConnId, (bool, i64, ConnId))> = None;
        for (id, c) in &st.conns {
            let Stage::Session {
                confirmed: true, ..
            } = c.stage
            else {
                continue;
            };
            let Some(s) = c.site.as_ref() else { continue };
            if s.origin.as_ref().map(ExtensionOrigin::string).as_deref() != Some(origin) {
                continue;
            }
            let key = (s.focused, s.reported_ms, *id);
            if best.as_ref().is_none_or(|(_, k)| key > *k) {
                best = Some((*id, key));
            }
        }
        let (id, _) = best?;
        Some(AgentTarget {
            connection: id,
            automated: st.conns.get(&id).is_some_and(|c| c.automation),
        })
    }

    /// Sends an agent fill to one browser (sealed `{"ev":"agent","call":"fill",...}`). The extension
    /// finds the tab on `origin`, checks the form, then asks for the secret with `agent_fill`. False
    /// when the session is gone or the app is locked.
    pub fn send_agent_fill(&self, conn: ConnId, call_id: &str, origin: &str, kind: &str) -> bool {
        let confirmed = matches!(
            self.inner.st().conns.get(&conn).map(|c| &c.stage),
            Some(Stage::Session {
                confirmed: true,
                ..
            })
        );
        if !confirmed || self.is_locked() {
            return false;
        }
        self.send_sealed(
            conn,
            &json!({"ev": "agent", "call": "fill", "call_id": call_id, "origin": origin, "kind": kind}),
        );
        true
    }

    /// The transport saw the connection end. Does not call `close` on the sink.
    pub fn disconnect(&self, id: ConnId) {
        self.inner.st().conns.remove(&id);
    }

    /// Closes every connection (the app is quitting or the server stopped).
    pub fn close_all(&self) {
        let conns: Vec<_> = self.inner.st().conns.drain().map(|(_, c)| c.sink).collect();
        for s in conns {
            s.close();
        }
    }

    pub fn paired_browsers(&self) -> Vec<PairedBrowser> {
        self.inner.store.paired()
    }

    /// Forgets a browser and closes its sessions.
    /// A refused `open` v1 says this paired extension is too old (ADR 0013 Phase 5b): Settings >
    /// Browser says "Update the Keylet extension in this browser." until it opens a v2 session.
    pub fn update_needed(&self, pub_key: &str) -> bool {
        self.inner.st().update_needed.contains(pub_key)
    }

    pub fn remove_paired(&self, pub_key: &str) {
        let _ = self.inner.store.remove(pub_key);
        self.inner.st().update_needed.remove(pub_key);
        let ids: Vec<_> = self
            .inner
            .st()
            .conns
            .iter()
            .filter(|(_, c)| c.ext_pub.as_deref() == Some(pub_key))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.drop_conn(id);
        }
    }

    /// The app locked or unlocked. A lock tells every session, then closes them all (section 3); an
    /// unlock tells the sessions that were opened while locked.
    pub fn lock_changed(&self, locked: bool) {
        {
            let mut st = self.inner.st();
            if st.locked == locked {
                return;
            }
            st.locked = locked;
        }
        let ids: Vec<_> = self.inner.st().conns.keys().copied().collect();
        for id in ids {
            let confirmed = match self.inner.st().conns.get(&id).map(|c| &c.stage) {
                Some(Stage::Session { confirmed, .. }) => *confirmed,
                _ => continue,
            };
            if locked {
                if confirmed {
                    self.send_sealed(id, &json!({"ev": "locked"}));
                }
                self.drop_conn(id);
            } else if confirmed {
                self.send_sealed(id, &json!({"ev": "unlocked"}));
            } else if let Some(c) = self.inner.st().conns.get_mut(&id) {
                c.owes_unlocked = true;
            }
        }
    }

    /// The app changed Settings > Autofill. Confirmed sessions get `{"ev":"prefs"}` and ask again.
    pub fn set_preferences(&self, new: ExtensionPreferences) {
        let ids: Vec<ConnId> = {
            let mut st = self.inner.st();
            if st.prefs == new {
                return;
            }
            st.prefs = new;
            st.conns
                .iter()
                .filter(|(_, c)| {
                    matches!(
                        c.stage,
                        Stage::Session {
                            confirmed: true,
                            ..
                        }
                    )
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for id in ids {
            self.send_sealed(id, &json!({"ev": "prefs"}));
        }
    }

    pub fn preferences(&self) -> ExtensionPreferences {
        self.inner.st().prefs.clone()
    }

    fn drop_conn(&self, id: ConnId) {
        let c = self.inner.st().conns.remove(&id);
        if let Some(c) = c {
            c.sink.close();
        }
    }

    // The site you're on (section 8)

    /// The site the Pocket should show now: among the connections whose latest report is `focused`
    /// or lost focus less than 2 s ago, the most recently reported one. `None` when that report has
    /// no http(s) origin (a private window, a browser page) or nothing qualifies.
    pub fn current_site(&self) -> Option<BrowserSite> {
        let t = self.now();
        let st = self.inner.st();
        let mut best: Option<(ConnId, &ActiveSite)> = None;
        for (id, c) in &st.conns {
            let Some(s) = c.site.as_ref() else { continue };
            if !(s.focused || t - s.reported_ms < FOCUS_GRACE_MS) {
                continue;
            }
            if let Some((bid, b)) = best
                && (b.reported_ms, bid) >= (s.reported_ms, *id)
            {
                continue;
            }
            best = Some((*id, s));
        }
        let (id, s) = best?;
        let origin = s.origin.clone()?;
        let pub_key = st.conns.get(&id).and_then(|c| c.ext_pub.clone());
        let name = pub_key
            .and_then(|p| {
                self.inner
                    .store
                    .paired()
                    .into_iter()
                    .find(|b| b.pub_key == p)
            })
            .map_or_else(|| "Browser".to_owned(), |b| b.name);
        Some(BrowserSite {
            connection_id: id,
            browser_name: name,
            origin,
            title: s.title.clone(),
        })
    }

    /// The Pocket's site section for `site`: exact host matches (core `matches_for_host` plus the
    /// section 4 scheme rule), then similar logins, each ordered by usage. Forgets usage of logins
    /// that no longer exist.
    pub fn site_sections(&self, site: &BrowserSite) -> VaultResult<SiteSections> {
        if self.is_locked() {
            return Err(BridgeError::Locked);
        }
        let exact: HashSet<String> = self
            .matches(&site.origin)?
            .into_iter()
            .map(|s| s.id)
            .collect();
        let now = self.now();
        let prune = {
            let mut st = self.inner.st();
            let due = now - st.last_prune_ms > 60_000;
            if due {
                st.last_prune_ms = now;
            }
            due
        };
        if prune {
            let ids = self.inner.vault.list()?.into_iter().map(|s| s.id).collect();
            self.inner.usage.prune(&ids);
        }
        let label = ranking::main_label(site.host()).unwrap_or_default();
        let candidates = self.inner.vault.site_candidates(site.host(), &label)?;
        Ok(ranking::sections(
            site.host(),
            &exact,
            &candidates,
            &self.inner.usage.all(),
            now,
        ))
    }

    /// Asks the browser behind `site` to fill `item_id` into its active tab (sealed `{"ev":"fill"}`).
    /// The extension fills only if that tab's origin still equals `site.origin`, through the normal
    /// `fill` op. False when the connection is gone or the app is locked.
    pub fn request_fill(&self, item_id: &str, site: &BrowserSite) -> bool {
        if self.is_locked() || !self.inner.st().conns.contains_key(&site.connection_id) {
            return false;
        }
        self.send_sealed(
            site.connection_id,
            &json!({"ev": "fill", "item_id": item_id, "origin": site.origin.string()}),
        );
        true
    }

    // Frames

    /// One frame from connection `id`. Frames of one connection must be delivered in order, one at
    /// a time.
    pub async fn receive(&self, id: ConnId, frame: &[u8]) {
        enum Kind {
            Fresh,
            Session,
            Other,
        }
        let (kind, first) = {
            let mut st = self.inner.st();
            let Some(c) = st.conns.get_mut(&id) else {
                return;
            };
            let first = !std::mem::replace(&mut c.got_frame, true);
            let kind = match c.stage {
                Stage::Fresh => Kind::Fresh,
                Stage::Session { .. } => Kind::Session,
                Stage::Pairing => Kind::Other,
            };
            (kind, first)
        };
        let Some(Value::Object(obj)) = serde_json::from_slice::<Value>(frame).ok() else {
            return self.drop_conn(id);
        };
        let Some(t) = obj.get("t").and_then(Value::as_str) else {
            return self.drop_conn(id);
        };
        match (kind, t) {
            // The native-messaging host's own report, sent before anything from the browser. The
            // host drops a `host` message coming from the extension, so a second one is a fault.
            (Kind::Fresh, "host") if first && obj.get("v").and_then(Value::as_i64) == Some(1) => {
                let automated = obj.get("automation").and_then(Value::as_bool) == Some(true);
                if let Some(c) = self.inner.st().conns.get_mut(&id) {
                    c.automation = automated;
                }
            }
            (Kind::Fresh, "pair1") => self.pair(id, &obj).await,
            (Kind::Fresh, "open") => self.open(id, &obj),
            (Kind::Session, "m") => self.sealed_frame(id, &obj),
            _ => self.drop_conn(id),
        }
    }

    // Pairing (section 2)

    async fn pair(&self, id: ConnId, m: &Req) {
        let (Some(1), Some(ext_pub), Some(n_e)) = (
            m.get("v").and_then(Value::as_i64),
            bytes(m.get("ext_pk"), 32),
            bytes(m.get("n_e"), 16),
        ) else {
            return self.drop_conn(id);
        };
        let (Ok(ext_pub), Ok(n_e)) = (<[u8; 32]>::try_from(ext_pub), <[u8; 16]>::try_from(n_e))
        else {
            return self.drop_conn(id);
        };
        let name = clean_name(m.get("name").and_then(Value::as_str));
        let mut n_a = [0u8; 16];
        let derived = (|| {
            getrandom::fill(&mut n_a).ok()?;
            let secret = self.inner.store.app_secret().ok()?;
            let key = StaticKey::from_bytes(&secret);
            let sas = pair_sas(&key, &ext_pub, &n_e, &n_a).ok()?;
            Some((key.public(), sas))
        })();
        let Some((app_pub, sas)) = derived else {
            return self.drop_conn(id);
        };
        {
            let mut st = self.inner.st();
            if st.pairing_pending {
                drop(st);
                self.send(id, &json!({"t": "busy"}));
                return self.drop_conn(id);
            }
            st.pairing_pending = true;
            if let Some(c) = st.conns.get_mut(&id) {
                c.stage = Stage::Pairing;
            }
        }
        let guard = PendingGuard(&self.inner);
        self.send(
            id,
            &json!({"t": "pair2", "app_pk": b64_encode(&app_pub), "n_a": b64_encode(&n_a)}),
        );
        let allowed = self
            .inner
            .ui
            .confirm_pairing(name.clone(), format_sas(sas))
            .await;
        drop(guard);
        // The connection went away while the dialog was up: nothing to answer, nothing stored.
        if !self.inner.st().conns.contains_key(&id) {
            return;
        }
        let ok = allowed && self.inner.store.add(&ext_pub, &name, self.now()).is_ok();
        if let Some(c) = self.inner.st().conns.get_mut(&id) {
            c.stage = Stage::Fresh;
        }
        self.send(id, &json!({"t": "pair3", "ok": ok}));
    }

    // Handshake (section 3)

    /// Ends the `open` v1 window on this bridge now, as the release after Phase 5 will
    /// everywhere (ADR 0013 section 4.2). For tests; the shipped policy is
    /// [`keylet_ext::version_accepted`].
    pub fn refuse_v1(&self) {
        self.inner.st().refuse_v1 = true;
    }

    /// `open` v1 (classical, for one release cycle) or v2 (X25519 + ML-KEM-768, ADR 0013
    /// section 4.2). The version is the extension's alone: the app answers in the version
    /// asked or closes, and a v1 `open` carrying `kem_pk` (or a v2 one without it) is malformed.
    fn open(&self, id: ConnId, m: &Req) {
        let (Some(v), Some(ext_pub), Some(eph), Some(n)) = (
            m.get("v").and_then(Value::as_i64),
            bytes(m.get("ext_pk"), 32),
            bytes(m.get("eph"), 32),
            bytes(m.get("n"), 16),
        ) else {
            return self.drop_conn(id);
        };
        if v != 1 && v != 2 {
            return self.drop_conn(id);
        }
        let kem_pk = match (v, m.get("kem_pk")) {
            (1, None) => None,
            (2, Some(k)) => match bytes(Some(k), KEM_PK_LEN) {
                Some(k) => Some(k),
                None => return self.drop_conn(id),
            },
            _ => return self.drop_conn(id),
        };
        let (Ok(ext_pub), Ok(eph), Ok(n)) = (
            <[u8; 32]>::try_from(ext_pub),
            <[u8; 32]>::try_from(eph),
            <[u8; 16]>::try_from(n),
        ) else {
            return self.drop_conn(id);
        };
        let refuse_v1 = self.inner.st().refuse_v1;
        let pairing = self.inner.store.find(&ext_pub);
        let pinned = pairing.as_ref().is_some_and(|p| p.v2);
        if !open_accepted(v, pinned) || (v == 1 && refuse_v1) {
            // A paired extension still speaking v1 is out of date: say so in Settings. The note
            // is all an unauthenticated peer can cause; it never touches the pin.
            if let Some(p) = pairing {
                self.inner.st().update_needed.insert(p.pub_key);
            }
            return self.drop_conn(id);
        }
        if pairing.is_none() {
            self.send(id, &json!({"t": "unpaired"}));
            return self.drop_conn(id);
        }
        let opened = self.inner.store.app_secret().ok().and_then(|secret| {
            let app = StaticKey::from_bytes(&secret);
            match &kem_pk {
                Some(kem_pk) => {
                    let o = Responder::open_v2(&app, &ext_pub, &eph, &n, kem_pk).ok()?;
                    let msg = json!({"t": "open2", "eph": b64_encode(&o.app_eph),
                        "kem_ct": b64_encode(&o.kem_ct), "conf": b64_encode(&o.conf)});
                    Some((o.session, msg))
                }
                None => {
                    let (session, app_eph, conf) =
                        Responder::open(&app, &ext_pub, &eph, &n).ok()?;
                    let msg = json!({"t": "open2", "eph": b64_encode(&app_eph),
                        "conf": b64_encode(&conf)});
                    Some((session, msg))
                }
            }
        });
        let Some((session, msg)) = opened else {
            return self.drop_conn(id);
        };
        #[cfg(test)]
        if let Some(hook) = self.inner.open_hook.lock().unwrap().take() {
            hook();
        }
        // Stage and reply go out under one lock so nothing can interleave. The pairing is looked
        // up again under that lock: `remove_paired` writes the list first and only then takes this
        // lock to close every connection with this `ext_pub`. A removal written since the lookup
        // above is seen here; one written later finds this connection already installed (ADR 0013
        // Phase 5 review, S3).
        let mut st = self.inner.st();
        if !self.inner.store.is_paired(&ext_pub) {
            drop(st);
            self.send(id, &json!({"t": "unpaired"}));
            return self.drop_conn(id);
        }
        let Some(c) = st.conns.get_mut(&id) else {
            return;
        };
        c.stage = Stage::Session {
            session,
            confirmed: false,
            v2: kem_pk.is_some(),
        };
        c.ext_pub = Some(b64_encode(&ext_pub));
        if let Ok(data) = serde_json::to_vec(&msg) {
            c.sink.send(data);
        }
    }

    fn sealed_frame(&self, id: ConnId, m: &Req) {
        let opened: Option<Req> = (|| {
            let d = m.get("d").and_then(Value::as_str).and_then(b64_decode)?;
            let mut st = self.inner.st();
            let Stage::Session { session, .. } = &mut st.conns.get_mut(&id)?.stage else {
                return None;
            };
            let plain = Zeroizing::new(session.open(&d).ok()?);
            match serde_json::from_slice::<Value>(&plain).ok()? {
                Value::Object(o) => Some(o),
                _ => None,
            }
        })();
        let Some(req) = opened else {
            return self.drop_conn(id);
        };
        // The first valid frame proves the extension holds its static key (section 3).
        let (owed, newly_v2) = {
            let mut st = self.inner.st();
            let Some(c) = st.conns.get_mut(&id) else {
                return;
            };
            let mut newly_v2 = None;
            if let Stage::Session { confirmed, v2, .. } = &mut c.stage {
                if !*confirmed && *v2 {
                    newly_v2 = c.ext_pub.clone();
                }
                *confirmed = true;
            }
            (std::mem::take(&mut c.owes_unlocked), newly_v2)
        };
        // A confirmed v2 session pins its pairing to v2 and clears the update note (ADR 0013
        // Phase 5b). Only here: after `conf` and a frame sealed under the v2 keys.
        if let Some(pub_key) = newly_v2 {
            self.inner.st().update_needed.remove(&pub_key);
            if let Some(raw) = b64_decode(&pub_key) {
                let _ = self.inner.store.pin_v2(&raw);
            }
        }
        let response = self.handle(&req, id);
        self.send_sealed(id, &response);
        let locked = self.inner.st().locked;
        if owed && !locked {
            self.send_sealed(id, &json!({"ev": "unlocked"}));
        }
    }

    fn send(&self, id: ConnId, obj: &Value) {
        let st = self.inner.st();
        if let (Some(c), Ok(data)) = (st.conns.get(&id), serde_json::to_vec(obj)) {
            c.sink.send(data);
        }
    }

    /// Seals and sends under one lock, so counters and wire order agree.
    fn send_sealed(&self, id: ConnId, obj: &Value) {
        let mut st = self.inner.st();
        let Some(c) = st.conns.get_mut(&id) else {
            return;
        };
        let Stage::Session { session, .. } = &mut c.stage else {
            return;
        };
        let Ok(plain) = serde_json::to_vec(obj).map(Zeroizing::new) else {
            return;
        };
        let Ok(ct) = session.seal(&plain) else { return };
        if let Ok(data) = serde_json::to_vec(&json!({"t": "m", "d": b64_encode(&ct)})) {
            c.sink.send(data);
        }
    }

    // Requests (section 4)

    fn fail(id: &Value, f: &Fail) -> Value {
        let mut r = json!({"id": id, "ok": false, "err": f.err});
        if f.security {
            r["security"] = Value::Bool(true);
        }
        r
    }

    fn handle(&self, req: &Req, conn: ConnId) -> Value {
        let id_num = req.get("id").and_then(Value::as_i64);
        let id = id_num.map_or(Value::Null, Value::from);
        let (Some(_), Some(op)) = (id_num, req.get("op").and_then(Value::as_str)) else {
            return Self::fail(&id, &Fail::BAD);
        };
        if op == "status" {
            return json!({
                "id": id, "ok": true, "locked": self.is_locked(),
                "app_version": self.inner.app_version,
            });
        }
        // Preferences aren't secrets and the extension must honour them while the vault is locked (no icon
        // on a blocked site), so this op works locked, like `status`.
        if op == "prefs" {
            let p = self.preferences();
            return json!({
                "id": id, "ok": true, "blocked": p.blocked_sites, "show_list": p.show_list_on_focus,
            });
        }
        if op == "unlock" {
            if self.is_locked() {
                self.inner.ui.show_unlock();
            }
            return json!({"id": id, "ok": true});
        }
        if self.is_locked() {
            return Self::fail(&id, &Fail::code("locked"));
        }
        match self.run(op, req, conn) {
            Ok(mut out) => {
                out.insert("id".into(), id);
                out.insert("ok".into(), Value::Bool(true));
                Value::Object(out)
            }
            Err(f) => Self::fail(&id, &f),
        }
    }

    fn is_locked(&self) -> bool {
        self.inner.st().locked || !self.inner.vault.is_unlocked()
    }

    /// Core host matches, narrowed for `http:` origins (ADR 0006 section 4): only items with a stored
    /// URL that is explicitly `http://` and has exactly this host. Scheme-less stored URLs count as https.
    fn matches(&self, o: &ExtensionOrigin) -> VaultResult<Vec<ItemSummary>> {
        let all = self.inner.vault.matches_for_host(&o.host)?;
        if o.scheme != "http" {
            return Ok(all);
        }
        let mut out = Vec::new();
        for item in all {
            let login = self.inner.vault.get(&item.id)?;
            if login.urls.iter().any(|u| is_http_url(u, &o.host)) {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn has_totp(&self, id: &str) -> bool {
        matches!(self.inner.vault.totp(id, self.now_secs()), Ok(Some(_)))
    }

    fn now_secs(&self) -> u64 {
        u64::try_from(self.now() / 1000).unwrap_or(0)
    }

    fn run(&self, op: &str, req: &Req, conn: ConnId) -> ReqResult {
        let vault = &self.inner.vault;
        let mut out = Map::new();
        match op {
            "matches" => {
                let o = origin_of(req, "origin")?;
                let items: Vec<Value> = self.matches(&o)?.iter().map(row).collect();
                out.insert("items".into(), items.into());
            }
            "list" => {
                let offset = match req.get("cursor") {
                    None => 0,
                    Some(c) => {
                        let n: i64 = c.as_str().and_then(|s| s.parse().ok()).ok_or(Fail::BAD)?;
                        usize::try_from(n).map_err(|_| Fail::BAD)?
                    }
                };
                let query = req
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let all: Vec<ItemSummary> = if query.is_empty() {
                    vault.list()?
                } else {
                    vault.search(query)?
                }
                .into_iter()
                .filter(|s| !s.trashed)
                .collect();
                let end = all.len().min(offset.saturating_add(PAGE_SIZE));
                let page = if offset < end { &all[offset..end] } else { &[] };
                let items: Vec<Value> = page
                    .iter()
                    .map(|s| json!({"id": s.id, "title": s.title}))
                    .collect();
                out.insert("items".into(), items.into());
                if end < all.len() {
                    out.insert("next".into(), end.to_string().into());
                }
            }
            "item" => {
                let r = vault.get(str_of(req, "item_id")?)?;
                // The response's own `id` is the request id, so the login's id goes in `item_id`.
                out.insert("item_id".into(), r.id.clone().into());
                out.insert("title".into(), r.title.clone().into());
                out.insert("username".into(), r.username.clone().into());
                out.insert("urls".into(), json!(r.urls));
                out.insert("has_totp".into(), self.has_totp(&r.id).into());
                out.insert("has_passkey".into(), r.has_passkey.into());
            }
            "fill" => {
                let o = origin_of(req, "origin")?;
                let frame = origin_of(req, "frame_origin")?;
                // The top page, or a frame on the same site (e.g. Apple's sign-in frame on
                // idmsa.apple.com inside account.apple.com): same scheme and registrable domain.
                if !(frame == o || o.is_same_site(&frame)) {
                    return Err(Fail::code("denied"));
                }
                let force = req.get("force").and_then(Value::as_bool).unwrap_or(false);
                if force && (!o.is_secure() || frame != o) {
                    return Err(Fail::code("denied"));
                }
                let id = str_of(req, "item_id")?;
                if !force && !self.matches(&frame)?.iter().any(|s| s.id == id) {
                    return Err(Fail::code("no_match"));
                }
                let r = vault.get(id)?;
                out.insert("username".into(), r.username.clone().into());
                out.insert("password".into(), r.password.as_str().into());
                if let Some(t) = vault.totp(id, self.now_secs())? {
                    out.insert("totp".into(), t.code.into());
                }
                self.inner.usage.record(id, self.now());
            }
            "copy" => {
                let id = str_of(req, "item_id")?;
                let field = match str_of(req, "field")? {
                    "username" => CopyField::Username,
                    "password" => CopyField::Password,
                    "totp" => CopyField::Totp,
                    _ => return Err(Fail::BAD),
                };
                let r = vault.get(id)?;
                let value = match field {
                    CopyField::Username => Zeroizing::new(r.username.clone()),
                    CopyField::Password => r.password.clone(),
                    CopyField::Totp => Zeroizing::new(
                        vault
                            .totp(id, self.now_secs())?
                            .ok_or(Fail::code("not_found"))?
                            .code,
                    ),
                };
                if value.is_empty() {
                    return Err(Fail::code("not_found"));
                }
                self.inner.ui.copy(field, value);
                self.inner.usage.record(id, self.now());
            }
            "totp" => {
                let t = vault
                    .totp(str_of(req, "item_id")?, self.now_secs())?
                    .ok_or(Fail::code("not_found"))?;
                out.insert("code".into(), t.code.into());
                out.insert("period".into(), t.period.into());
                out.insert("remaining".into(), t.seconds_remaining.into());
            }
            "generate" => {
                out.insert(
                    "password".into(),
                    vault.generate_password()?.as_str().into(),
                );
            }
            "save_check" => {
                let o = origin_of(req, "origin")?;
                let username = str_of(req, "username")?;
                let password = str_of(req, "password")?;
                let same: Vec<_> = self
                    .matches(&o)?
                    .into_iter()
                    .filter(|s| s.username == username)
                    .collect();
                if same.is_empty() {
                    out.insert("state".into(), "new".into());
                } else {
                    let mut found = None;
                    for s in &same {
                        if vault.get(&s.id)?.password.as_str() == password {
                            found = Some(s.id.clone());
                            break;
                        }
                    }
                    match found {
                        Some(id) => {
                            out.insert("state".into(), "same".into());
                            out.insert("item_id".into(), id.into());
                        }
                        None => {
                            out.insert("state".into(), "changed".into());
                            out.insert("item_id".into(), same[0].id.clone().into());
                        }
                    }
                }
            }
            "save_commit" => {
                let o = origin_of(req, "origin")?;
                let username = str_of(req, "username")?;
                let password = str_of(req, "password")?;
                if password.is_empty() {
                    return Err(Fail::BAD);
                }
                if let Some(id) = req.get("item_id").and_then(Value::as_str) {
                    if !self.matches(&o)?.iter().any(|s| s.id == id) {
                        return Err(Fail::code("no_match"));
                    }
                    let r = vault.get(id)?;
                    vault.update(
                        id,
                        LoginInput {
                            title: r.title,
                            username: r.username,
                            password: Zeroizing::new(password.to_owned()),
                            urls: r.urls,
                            notes: r.notes,
                            totp: r.totp,
                            favorite: r.favorite,
                        },
                    )?;
                    out.insert("item_id".into(), id.into());
                } else {
                    if req.contains_key("item_id") {
                        return Err(Fail::BAD);
                    }
                    let title = o.host.strip_prefix("www.").unwrap_or(&o.host).to_owned();
                    let id = vault.add(LoginInput {
                        title,
                        username: username.to_owned(),
                        password: Zeroizing::new(password.to_owned()),
                        urls: vec![o.string()],
                        notes: String::new(),
                        totp: None,
                        favorite: false,
                    })?;
                    out.insert("item_id".into(), id.into());
                }
            }
            "active_site" => {
                // An origin that is missing, null or not http(s) means "no site" (section 8).
                let origin = req
                    .get("origin")
                    .and_then(Value::as_str)
                    .and_then(ExtensionOrigin::parse);
                let site = ActiveSite {
                    origin,
                    focused: req.get("focused").and_then(Value::as_bool).unwrap_or(false),
                    title: clean_title(req.get("title").and_then(Value::as_str)),
                    reported_ms: self.now(),
                };
                if let Some(c) = self.inner.st().conns.get_mut(&conn) {
                    c.site = Some(site);
                }
                self.inner.ui.active_site_changed();
            }
            // The Agent Bridge (ADR 0009): the secret for one routed agent call, only the granted
            // fields. The handler checks that this call went to this connection and that `origin`
            // is the granted one.
            "agent_fill" => {
                let handler = self.inner.st().agent.clone().ok_or(Fail::BAD)?;
                let call_id = str_of(req, "call_id")?;
                let origin = str_of(req, "origin")?;
                let tab = req.get("tab_id").and_then(Value::as_i64).ok_or(Fail::BAD)?;
                // Every submit target of the page's form. Required, so a build that doesn't report
                // them can't skip the same-site check: the app decides it with the public suffix
                // list (ADR 0012 review S5).
                let actions: Vec<String> = req
                    .get("actions")
                    .and_then(Value::as_array)
                    .ok_or(Fail::BAD)?
                    .iter()
                    .map(|a| a.as_str().map(str::to_owned).ok_or(Fail::BAD))
                    .collect::<Result<_, _>>()?;
                match handler.release(conn, call_id, origin, &actions, tab) {
                    AgentRelease::Secret {
                        username,
                        password,
                        totp,
                    } => {
                        out.insert("username".into(), username.as_str().into());
                        out.insert("password".into(), password.as_str().into());
                        out.insert("totp".into(), totp.as_str().into());
                    }
                    AgentRelease::Refused(code) => {
                        // Letters, digits and `_` only: the code reaches the extension verbatim.
                        let code: &'static str = match code.as_str() {
                            "not_found" => "not_found",
                            "locked" => "locked",
                            "form_refused" => "form_refused",
                            _ => "denied",
                        };
                        return Err(Fail::code(code));
                    }
                }
            }
            "agent_result" => {
                let handler = self.inner.st().agent.clone().ok_or(Fail::BAD)?;
                let call_id = str_of(req, "call_id")?;
                let filled = req
                    .get("filled")
                    .and_then(Value::as_bool)
                    .ok_or(Fail::BAD)?;
                let reason = req.get("reason").and_then(Value::as_str).unwrap_or("");
                handler.result(conn, call_id, filled, reason);
            }
            "passkey_candidates" => {
                let caller = Self::passkey_caller(req)?;
                let rp = str_of(req, "rp_id")?;
                let allow = binaries(req.get("allow_credentials"))?;
                let found = vault.passkey_candidates(&caller, rp, &allow)?;
                let items: Vec<Value> = found.iter().map(candidate_row).collect();
                out.insert("items".into(), items.into());
            }
            "passkey_get" => {
                let caller = Self::passkey_caller(req)?;
                let rp = str_of(req, "rp_id")?;
                let item = str_of(req, "item_id")?;
                let hash = binary(req.get("client_data_hash"))?;
                // The RP check runs inside the candidates call too, so a bad origin fails before anything else.
                if !vault
                    .passkey_candidates(&caller, rp, &[])?
                    .iter()
                    .any(|c| c.item_id == item)
                {
                    return Err(Fail::code("no_match"));
                }
                let uv = req
                    .get("uv_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let a = vault.passkey_assert(&caller, rp, item, &hash, true, uv)?;
                self.inner.usage.record(item, self.now());
                out.insert("credential_id".into(), b64_encode(&a.credential_id).into());
                out.insert(
                    "authenticator_data".into(),
                    b64_encode(&a.authenticator_data).into(),
                );
                out.insert("signature".into(), b64_encode(&a.signature).into());
                out.insert("user_handle".into(), b64_encode(&a.user_handle).into());
            }
            "passkey_create" => {
                let caller = Self::passkey_caller(req)?;
                let (Some(rp), Some(user), Some(algs)) = (
                    req.get("rp").and_then(Value::as_object),
                    req.get("user").and_then(Value::as_object),
                    req.get("algorithms").and_then(Value::as_array),
                ) else {
                    return Err(Fail::BAD);
                };
                let algorithms: Vec<i64> = algs
                    .iter()
                    .map(|v| v.as_i64().ok_or(Fail::BAD))
                    .collect::<Result<_, _>>()?;
                let rp_id = str_of(rp, "id")?.to_owned();
                let input = PasskeyCreateInput {
                    rp_name: rp
                        .get("name")
                        .and_then(Value::as_str)
                        .map_or_else(|| rp_id.clone(), str::to_owned),
                    rp_id,
                    user_handle: binary(user.get("id"))?,
                    user_name: str_of(user, "name")?.to_owned(),
                    user_display_name: user
                        .get("display_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    algorithms,
                    client_data_hash: binary(req.get("client_data_hash"))?,
                    user_verified: true,
                    user_verification_required: req
                        .get("uv_required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    exclude_credentials: binaries(req.get("exclude_credentials"))?,
                };
                let r = vault.passkey_register(&caller, input)?;
                out.insert("item_id".into(), r.item_id.into());
                out.insert("credential_id".into(), b64_encode(&r.credential_id).into());
                out.insert(
                    "authenticator_data".into(),
                    b64_encode(&r.authenticator_data).into(),
                );
                out.insert(
                    "attestation_object".into(),
                    b64_encode(&r.attestation_object).into(),
                );
                out.insert(
                    "public_key_spki_der".into(),
                    b64_encode(&r.public_key_spki_der).into(),
                );
                out.insert("algorithm".into(), r.algorithm.into());
            }
            _ => return Err(Fail::BAD),
        }
        Ok(out)
    }

    /// The web caller for core: `origin` from the extension's sender, `top_origin` when it was sent.
    /// Both must be http(s). Cross-origin use is never allowed, and core makes that call.
    fn passkey_caller(req: &Req) -> Result<PasskeyCaller, Fail> {
        let o = origin_of(req, "origin")?;
        let top = match req.get("top_origin") {
            None | Some(Value::Null) => None,
            Some(_) => Some(origin_of(req, "top_origin")?.string()),
        };
        Ok(PasskeyCaller {
            origin: o.string(),
            top_origin: top,
        })
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn sas_format() {
        assert_eq!(format_sas(123_456), "123 456");
        assert_eq!(format_sas(42), "000 042");
        assert_eq!(format_sas(0), "000 000");
    }

    #[test]
    fn names_and_titles() {
        assert_eq!(clean_name(Some("Yab\u{7}\n")), "Yab");
        assert_eq!(clean_name(Some("  ")), "Browser");
        assert_eq!(clean_name(None), "Browser");
        assert_eq!(clean_name(Some(&"x".repeat(60))).len(), 40);
        assert_eq!(clean_title(Some(&"é".repeat(300))).chars().count(), 120);
    }
}
