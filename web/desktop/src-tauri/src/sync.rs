//! The sync driver (ports `KeyletKit` `VaultService.sync`, `HTTPTransport`, `SyncSettings`).
//!
//! The core is sans-IO: `KeyletVault::begin_sync` hands out `HttpRequestRecord`s and takes the
//! answers. This module is the IO half. Rounds run on a worker thread, never on the UI thread, and
//! are event-driven: after an edit ([`Driver::kick`]), after an unlock, and on a 5-minute timer
//! that does nothing while the vault is locked. Requests and responses are never logged: they carry
//! proof-of-work tokens and encrypted vault segments.

use crate::error::ApiError;
use keylet_ffi::{
    HttpHeader, HttpRequestRecord, HttpResponseRecord, KeyletVault, SyncReportRecord,
};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ROUND_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Edits made within this window share one round.
pub const DEBOUNCE: Duration = Duration::from_secs(2);
/// A round that needs more requests than this is stuck.
const MAX_REQUESTS: usize = 10_000;

pub const REJECTION: &str = "Use https, or http only for a server on your own network.";

// ------------------------------------------------------------------ the server address

/// `https` anywhere; `http` only for a server on the user's own network: `localhost`, `*.local`,
/// loopback, private and link-local addresses. No user, password, query or fragment.
pub fn parse_server(text: &str) -> Result<reqwest::Url, ApiError> {
    use reqwest::Url;
    let bad = || ApiError::bad_request(REJECTION);
    let url = Url::parse(text.trim()).map_err(|_| bad())?;
    let ok_shape = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let local = match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            d == "localhost" || d.ends_with(".local")
        }
        Some(url::Host::Ipv4(a)) => local_v4(a),
        Some(url::Host::Ipv6(a)) => local_v6(a),
        None => return Err(bad()),
    };
    if ok_shape && (url.scheme() == "https" || local) {
        Ok(url)
    } else {
        Err(bad())
    }
}

fn local_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    matches!(
        (o[0], o[1]),
        (127 | 10, _) | (192, 168) | (169, 254) | (172, 16..=31)
    )
}

fn local_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_loopback() || s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfe80
}

/// The saved server address (`sync.json` next to the settings). Nothing invalid is stored.
pub fn load_server(file: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let s = v.get("server")?.as_str()?;
    parse_server(s).ok().map(|u| u.to_string())
}

pub fn save_server(file: &Path, server: Option<&str>) -> Result<(), ApiError> {
    match server {
        None => {
            let _ = std::fs::remove_file(file);
            Ok(())
        }
        Some(s) => {
            if let Some(d) = file.parent() {
                std::fs::create_dir_all(d)?;
            }
            let json = serde_json::to_vec(&serde_json::json!({ "server": s }))
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let tmp = file.with_extension("json.tmp");
            std::fs::write(&tmp, json)?;
            std::fs::rename(&tmp, file)?;
            Ok(())
        }
    }
}

// ------------------------------------------------------------------ transport

/// Carries the core's requests over the network. Implementations never log headers or bodies.
pub trait Transport: Send + Sync {
    /// `Err` is any failure to get an HTTP answer (the core treats a non-2xx status itself).
    fn send(&self, request: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError>;
}

fn network_error() -> ApiError {
    ApiError::new("network", "Couldn't reach the sync server.")
}

/// The TLS provider of every HTTPS client in the desktop app (ADR 0013 section 4.5): aws-lc-rs,
/// offering the hybrid X25519MLKEM768 first and keeping the classical groups for self-hosted
/// proxies that don't speak it yet. Payloads are end-to-end encrypted anyway; this protects the
/// metadata (mailbox ids, bearer tokens) against record-now-decrypt-later.
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    rustls::crypto::CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Installs [`tls_provider`] as the process default (reqwest picks it up). Idempotent.
pub fn install_tls_provider() {
    let _ = tls_provider().install_default();
}

/// reqwest over rustls: TLS 1.3 only (TLS 1.2 has no hybrid group, so a 1.2-only server would be
/// silently classical), no cookies, no cache, 30 s timeout, redirects are never followed (a 3xx
/// reaches the core as that status).
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, ApiError> {
        // Idempotent: also covers tests and any caller that skips `run`.
        install_tls_provider();
        let client = reqwest::blocking::Client::builder()
            .tls_version_min(reqwest::tls::Version::TLS_1_3)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| ApiError::internal("The network client could not start."))?;
        Ok(Self { client })
    }
}

impl Transport for ReqwestTransport {
    fn send(&self, q: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError> {
        let method = match q.method.as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            _ => return Err(ApiError::internal("Unexpected request method.")),
        };
        let mut req = self.client.request(method, &q.url);
        for h in &q.headers {
            req = req.header(&h.name, &h.value);
        }
        if !q.body.is_empty() {
            req = req.body(q.body.clone());
        }
        let resp = req.send().map_err(|_| network_error())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                Some(HttpHeader {
                    name: k.as_str().to_ascii_lowercase(),
                    value: v.to_str().ok()?.to_owned(),
                })
            })
            .collect();
        let body = resp.bytes().map_err(|_| network_error())?.to_vec();
        Ok(HttpResponseRecord {
            status,
            headers,
            body,
        })
    }
}

// ------------------------------------------------------------------ one round

/// Runs one sync round to its end. `still_current` is false once the vault was locked, unlocked
/// again or replaced meanwhile: the round then ends quietly with `Ok(None)`.
pub fn run_round(
    vault: &Arc<KeyletVault>,
    server: &str,
    transport: &dyn Transport,
    still_current: &dyn Fn() -> bool,
) -> Result<Option<SyncReportRecord>, ApiError> {
    if !vault.is_unlocked() {
        return Err(ApiError::locked());
    }
    let session = Arc::clone(vault).begin_sync(server.to_owned())?;
    for _ in 0..MAX_REQUESTS {
        let Some(request) = session.next_request()? else {
            return Ok(Some(session.report()));
        };
        let response = transport.send(&request)?;
        if !still_current() {
            return Ok(None);
        }
        if !vault.is_unlocked() {
            return Err(ApiError::locked());
        }
        session.handle_response(response)?;
    }
    Err(ApiError::new("sync_failed", "The sync did not finish."))
}

// ------------------------------------------------------------------ status

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    /// A server address is set.
    pub configured: bool,
    pub server: Option<String>,
    pub syncing: bool,
    /// Unix ms of the last round that finished.
    pub last_synced_at: Option<i64>,
    /// Why the last round failed (a short message, never a secret). `None` after a good round.
    pub last_error: Option<String>,
    pub records_received: u32,
    pub segments_uploaded: u32,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ------------------------------------------------------------------ driver

/// What the driver needs from the app.
pub trait SyncHost: Send + Sync {
    /// The vault, if one is open. The driver only syncs it while it is unlocked.
    fn vault(&self) -> Option<Arc<KeyletVault>>;
    /// The configured server address.
    fn server(&self) -> Option<String>;
    /// Called whenever the status changes (the app emits `sync-status`).
    fn publish(&self, status: &SyncStatus);
    /// Called after a round received records, so the UI can reload its lists.
    fn changed(&self);
    /// Called after every round that ran, with its report when it finished. The core may have
    /// locked this device (another device's "Lock all") or erased it (a remote wipe) in the round
    /// (ADR 0008); the app then shows it.
    fn round_ended(&self, _report: Option<&SyncReportRecord>) {}
}

enum Msg {
    Kick,
    Stop,
}

pub struct Driver {
    host: Arc<dyn SyncHost>,
    transport: Arc<dyn Transport>,
    status: Mutex<SyncStatus>,
    /// Only one round at a time.
    round: Mutex<()>,
    /// Bumped on lock and unlock; a round that sees a change ends quietly.
    generation: AtomicU64,
    tx: Mutex<Option<Sender<Msg>>>,
}

impl Driver {
    pub fn new(host: Arc<dyn SyncHost>, transport: Arc<dyn Transport>) -> Arc<Self> {
        Arc::new(Self {
            host,
            transport,
            status: Mutex::new(SyncStatus::default()),
            round: Mutex::new(()),
            generation: AtomicU64::new(0),
            tx: Mutex::new(None),
        })
    }

    /// Starts the worker: a round on every kick (after `debounce`) and every `interval`.
    pub fn start(self: &Arc<Self>, interval: Duration, debounce: Duration) {
        let (tx, rx) = mpsc::channel::<Msg>();
        *self.tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            loop {
                match rx.recv_timeout(interval) {
                    Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                    Ok(Msg::Kick) => {
                        // More edits right behind this one share the round.
                        loop {
                            match rx.recv_timeout(debounce) {
                                Ok(Msg::Kick) => {}
                                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                                Err(RecvTimeoutError::Timeout) => break,
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                }
                me.run_now();
            }
        });
    }

    pub fn stop(&self) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(Msg::Stop);
        }
    }

    /// Asks for a round soon (after an edit, on unlock).
    pub fn kick(&self) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(Msg::Kick);
        }
    }

    /// The vault was locked, unlocked or replaced: a round in flight ends quietly.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn status(&self) -> SyncStatus {
        let mut s = self
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let server = self.host.server();
        s.configured = server.is_some();
        s.server = server;
        s
    }

    fn update(&self, f: impl FnOnce(&mut SyncStatus)) {
        let snapshot = {
            let mut g = self.status.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut g);
            drop(g);
            self.status()
        };
        self.host.publish(&snapshot);
    }

    /// One round now, on the calling thread (waits for a round already running). Returns the new
    /// status. Does nothing while locked or with no server.
    pub fn run_now(&self) -> SyncStatus {
        let _one = self.round.lock().unwrap_or_else(|e| e.into_inner());
        let Some(vault) = self.host.vault().filter(|v| v.is_unlocked()) else {
            return self.status();
        };
        let Some(server) = self.host.server() else {
            self.update(|_| {});
            return self.status();
        };
        let started = self.generation.load(Ordering::SeqCst);
        self.update(|s| {
            s.syncing = true;
            s.last_error = None;
        });
        let current = || self.generation.load(Ordering::SeqCst) == started;
        let result = run_round(&vault, &server, self.transport.as_ref(), &current);
        let mut received = false;
        self.update(|s| {
            s.syncing = false;
            match &result {
                Ok(Some(r)) => {
                    s.last_synced_at = Some(now_ms());
                    s.records_received = r.records_received;
                    s.segments_uploaded = r.segments_uploaded;
                    received = r.records_received > 0;
                }
                Ok(None) => {}
                // Locked mid-round is not an error to show.
                Err(e) if e.code == "locked" => {}
                Err(e) => s.last_error = Some(e.message.clone()),
            }
        });
        if received {
            self.host.changed();
        }
        self.host.round_ended(match &result {
            Ok(Some(r)) => Some(r),
            _ => None,
        });
        self.status()
    }

    /// Sends requests the core handed out outside a round (the signed `wiped` report). Answers
    /// don't matter and nothing is logged.
    pub fn send_all(&self, requests: &[HttpRequestRecord]) {
        for q in requests {
            let _ = self.transport.send(q);
        }
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// ADR 0013 P1-6 (config and wire level): the provider offers X25519MLKEM768 first, and the
    /// ClientHello the sync client's settings produce carries the hybrid share first and offers
    /// TLS 1.3 only. (Negotiation against a real Caddy is checked by hand; see SELF_HOSTING.md.)
    #[test]
    fn tls_offers_the_hybrid_group_first_and_only_tls13() {
        use rustls::NamedGroup;
        let names: Vec<NamedGroup> = tls_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
        install_tls_provider();
        let installed = rustls::crypto::CryptoProvider::get_default().unwrap();
        assert_eq!(installed.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(ReqwestTransport::new().is_ok(), "TLS 1.3 minimum builds");

        // The ClientHello for the same settings (TLS 1.3 only, this provider).
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("sync.example").unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut rec = Vec::new();
        conn.write_tls(&mut rec).unwrap();
        assert_eq!(
            (rec[0], rec[5]),
            (0x16, 0x01),
            "a handshake record with a ClientHello"
        );
        let u16_at = |i: usize| usize::from(u16::from_be_bytes([rec[i], rec[i + 1]]));
        // record(5) handshake header(4) legacy_version(2) random(32)
        let mut i = 5 + 4 + 2 + 32;
        i += 1 + usize::from(rec[i]); // session id
        i += 2 + u16_at(i); // cipher suites
        i += 1 + usize::from(rec[i]); // compression
        let end = i + 2 + u16_at(i);
        i += 2;
        let (mut groups, mut shares, mut versions) = (vec![], vec![], vec![]);
        while i < end {
            let (ty, len) = (u16_at(i), u16_at(i + 2));
            let d = i + 4;
            match ty {
                0x000a => groups = (0..u16_at(d) / 2).map(|k| u16_at(d + 2 + 2 * k)).collect(),
                0x0033 => {
                    let (mut j, stop) = (d + 2, d + 2 + u16_at(d));
                    while j < stop {
                        shares.push((u16_at(j), u16_at(j + 2)));
                        j += 4 + u16_at(j + 2);
                    }
                }
                0x002b => {
                    versions = (0..usize::from(rec[d]) / 2)
                        .map(|k| u16_at(d + 1 + 2 * k))
                        .collect();
                }
                _ => {}
            }
            i = d + len;
        }
        assert_eq!(groups.first(), Some(&0x11ec), "{groups:x?}");
        // X25519MLKEM768 client share: ML-KEM-768 encapsulation key (1184) || X25519 (32).
        assert_eq!(shares.first(), Some(&(0x11ec, 1216)), "{shares:x?}");
        assert_eq!(versions, [0x0304], "TLS 1.3 only");
    }
    use keylet_ffi::{self as core, DeviceMetaRecord, KdfClass};
    use std::sync::Mutex as StdMutex;

    /// Answers like a fresh mailbox server (the same stub the Mac tests use): GETs 404, the first
    /// segment POST 403 until proof of work is attached, `GET /v1/pow` a 24-byte challenge, uploads
    /// 200 + an 8-byte id, acks 204.
    #[derive(Default)]
    pub(crate) struct FakeServer {
        seen: StdMutex<Vec<String>>,
    }

    impl Transport for FakeServer {
        fn send(&self, q: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError> {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{} {}", q.method, q.url));
            let r = |status: u16, body: Vec<u8>| {
                Ok(HttpResponseRecord {
                    status,
                    headers: Vec::new(),
                    body,
                })
            };
            if q.method == "GET" {
                return if q.url.ends_with("/v1/pow") {
                    r(200, vec![7; 24])
                } else {
                    r(404, Vec::new())
                };
            }
            if q.url.ends_with("/ack") {
                return r(204, Vec::new());
            }
            if q.url.ends_with("/segments") {
                let pow = q
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case("keylet-pow"));
                return if pow {
                    r(200, vec![1; 8])
                } else {
                    r(403, Vec::new())
                };
            }
            r(404, Vec::new())
        }
    }

    struct Failing;
    impl Transport for Failing {
        fn send(&self, _q: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError> {
            Ok(HttpResponseRecord {
                status: 500,
                headers: Vec::new(),
                body: Vec::new(),
            })
        }
    }

    struct Down;
    impl Transport for Down {
        fn send(&self, _q: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError> {
            Err(network_error())
        }
    }

    struct Host {
        vault: Arc<KeyletVault>,
        server: Option<String>,
        published: StdMutex<Vec<SyncStatus>>,
        changed: StdMutex<u32>,
    }
    impl SyncHost for Host {
        fn vault(&self) -> Option<Arc<KeyletVault>> {
            Some(Arc::clone(&self.vault))
        }
        fn server(&self) -> Option<String> {
            self.server.clone()
        }
        fn publish(&self, s: &SyncStatus) {
            self.published.lock().unwrap().push(s.clone());
        }
        fn changed(&self) {
            *self.changed.lock().unwrap() += 1;
        }
    }

    fn vault(dir: &Path) -> Arc<KeyletVault> {
        let id = core::new_vault_id().unwrap();
        let keys = core::generate_device_keys().unwrap();
        let v = KeyletVault::create(
            dir.join("v.keyletdb").to_string_lossy().into_owned(),
            "pw-one".into(),
            KdfClass::Constrained,
            keys,
            id,
            Some(DeviceMetaRecord {
                name: "Test".into(),
                platform: "Linux".into(),
                model: "PC".into(),
            }),
        )
        .unwrap();
        // A second device, so the round has someone to sync with.
        let keys_b = core::generate_device_keys().unwrap();
        let record = core::joiner_record(keys_b, KdfClass::Constrained, None).unwrap();
        v.sponsor("pw-one".into(), record).unwrap();
        v
    }

    fn host(v: Arc<KeyletVault>, server: Option<&str>) -> Arc<Host> {
        Arc::new(Host {
            vault: v,
            server: server.map(str::to_owned),
            published: StdMutex::new(Vec::new()),
            changed: StdMutex::new(0),
        })
    }

    #[test]
    fn a_round_runs_to_completion_over_a_fake_transport() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let fake = FakeServer::default();
        let report = run_round(&v, "http://sync.test", &fake, &|| true)
            .unwrap()
            .unwrap();
        assert!(report.finished);
        assert!(!fake.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn server_errors_and_a_dead_network_fail_the_round() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        assert!(run_round(&v, "http://sync.test", &Failing, &|| true).is_err());
        assert_eq!(
            run_round(&v, "http://sync.test", &Down, &|| true)
                .unwrap_err()
                .code,
            "network"
        );
    }

    #[test]
    fn a_locked_vault_never_syncs_and_a_stale_round_ends_quietly() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        assert!(
            run_round(&v, "http://sync.test", &FakeServer::default(), &|| false)
                .unwrap()
                .is_none()
        );
        v.lock().unwrap();
        assert_eq!(
            run_round(&v, "http://sync.test", &FakeServer::default(), &|| true)
                .unwrap_err()
                .code,
            "locked"
        );
    }

    #[test]
    fn the_driver_reports_status_and_skips_a_locked_vault() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let h = host(Arc::clone(&v), Some("http://sync.test/"));
        let d = Driver::new(h.clone(), Arc::new(FakeServer::default()));
        let s = d.run_now();
        assert!(s.configured && !s.syncing);
        assert!(s.last_synced_at.is_some());
        assert_eq!(s.last_error, None);
        let seen = h.published.lock().unwrap().clone();
        assert!(seen.first().unwrap().syncing, "the start is published");
        assert!(!seen.last().unwrap().syncing);

        let failing = Driver::new(h.clone(), Arc::new(Down));
        assert_eq!(
            failing.run_now().last_error.as_deref(),
            Some("Couldn't reach the sync server.")
        );

        v.lock().unwrap();
        let before = h.published.lock().unwrap().len();
        let locked = d.run_now();
        assert_eq!(h.published.lock().unwrap().len(), before, "nothing ran");
        assert!(locked.last_synced_at.is_some());
    }

    #[test]
    fn no_server_means_no_round() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let d = Driver::new(host(v, None), Arc::new(FakeServer::default()));
        let s = d.run_now();
        assert!(!s.configured);
        assert_eq!(s.last_synced_at, None);
    }

    #[test]
    fn a_kick_starts_a_round_on_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let h = host(v, Some("http://sync.test"));
        let d = Driver::new(h, Arc::new(FakeServer::default()));
        d.start(Duration::from_secs(3600), Duration::from_millis(20));
        d.kick();
        d.kick();
        for _ in 0..1200 {
            if d.status().last_synced_at.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(d.status().last_synced_at.is_some());
        d.stop();
    }

    #[test]
    fn server_addresses_follow_the_mac_rules() {
        for ok in [
            "https://sync.example.com",
            "https://sync.example.com/mail",
            "http://localhost:8080",
            "http://nas.local",
            "http://127.0.0.1:9",
            "http://192.168.1.4",
            "http://10.0.0.2",
            "http://172.20.1.1",
            "http://169.254.1.1",
            "http://[::1]:8080",
            "http://[fd00::1]",
            "http://[fe80::1]",
        ] {
            assert!(parse_server(ok).is_ok(), "{ok} should be allowed");
        }
        for bad in [
            "http://sync.example.com",
            "http://8.8.8.8",
            "http://172.32.0.1",
            "http://[2001:db8::1]",
            "ftp://nas.local",
            "https://user:pw@sync.example.com",
            "https://sync.example.com?x=1",
            "https://sync.example.com#frag",
            "not a url",
            "",
        ] {
            assert_eq!(
                parse_server(bad).unwrap_err().code,
                "bad_request",
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn the_saved_server_round_trips_and_ignores_junk() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("cfg").join("sync.json");
        assert_eq!(load_server(&f), None);
        save_server(&f, Some("https://sync.example.com/")).unwrap();
        assert_eq!(
            load_server(&f).as_deref(),
            Some("https://sync.example.com/")
        );
        save_server(&f, None).unwrap();
        assert_eq!(load_server(&f), None);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, br#"{"server":"http://evil.example.com"}"#).unwrap();
        assert_eq!(
            load_server(&f),
            None,
            "a hand-edited bad address is ignored"
        );
    }
}
