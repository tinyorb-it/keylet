//! Ports of `ExtensionBridgeTests.swift` and `ExtensionSiteTests.swift`, over a fake `BridgeVault`.

use crate::core::format_sas;
use crate::*;
use keylet_ext::{
    Initiator, KEM_CT_LEN, KEM_PK_LEN, KemKeyPair, Responder, Session, StaticKey, pair_sas,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const T0: i64 = 1_700_000_000_000;

// ---------------------------------------------------------------------------------- fake vault

#[derive(Clone)]
struct FPass {
    rp_id: String,
    user_name: String,
    display: String,
    cred: Vec<u8>,
    handle: Vec<u8>,
}

#[derive(Clone)]
struct FItem {
    id: String,
    title: String,
    username: String,
    password: String,
    urls: Vec<String>,
    notes: String,
    totp: Option<String>,
    favorite: bool,
    trashed: bool,
    passkey: Option<FPass>,
}

struct FState {
    unlocked: bool,
    items: Vec<FItem>,
    next: u32,
}

struct FakeVault(Mutex<FState>);

fn host_score(item_host: &str, query: &str) -> u8 {
    let strip = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_owned();
    if item_host == query {
        3
    } else if strip(item_host) == strip(query) {
        2
    } else if keylet_vault::registrable_domain(item_host)
        .is_some_and(|d| Some(d) == keylet_vault::registrable_domain(query))
    {
        1
    } else {
        0
    }
}

fn summary(i: &FItem) -> ItemSummary {
    ItemSummary {
        id: i.id.clone(),
        title: i.title.clone(),
        username: i.username.clone(),
        has_totp: i.totp.is_some(),
        favorite: i.favorite,
        trashed: i.trashed,
    }
}

impl FakeVault {
    fn new(unlocked: bool) -> Arc<Self> {
        Arc::new(Self(Mutex::new(FState {
            unlocked,
            items: vec![],
            next: 0,
        })))
    }
    fn set_unlocked(&self, u: bool) {
        self.0.lock().unwrap().unlocked = u;
    }
    fn purge(&self, id: &str) {
        self.0.lock().unwrap().items.retain(|i| i.id != id);
    }
    fn trash(&self, id: &str) {
        for i in &mut self.0.lock().unwrap().items {
            if i.id == id {
                i.trashed = true;
            }
        }
    }
    fn password_of(&self, id: &str) -> String {
        self.0
            .lock()
            .unwrap()
            .items
            .iter()
            .find(|i| i.id == id)
            .unwrap()
            .password
            .clone()
    }
    fn item(&self, id: &str) -> FItem {
        self.0
            .lock()
            .unwrap()
            .items
            .iter()
            .find(|i| i.id == id)
            .unwrap()
            .clone()
    }
    fn push(&self, mut i: FItem) -> String {
        let mut s = self.0.lock().unwrap();
        s.next += 1;
        i.id = format!("{:032x}", s.next);
        let id = i.id.clone();
        s.items.push(i);
        id
    }
    fn live_hosts(i: &FItem) -> Vec<String> {
        i.urls
            .iter()
            .filter_map(|u| keylet_vault::host_of(u))
            .collect()
    }
    fn check_caller(c: &PasskeyCaller, rp: &str) -> VaultResult<()> {
        let o = ExtensionOrigin::parse(&c.origin).ok_or(BridgeError::PasskeyNotAllowed)?;
        if let Some(t) = &c.top_origin
            && *t != c.origin
        {
            return Err(BridgeError::PasskeyNotAllowed);
        }
        let host_ok = o.host == rp || o.host.ends_with(&format!(".{rp}"));
        if !host_ok || (!o.is_secure() && o.host != "localhost") {
            return Err(BridgeError::PasskeyNotAllowed);
        }
        Ok(())
    }
}

impl BridgeVault for FakeVault {
    fn is_unlocked(&self) -> bool {
        self.0.lock().unwrap().unlocked
    }
    fn list(&self) -> VaultResult<Vec<ItemSummary>> {
        Ok(self.0.lock().unwrap().items.iter().map(summary).collect())
    }
    fn search(&self, q: &str) -> VaultResult<Vec<ItemSummary>> {
        let q = q.to_lowercase();
        Ok(self
            .0
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|i| {
                i.title.to_lowercase().contains(&q) || i.username.to_lowercase().contains(&q)
            })
            .map(summary)
            .collect())
    }
    fn matches_for_host(&self, host: &str) -> VaultResult<Vec<ItemSummary>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|i| !i.trashed && Self::live_hosts(i).iter().any(|h| host_score(h, host) > 0))
            .map(summary)
            .collect())
    }
    fn site_candidates(&self, host: &str, label: &str) -> VaultResult<Vec<SiteCandidate>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|i| !i.trashed)
            .filter(|i| {
                let hosts = Self::live_hosts(i);
                hosts.iter().any(|h| host_score(h, host) > 0)
                    || (!label.is_empty()
                        && (i.title.to_lowercase().contains(label)
                            || hosts.iter().any(|h| h.contains(label))))
            })
            .map(|i| SiteCandidate {
                summary: summary(i),
                urls: i.urls.clone(),
                has_passkey: i.passkey.is_some(),
            })
            .collect())
    }
    fn get(&self, id: &str) -> VaultResult<LoginRecord> {
        let s = self.0.lock().unwrap();
        let i = s
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or(BridgeError::NotFound)?;
        Ok(LoginRecord {
            id: i.id.clone(),
            title: i.title.clone(),
            username: i.username.clone(),
            password: Zeroizing::new(i.password.clone()),
            urls: i.urls.clone(),
            notes: i.notes.clone(),
            totp: i.totp.clone(),
            favorite: i.favorite,
            has_passkey: i.passkey.is_some(),
        })
    }
    fn totp(&self, id: &str, secs: u64) -> VaultResult<Option<TotpCode>> {
        let s = self.0.lock().unwrap();
        let i = s
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or(BridgeError::NotFound)?;
        let Some(src) = i.totp.as_deref().filter(|t| !t.trim().is_empty()) else {
            return Ok(None);
        };
        let e = keylet_otp::parse(src).map_err(|_| BridgeError::Other)?;
        let c = keylet_otp::totp(&e.params, secs);
        Ok(Some(TotpCode {
            code: c.code,
            seconds_remaining: c.seconds_remaining,
            period: c.period,
        }))
    }
    fn add(&self, input: LoginInput) -> VaultResult<String> {
        Ok(self.push(FItem {
            id: String::new(),
            title: input.title,
            username: input.username,
            password: input.password.to_string(),
            urls: input.urls,
            notes: input.notes,
            totp: input.totp,
            favorite: input.favorite,
            trashed: false,
            passkey: None,
        }))
    }
    fn update(&self, id: &str, input: LoginInput) -> VaultResult<()> {
        let mut s = self.0.lock().unwrap();
        let i = s
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or(BridgeError::NotFound)?;
        i.title = input.title;
        i.username = input.username;
        i.password = input.password.to_string();
        i.urls = input.urls;
        i.notes = input.notes;
        i.totp = input.totp;
        i.favorite = input.favorite;
        Ok(())
    }
    fn generate_password(&self) -> VaultResult<Zeroizing<String>> {
        Ok(Zeroizing::new("g".repeat(20)))
    }
    fn passkey_candidates(
        &self,
        caller: &PasskeyCaller,
        rp: &str,
        allow: &[Vec<u8>],
    ) -> VaultResult<Vec<PasskeyCandidate>> {
        Self::check_caller(caller, rp)?;
        Ok(self
            .0
            .lock()
            .unwrap()
            .items
            .iter()
            .filter_map(|i| {
                let p = i.passkey.as_ref().filter(|p| p.rp_id == rp)?;
                (allow.is_empty() || allow.contains(&p.cred)).then(|| PasskeyCandidate {
                    item_id: i.id.clone(),
                    credential_id: p.cred.clone(),
                    title: i.title.clone(),
                    user_name: p.user_name.clone(),
                    user_display_name: p.display.clone(),
                })
            })
            .collect())
    }
    fn passkey_register(
        &self,
        caller: &PasskeyCaller,
        input: PasskeyCreateInput,
    ) -> VaultResult<PasskeyRegistration> {
        Self::check_caller(caller, &input.rp_id)?;
        if input.client_data_hash.len() != 32 {
            return Err(BridgeError::InvalidInput);
        }
        let alg = input
            .algorithms
            .iter()
            .copied()
            .find(|a| *a == -7 || *a == -257)
            .ok_or(BridgeError::PasskeyUnsupported)?;
        let mut cred = vec![0u8; 16];
        getrandom::fill(&mut cred).unwrap();
        {
            let s = self.0.lock().unwrap();
            let clash = s
                .items
                .iter()
                .filter_map(|i| i.passkey.as_ref())
                .any(|p| p.rp_id == input.rp_id && input.exclude_credentials.contains(&p.cred));
            if clash {
                return Err(BridgeError::PasskeyExcluded);
            }
        }
        let id = self.push(FItem {
            id: String::new(),
            title: input.rp_name.clone(),
            username: input.user_name.clone(),
            password: String::new(),
            urls: vec![format!("https://{}", input.rp_id)],
            notes: String::new(),
            totp: None,
            favorite: false,
            trashed: false,
            passkey: Some(FPass {
                rp_id: input.rp_id,
                user_name: input.user_name,
                display: input.user_display_name,
                cred: cred.clone(),
                handle: input.user_handle,
            }),
        });
        Ok(PasskeyRegistration {
            item_id: id,
            credential_id: cred,
            authenticator_data: vec![1; 37],
            attestation_object: vec![2; 10],
            public_key_spki_der: vec![3; 10],
            algorithm: alg,
        })
    }
    fn passkey_assert(
        &self,
        caller: &PasskeyCaller,
        rp: &str,
        item_id: &str,
        hash: &[u8],
        _uv: bool,
        _uvr: bool,
    ) -> VaultResult<PasskeyAssertion> {
        Self::check_caller(caller, rp)?;
        if hash.len() != 32 {
            return Err(BridgeError::InvalidInput);
        }
        let s = self.0.lock().unwrap();
        let p = s
            .items
            .iter()
            .find(|i| i.id == item_id)
            .and_then(|i| i.passkey.as_ref())
            .filter(|p| p.rp_id == rp)
            .ok_or(BridgeError::NotFound)?;
        Ok(PasskeyAssertion {
            credential_id: p.cred.clone(),
            authenticator_data: vec![1; 37],
            signature: vec![9; 70],
            user_handle: p.handle.clone(),
        })
    }
}

// -------------------------------------------------------------------------------------- fake UI

#[derive(Default)]
struct FakeUi {
    deny: AtomicBool,
    hold: AtomicBool,
    codes: Mutex<Vec<String>>,
    names: Mutex<Vec<String>>,
    copies: Mutex<Vec<String>>,
    unlocks: Mutex<u32>,
    waiter: Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
}

impl FakeUi {
    fn is_waiting(&self) -> bool {
        self.waiter.lock().unwrap().is_some()
    }
    fn release(&self, answer: bool) {
        if let Some(w) = self.waiter.lock().unwrap().take() {
            let _ = w.send(answer);
        }
    }
}

impl BridgeUi for FakeUi {
    async fn confirm_pairing(&self, name: String, sas: String) -> bool {
        self.codes.lock().unwrap().push(sas);
        self.names.lock().unwrap().push(name);
        if !self.hold.load(Ordering::SeqCst) {
            return !self.deny.load(Ordering::SeqCst);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.waiter.lock().unwrap() = Some(tx);
        rx.await.unwrap_or(false)
    }
    fn copy(&self, field: CopyField, value: Zeroizing<String>) {
        self.copies
            .lock()
            .unwrap()
            .push(format!("{}:{}", field.as_str(), *value));
    }
    fn show_unlock(&self) {
        *self.unlocks.lock().unwrap() += 1;
    }
}

// ------------------------------------------------------------------------------ test connection

#[derive(Default)]
struct TestSink {
    msgs: Mutex<Vec<Vec<u8>>>,
    cursor: Mutex<usize>,
    closed: AtomicBool,
}

impl ConnSink for TestSink {
    fn send(&self, json: Vec<u8>) {
        self.msgs.lock().unwrap().push(json);
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

impl TestSink {
    fn count(&self) -> usize {
        self.msgs.lock().unwrap().len()
    }
    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn next(&self) -> Option<Vec<u8>> {
        let m = self.msgs.lock().unwrap();
        let mut c = self.cursor.lock().unwrap();
        let r = m.get(*c).cloned();
        if r.is_some() {
            *c += 1;
        }
        r
    }
    fn next_json(&self) -> Option<Value> {
        self.next().and_then(|d| serde_json::from_slice(&d).ok())
    }
}

fn rand<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

fn b64(d: &[u8]) -> String {
    store::b64_encode(d)
}

fn unb64(s: &str) -> Vec<u8> {
    store::b64_decode(s).unwrap()
}

fn bytes_of(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// The extension's side of the handshake and the sealed channel (the real one is WebCrypto).
struct Ini {
    stat: StaticKey,
    eph: StaticKey,
    n: [u8; 16],
    n_e: [u8; 16],
    app_pub: [u8; 32],
    n_a: [u8; 16],
    session: Option<Session>,
    /// The `open` version this stand-in speaks: 2 as the current extension, 1 as one that
    /// has not updated.
    v: u8,
    kem: Option<KemKeyPair>,
}

impl Ini {
    fn new() -> Self {
        Self {
            stat: StaticKey::generate().unwrap(),
            eph: StaticKey::generate().unwrap(),
            n: [0; 16],
            n_e: [0; 16],
            app_pub: [0; 32],
            n_a: [0; 16],
            session: None,
            v: 2,
            kem: None,
        }
    }
    fn public(&self) -> [u8; 32] {
        self.stat.public()
    }
    fn pair1(&mut self, name: &str) -> Vec<u8> {
        self.n_e = rand();
        bytes_of(&json!({"t": "pair1", "v": 1, "ext_pk": b64(&self.public()),
            "n_e": b64(&self.n_e), "name": name}))
    }
    fn take_pair2(&mut self, p2: &Value) {
        self.app_pub = unb64(p2["app_pk"].as_str().unwrap()).try_into().unwrap();
        self.n_a = unb64(p2["n_a"].as_str().unwrap()).try_into().unwrap();
    }
    fn open_value(&mut self) -> Value {
        self.eph = StaticKey::generate().unwrap();
        self.n = rand();
        let mut m = json!({"t": "open", "v": self.v, "ext_pk": b64(&self.public()),
            "eph": b64(&self.eph.public()), "n": b64(&self.n)});
        if self.v == 2 {
            let kem = KemKeyPair::generate().unwrap();
            m["kem_pk"] = json!(b64(&kem.public()));
            self.kem = Some(kem);
        }
        m
    }
    fn open_message(&mut self) -> Vec<u8> {
        let m = self.open_value();
        bytes_of(&m)
    }
    fn try_finish_open(&mut self, open2: &Value) -> Result<Session, keylet_ext::Error> {
        let app_eph: [u8; 32] = unb64(open2["eph"].as_str().unwrap()).try_into().unwrap();
        let conf = unb64(open2["conf"].as_str().unwrap());
        if self.v == 2 {
            // A v2 extension never falls back: no kem_ct is a failed handshake.
            let kem_ct = open2["kem_ct"]
                .as_str()
                .map(unb64)
                .ok_or(keylet_ext::Error::Kem)?;
            Initiator::finish_v2(
                &self.stat,
                &self.eph,
                self.kem.as_ref().unwrap(),
                &self.app_pub,
                &app_eph,
                &self.n,
                &kem_ct,
                &conf,
            )
        } else {
            assert!(open2.get("kem_ct").is_none());
            Initiator::finish(
                &self.stat,
                &self.eph,
                &self.app_pub,
                &app_eph,
                &self.n,
                &conf,
            )
        }
    }
    fn finish_open(&mut self, open2: &Value) {
        let s = self
            .try_finish_open(open2)
            .expect("the app's confirmation authenticates");
        self.session = Some(s);
    }
    fn frame(&mut self, obj: &Value) -> Vec<u8> {
        let ct = self.session.as_mut().unwrap().seal(&bytes_of(obj)).unwrap();
        bytes_of(&json!({"t": "m", "d": b64(&ct)}))
    }
    fn unframe(&mut self, data: &[u8]) -> Value {
        let m: Value = serde_json::from_slice(data).unwrap();
        assert_eq!(m["t"], "m");
        let pt = self
            .session
            .as_mut()
            .unwrap()
            .open(&unb64(m["d"].as_str().unwrap()))
            .unwrap();
        serde_json::from_slice(&pt).unwrap()
    }
}

type Core = BridgeCore<FakeVault, FakeUi>;

struct Rig {
    vault: Arc<FakeVault>,
    ui: Arc<FakeUi>,
    core: Core,
    clock: Arc<AtomicI64>,
    usage: Arc<UsageStore>,
    store: ExtStore,
    // Keeps the temp folder alive; only the Unix permission test reads it.
    #[cfg_attr(windows, allow(dead_code))]
    dir: tempfile::TempDir,
}

impl Rig {
    fn new(unlocked: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = FakeVault::new(unlocked);
        let ui = Arc::new(FakeUi::default());
        let clock = Arc::new(AtomicI64::new(T0));
        let usage = Arc::new(UsageStore::in_memory());
        let store = ExtStore::new(dir.path().join("bridge"));
        let c = clock.clone();
        let core = BridgeCore::new(vault.clone(), ui.clone(), store.clone(), "1.2.3")
            .with_usage(usage.clone())
            .with_clock(move || c.load(Ordering::SeqCst));
        if unlocked {
            core.lock_changed(false);
        }
        Self {
            vault,
            ui,
            core,
            clock,
            usage,
            store,
            dir,
        }
    }

    fn advance(&self, secs: f64) {
        self.clock
            .fetch_add((secs * 1000.0) as i64, Ordering::SeqCst);
    }

    fn add(
        &self,
        title: &str,
        user: &str,
        password: &str,
        url: &str,
        totp: Option<&str>,
    ) -> String {
        self.vault
            .add(LoginInput {
                title: title.into(),
                username: user.into(),
                password: Zeroizing::new(password.into()),
                urls: vec![url.into()],
                notes: String::new(),
                totp: totp.map(str::to_owned),
                favorite: false,
            })
            .unwrap()
    }

    fn login(&self, title: &str, url: &str) -> String {
        self.add(title, "me@example.com", "pw-1234", url, None)
    }

    async fn paired_browser(&self, name: &str) -> Ini {
        let mut ini = Ini::new();
        let sink = Arc::new(TestSink::default());
        let id = self.core.connect(sink.clone());
        let m = ini.pair1(name);
        self.core.receive(id, &m).await;
        let p2 = sink.next_json().unwrap();
        assert_eq!(p2["t"], "pair2");
        ini.take_pair2(&p2);
        assert_eq!(sink.next_json().unwrap()["ok"], true);
        self.core.disconnect(id);
        ini
    }

    async fn session(&self, mut ini: Ini) -> Client {
        let sink = Arc::new(TestSink::default());
        let id = self.core.connect(sink.clone());
        let m = ini.open_message();
        self.core.receive(id, &m).await;
        let o2 = sink.next_json().unwrap();
        assert_eq!(o2["t"], "open2");
        ini.finish_open(&o2);
        Client {
            core: self.core.clone(),
            ini,
            sink,
            id,
            counter: 0,
        }
    }

    async fn client(&self) -> Client {
        let ini = self.paired_browser("Yab").await;
        self.session(ini).await
    }

    async fn raw(&self, frame: &[u8]) -> Arc<TestSink> {
        let sink = Arc::new(TestSink::default());
        let id = self.core.connect(sink.clone());
        self.core.receive(id, frame).await;
        sink
    }
}

struct Client {
    core: Core,
    ini: Ini,
    sink: Arc<TestSink>,
    id: ConnId,
    counter: i64,
}

impl Client {
    async fn call(&mut self, op: &str, args: Value) -> Value {
        self.counter += 1;
        let mut req = args;
        if req.is_null() {
            req = json!({});
        }
        req["id"] = json!(self.counter);
        req["op"] = json!(op);
        let f = self.ini.frame(&req);
        self.core.receive(self.id, &f).await;
        let data = self.sink.next().expect("a response");
        let resp = self.ini.unframe(&data);
        assert_eq!(resp["id"], self.counter);
        resp
    }
    async fn err(&mut self, op: &str, args: Value) -> String {
        let r = self.call(op, args).await;
        assert_eq!(r["ok"], false, "{r}");
        r["err"].as_str().unwrap().to_owned()
    }
}

const TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

// ------------------------------------------------------------------- host frame (strict mode)

#[tokio::test]
async fn the_host_frame_counts_only_first() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    // The host's report, then the browser's session.
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    rig.core
        .receive(id, br#"{"t":"host","v":1,"automation":true}"#)
        .await;
    assert!(!sink.closed());
    assert!(rig.core.is_automated(id));
    let m = ini.open_message();
    rig.core.receive(id, &m).await;
    assert_eq!(sink.next_json().unwrap()["t"], "open2");
    // A connection without the host frame is not automated.
    let plain = rig.raw(br#"{"t":"pair1"}"#).await;
    assert!(plain.closed());
    let mut c = rig.client().await;
    assert!(!rig.core.is_automated(c.id));
    assert_eq!(
        c.call("matches", json!({"origin": "https://a.example"}))
            .await["id"],
        1
    );
    // A second host frame (the extension trying to clear the flag) ends the connection.
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    rig.core
        .receive(id, br#"{"t":"host","v":1,"automation":true}"#)
        .await;
    rig.core
        .receive(id, br#"{"t":"host","v":1,"automation":false}"#)
        .await;
    assert!(sink.closed());
    assert!(!rig.core.is_automated(id));
    // So does one after another frame, or with an unknown version.
    for first in [&br#"{"t":"host","v":2}"#[..], br#"{"t":"nope"}"#] {
        let s = rig.raw(first).await;
        assert!(s.closed());
    }
}

// -------------------------------------------------------------------------------------- pairing

#[tokio::test]
async fn pairing_shows_the_same_number_and_stores() {
    let rig = Rig::new(false); // pairing works while locked
    let mut ini = Ini::new();
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    let m = ini.pair1("Yab\u{7}\n");
    rig.core.receive(id, &m).await;
    let p2 = sink.next_json().unwrap();
    assert_eq!(p2["t"], "pair2");
    ini.take_pair2(&p2);
    let secret = rig.store.app_secret().unwrap();
    let app = StaticKey::from_bytes(&secret);
    assert_eq!(app.public(), ini.app_pub);
    let sas = pair_sas(&app, &ini.public(), &ini.n_e, &ini.n_a).unwrap();
    assert_eq!(*rig.ui.codes.lock().unwrap(), [format_sas(sas)]);
    assert_eq!(*rig.ui.names.lock().unwrap(), ["Yab"]);
    assert_eq!(sink.next_json().unwrap()["ok"], true);
    let list = rig.core.paired_browsers();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].pub_key, b64(&ini.public()));
    assert_eq!(list[0].name, "Yab");
    #[cfg(unix)]
    for name in ["ext-key.bin", "ext-paired.json"] {
        use std::os::unix::fs::PermissionsExt;
        let p = rig.dir.path().join("bridge").join(name);
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn pairing_denied_stores_nothing_and_open_is_unpaired() {
    let rig = Rig::new(true);
    rig.ui.deny.store(true, Ordering::SeqCst);
    let mut ini = Ini::new();
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    let m = ini.pair1("Yab");
    rig.core.receive(id, &m).await;
    sink.next_json();
    assert_eq!(sink.next_json().unwrap()["ok"], false);
    assert!(rig.core.paired_browsers().is_empty());

    let m = ini.open_message();
    let s2 = rig.raw(&m).await;
    assert_eq!(s2.next_json().unwrap()["t"], "unpaired");
    assert!(s2.closed());
}

#[tokio::test]
async fn second_pairing_while_pending_is_busy() {
    let rig = Rig::new(true);
    rig.ui.hold.store(true, Ordering::SeqCst);
    let mut first = Ini::new();
    let s1 = Arc::new(TestSink::default());
    let id1 = rig.core.connect(s1.clone());
    let msg = first.pair1("A");
    let core = rig.core.clone();
    let task = tokio::spawn(async move { core.receive(id1, &msg).await });
    while !rig.ui.is_waiting() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let s2 = rig.raw(&Ini::new().pair1("B")).await;
    assert_eq!(s2.next_json().unwrap()["t"], "busy");
    assert!(s2.closed());

    rig.ui.release(true);
    task.await.unwrap();
    assert_eq!(s1.next_json().unwrap()["t"], "pair2");
    assert_eq!(s1.next_json().unwrap()["ok"], true);
    assert_eq!(rig.core.paired_browsers().len(), 1);
}

#[tokio::test]
async fn pairing_connection_gone_stores_nothing() {
    let rig = Rig::new(true);
    rig.ui.hold.store(true, Ordering::SeqCst);
    let s1 = Arc::new(TestSink::default());
    let id1 = rig.core.connect(s1.clone());
    let msg = Ini::new().pair1("A");
    let core = rig.core.clone();
    let task = tokio::spawn(async move { core.receive(id1, &msg).await });
    while !rig.ui.is_waiting() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    rig.core.disconnect(id1);
    rig.ui.release(true);
    task.await.unwrap();
    assert!(rig.core.paired_browsers().is_empty());
    // The pending flag was reset: another pairing works.
    rig.ui.hold.store(false, Ordering::SeqCst);
    rig.paired_browser("B").await;
}

#[tokio::test]
async fn malformed_pair1_closes() {
    let rig = Rig::new(true);
    let z32 = b64(&[0u8; 32]);
    let z31 = b64(&[0u8; 31]);
    let z16 = b64(&[0u8; 16]);
    for bad in [
        json!({"t": "pair1", "v": 2, "ext_pk": z32, "n_e": z16}),
        json!({"t": "pair1", "v": 1, "ext_pk": z31, "n_e": z16}),
        json!({"t": "pair1", "v": 1, "ext_pk": z32, "n_e": "AAAA"}),
    ] {
        let s = rig.raw(&bytes_of(&bad)).await;
        assert!(s.closed());
        assert_eq!(s.count(), 0);
    }
}

// ------------------------------------------------------------------------------------ handshake

#[tokio::test]
async fn handshake_confirms_and_says_nothing_else() {
    let rig = Rig::new(true);
    let mut c = rig.client().await; // finish_open verified conf
    assert_eq!(c.sink.count(), 1); // only open2
    let r = c.call("status", json!({})).await;
    assert_eq!(r["ok"], true);
    assert_eq!(r["locked"], false);
    assert_eq!(r["app_version"], "1.2.3");
    assert_eq!(c.call("status", json!({})).await["ok"], true);
}

#[tokio::test]
async fn wrong_static_key_cannot_get_frames() {
    let rig = Rig::new(true);
    let real = rig.paired_browser("Yab").await;
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    // The real public key, but an eph the impostor made: the session derives different keys.
    let m = bytes_of(&json!({"t": "open", "v": 2, "ext_pk": b64(&real.public()),
        "eph": b64(&StaticKey::generate().unwrap().public()), "n": b64(&rand::<16>()),
        "kem_pk": b64(&KemKeyPair::generate().unwrap().public())}));
    rig.core.receive(id, &m).await;
    assert_eq!(sink.next_json().unwrap()["t"], "open2");
    let bogus = bytes_of(&json!({"t": "m", "d": b64(&rand::<40>())}));
    rig.core.receive(id, &bogus).await;
    assert!(sink.closed());
}

#[tokio::test]
async fn protocol_violations_close() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    for f in [
        b"not json".to_vec(),
        bytes_of(&json!({"t": "nope"})),
        bytes_of(&json!({"x": 1})),
        bytes_of(&json!({"t": "m", "d": "AAAA"})), // sealed frame before open
        bytes_of(&json!({"t": "pair3", "ok": true})),
        bytes_of(&json!([1, 2])),
    ] {
        assert!(
            rig.raw(&f).await.closed(),
            "{}",
            String::from_utf8_lossy(&f)
        );
    }
    // Inside a session: another open is a violation.
    let mut c = rig.session(ini).await;
    let m = c.ini.open_message();
    rig.core.receive(c.id, &m).await;
    assert!(c.sink.closed());
}

// ---- ADR 0013 section 4.2: open v2, and v1 for one release cycle -------------------------

#[tokio::test]
async fn v2_open_carries_kem_ct_and_works() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    assert_eq!(ini.v, 2);
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    let m = ini.open_message();
    rig.core.receive(id, &m).await;
    let o2 = sink.next_json().unwrap();
    assert_eq!(o2["t"], "open2");
    assert_eq!(unb64(o2["kem_ct"].as_str().unwrap()).len(), KEM_CT_LEN);
    ini.finish_open(&o2);
    let mut c = Client {
        core: rig.core.clone(),
        ini,
        sink,
        id,
        counter: 0,
    };
    let r = c.call("status", json!({})).await;
    assert_eq!(r["ok"], true);
}

/// v1 from an unpinned pairing: a session while the window is open, refused with the update note
/// once it closes. Covers both states of `V1_ACCEPTED`, so closing the window is a one-line change.
#[tokio::test]
async fn v1_from_an_unpinned_pairing_follows_the_window() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    let key = b64(&ini.public());
    ini.v = 1;
    if keylet_ext::V1_ACCEPTED {
        let mut c = rig.session(ini).await;
        assert_eq!(c.call("status", json!({})).await["ok"], true);
        assert!(!rig.store.paired()[0].v2, "a v1 session never pins");
        assert!(!rig.core.update_needed(&key));
    } else {
        let sink = rig.raw(&ini.open_message()).await;
        assert!(sink.closed());
        assert!(sink.next().is_none());
        assert!(rig.core.update_needed(&key));
    }
}

#[tokio::test]
async fn v1_is_refused_once_the_window_closes() {
    let rig = Rig::new(true);
    rig.core.refuse_v1();
    let mut ini = rig.paired_browser("Yab").await;
    let key = b64(&ini.public());
    ini.v = 1;
    let sink = rig.raw(&ini.open_message()).await;
    assert!(sink.closed());
    assert!(sink.next().is_none(), "no open2, no unpaired");
    assert!(rig.core.update_needed(&key), "Settings asks for an update");
    // An unpaired v1 extension gets no note (there is no row to put it on).
    let mut stranger = Ini::new();
    stranger.v = 1;
    let sink = rig.raw(&stranger.open_message()).await;
    assert!(sink.closed() && sink.next().is_none());
    assert!(!rig.core.update_needed(&b64(&stranger.public())));
    // v2 is unaffected, and its session clears the note.
    ini.v = 2;
    let mut c = rig.session(ini).await;
    assert_eq!(c.call("status", json!({})).await["ok"], true);
    assert!(!rig.core.update_needed(&key));
}

#[tokio::test]
async fn v2_pin_is_set_only_after_the_first_valid_v2_frame() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    assert!(!rig.store.paired()[0].v2, "a new pairing starts unpinned");
    let mut c = rig.session(ini).await;
    // open2 went out, but the extension has not proven its keys yet.
    assert!(!rig.store.paired()[0].v2);
    assert_eq!(c.call("status", json!({})).await["ok"], true);
    assert!(rig.store.paired()[0].v2);
    // The pin is on disk: a fresh bridge on the same files refuses v1 too.
    let again = BridgeCore::new(
        rig.vault.clone(),
        rig.ui.clone(),
        rig.store.clone(),
        "1.2.3",
    );
    let mut old = c.ini;
    old.v = 1;
    let sink = Arc::new(TestSink::default());
    let id = again.connect(sink.clone());
    again.receive(id, &old.open_message()).await;
    assert!(sink.closed() && sink.next().is_none());
    assert!(again.update_needed(&b64(&old.public())));
}

#[tokio::test]
async fn v1_is_refused_from_a_pinned_pairing_inside_the_window() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    let key = b64(&ini.public());
    let mut c = rig.session(ini).await;
    assert_eq!(c.call("status", json!({})).await["ok"], true);
    let mut ini = c.ini;
    ini.v = 1;
    let sink = rig.raw(&ini.open_message()).await;
    assert!(sink.closed());
    assert!(sink.next().is_none(), "no open2, no unpaired");
    assert!(rig.core.update_needed(&key));
    // Another, unpinned pairing still gets v1 while the window is open.
    let mut other = rig.paired_browser("Ice").await;
    other.v = 1;
    if keylet_ext::V1_ACCEPTED {
        let mut o = rig.session(other).await;
        assert_eq!(o.call("status", json!({})).await["ok"], true);
    }
    // A v2 session clears the note; the pin stays.
    ini.v = 2;
    let mut c = rig.session(ini).await;
    assert_eq!(c.call("status", json!({})).await["ok"], true);
    assert!(!rig.core.update_needed(&key));
    assert!(rig.store.paired().iter().any(|p| p.pub_key == key && p.v2));
    // Unpairing removes the pin with the pairing, and any note.
    rig.core.remove_paired(&key);
    assert!(rig.store.paired().iter().all(|p| p.pub_key != key));
}

#[tokio::test]
async fn a_failed_v2_handshake_never_pins() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    let pinned = |rig: &Rig| rig.store.paired()[0].v2;

    // open2 and then nothing (the extension's conf check failed, or it went away).
    let sink = rig.raw(&ini.open_message()).await;
    assert_eq!(sink.next_json().unwrap()["t"], "open2");
    assert!(!pinned(&rig));

    // A first frame that fails to open (tampered ciphertext) closes without pinning.
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    rig.core.receive(id, &ini.open_message()).await;
    ini.finish_open(&sink.next_json().unwrap());
    let mut f: Value =
        serde_json::from_slice(&ini.frame(&json!({"id": 1, "op": "status"}))).unwrap();
    let mut d = unb64(f["d"].as_str().unwrap());
    let last = d.len() - 1;
    d[last] ^= 1;
    f["d"] = json!(b64(&d));
    rig.core.receive(id, &bytes_of(&f)).await;
    assert!(sink.closed());
    assert!(!pinned(&rig));

    // A man in the middle who downgrades to v1 gets a v1 session at most, which never pins.
    let mut v1 = ini;
    v1.v = 1;
    if keylet_ext::V1_ACCEPTED {
        let mut c = rig.session(v1).await;
        assert_eq!(c.call("status", json!({})).await["ok"], true);
    }
    assert!(!pinned(&rig));

    // An unpaired key speaking v2 gets `unpaired` and no record at all.
    let mut stranger = Ini::new();
    let sink = rig.raw(&stranger.open_message()).await;
    assert_eq!(sink.next_json().unwrap()["t"], "unpaired");
    assert_eq!(rig.store.paired().len(), 1);
    assert!(!pinned(&rig));
}

#[tokio::test]
async fn malformed_open_versions_close() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    let kem_pk = b64(&KemKeyPair::generate().unwrap().public());
    let mut cases: Vec<Value> = Vec::new();
    // v1 with kem_pk; v2 without; v2 with kem_pk one byte short or long; unknown versions.
    ini.v = 1;
    let mut m = ini.open_value();
    m["kem_pk"] = json!(kem_pk);
    cases.push(m);
    ini.v = 2;
    let mut m = ini.open_value();
    m.as_object_mut().unwrap().remove("kem_pk");
    cases.push(m);
    for len in [KEM_PK_LEN - 1, KEM_PK_LEN + 1, 0] {
        let mut m = ini.open_value();
        m["kem_pk"] = json!(b64(&vec![7u8; len]));
        cases.push(m);
    }
    for v in [json!(0), json!(3), json!("2"), Value::Null] {
        let mut m = ini.open_value();
        m["v"] = v;
        cases.push(m);
    }
    // A kem_pk that fails the FIPS 203 modulus check (first coefficient 0xFFF >= q).
    let mut m = ini.open_value();
    let mut bad = KemKeyPair::generate().unwrap().public();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    m["kem_pk"] = json!(b64(&bad));
    cases.push(m);
    for m in cases {
        let sink = rig.raw(&bytes_of(&m)).await;
        assert!(sink.closed(), "{m}");
        assert!(sink.next().is_none(), "{m}");
    }
}

#[tokio::test]
async fn v2_downgrade_and_tamper_fail_at_the_extension() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;

    // Downgrade: the open2 loses kem_ct (an app or a man in the middle answering v1).
    let sink = rig.raw(&ini.open_message()).await;
    let mut o2 = sink.next_json().unwrap();
    o2.as_object_mut().unwrap().remove("kem_ct");
    assert_eq!(ini.try_finish_open(&o2).err(), Some(keylet_ext::Error::Kem));

    // Stripping kem_pk on the way in gets a v1 open2 only if the open is also relabelled v1;
    // its conf then fails under the extension's v2 keys, whatever kem_ct is added.
    let mut m = ini.open_value();
    m.as_object_mut().unwrap().remove("kem_pk");
    m["v"] = json!(1);
    let sink = rig.raw(&bytes_of(&m)).await;
    if keylet_ext::V1_ACCEPTED {
        let mut o2 = sink.next_json().unwrap();
        assert!(o2.get("kem_ct").is_none());
        let other = Responder::open_v2(
            &StaticKey::generate().unwrap(),
            &ini.public(),
            &ini.eph.public(),
            &ini.n,
            &ini.kem.as_ref().unwrap().public(),
        )
        .unwrap();
        o2["kem_ct"] = json!(b64(&other.kem_ct));
        assert_eq!(
            ini.try_finish_open(&o2).err(),
            Some(keylet_ext::Error::Authentication)
        );
    } else {
        // Once the window closes there is no v1 answer to downgrade to.
        assert!(sink.closed() && sink.next().is_none());
    }

    // A flipped bit in kem_ct.
    let sink = rig.raw(&ini.open_message()).await;
    let mut o2 = sink.next_json().unwrap();
    let mut ct = unb64(o2["kem_ct"].as_str().unwrap());
    ct[17] ^= 1;
    o2["kem_ct"] = json!(b64(&ct));
    assert_eq!(
        ini.try_finish_open(&o2).err(),
        Some(keylet_ext::Error::Authentication)
    );

    // kem_pk changed on the way in (rho, so it still passes the modulus check).
    let mut m = ini.open_value();
    let mut pk = unb64(m["kem_pk"].as_str().unwrap());
    pk[KEM_PK_LEN - 1] ^= 1;
    m["kem_pk"] = json!(b64(&pk));
    let sink = rig.raw(&bytes_of(&m)).await;
    let o2 = sink.next_json().unwrap();
    assert_eq!(
        ini.try_finish_open(&o2).err(),
        Some(keylet_ext::Error::Authentication)
    );
}

#[tokio::test]
async fn replayed_or_tampered_frame_closes() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let frame = c.ini.frame(&json!({"id": 1, "op": "status"}));
    rig.core.receive(c.id, &frame).await;
    assert!(c.sink.next().is_some());
    assert!(!c.sink.closed());
    rig.core.receive(c.id, &frame).await; // replay
    assert!(c.sink.closed());

    let mut c2 = rig.client().await;
    let f: Value =
        serde_json::from_slice(&c2.ini.frame(&json!({"id": 1, "op": "status"}))).unwrap();
    let mut ct = unb64(f["d"].as_str().unwrap());
    ct[0] ^= 1;
    rig.core
        .receive(c2.id, &bytes_of(&json!({"t": "m", "d": b64(&ct)})))
        .await;
    assert!(c2.sink.closed());
}

#[tokio::test]
async fn skipped_frame_closes() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let _ = c.ini.frame(&json!({"id": 1, "op": "status"})); // counter 0 never sent
    let f = c.ini.frame(&json!({"id": 2, "op": "status"}));
    rig.core.receive(c.id, &f).await;
    assert!(c.sink.closed());
}

// ---------------------------------------------------------------------------------------- locked

#[tokio::test]
async fn status_and_locked_errors() {
    let rig = Rig::new(false);
    let mut c = rig.client().await;
    assert_eq!(c.call("status", json!({})).await["locked"], true);
    for op in [
        "matches",
        "list",
        "item",
        "fill",
        "copy",
        "totp",
        "generate",
        "save_check",
        "save_commit",
        "passkey_candidates",
        "passkey_get",
        "passkey_create",
        "active_site",
    ] {
        let e = c
            .err(op, json!({"origin": "https://example.com", "item_id": "x"}))
            .await;
        assert_eq!(e, "locked", "{op}");
    }
    // `unlock` brings the app's UI forward and keeps working while locked.
    assert_eq!(c.call("unlock", json!({})).await["ok"], true);
    assert_eq!(*rig.ui.unlocks.lock().unwrap(), 1);

    rig.vault.set_unlocked(true);
    rig.core.lock_changed(false);
    // The session was open while locked: it hears about the unlock after its first valid frame.
    let ev = c.ini.unframe(&c.sink.next().unwrap());
    assert_eq!(ev["ev"], "unlocked");
    assert_eq!(c.call("status", json!({})).await["locked"], false);
}

#[tokio::test]
async fn lock_sends_event_then_closes_every_session() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    let mut a = rig.session(ini).await;
    let ini2 = rig.paired_browser("Chrome").await;
    let mut b = rig.session(ini2).await;
    a.call("status", json!({})).await;
    b.call("status", json!({})).await;
    rig.vault.set_unlocked(false);
    rig.core.lock_changed(true);
    for c in [&mut a, &mut b] {
        let ev = c.ini.unframe(&c.sink.next().unwrap());
        assert_eq!(ev["ev"], "locked");
        assert!(c.sink.closed());
    }
}

#[tokio::test]
async fn app_lock_state_wins_over_vault_state() {
    let rig = Rig::new(true);
    let c = rig.client().await;
    rig.core.lock_changed(true); // the app locked; the vault's own lock may lag
    assert!(c.sink.closed());
    let mut c2 = rig.client().await;
    assert_eq!(
        c2.err("matches", json!({"origin": "https://example.com"}))
            .await,
        "locked"
    );
}

#[tokio::test]
async fn removing_a_browser_closes_its_sessions() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    let pub_key = b64(&ini.public());
    let mut c = rig.session(ini).await;
    rig.core.remove_paired(&pub_key);
    assert!(c.sink.closed());
    assert!(rig.core.paired_browsers().is_empty());
    let m = c.ini.open_message();
    let s = rig.raw(&m).await;
    assert_eq!(s.next_json().unwrap()["t"], "unpaired");
}

#[tokio::test]
async fn removing_a_browser_mid_open_never_installs_the_session() {
    // ADR 0013 Phase 5 review, S3: the removal lands after `open` looked the pairing up and
    // computed the keys, before it installs the session.
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Yab").await;
    let pub_key = b64(&ini.public());
    let core = rig.core.clone();
    let k = pub_key.clone();
    rig.core.set_open_hook(move || core.remove_paired(&k));
    let m = ini.open_message();
    let s = rig.raw(&m).await;
    assert_eq!(s.next_json().unwrap()["t"], "unpaired");
    assert!(s.next().is_none());
    assert!(s.closed());
    assert!(rig.core.paired_browsers().is_empty());
}

// -------------------------------------------------------------------------------------- requests

#[tokio::test]
async fn matches_by_host() {
    let rig = Rig::new(true);
    let a = rig.add(
        "Example",
        "me@example.com",
        "p",
        "https://example.com/login",
        Some(TOTP),
    );
    rig.login("Other", "https://other.org");
    let mut c = rig.client().await;
    let r = c
        .call("matches", json!({"origin": "https://Example.com"}))
        .await;
    let items = r["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], a);
    assert_eq!(items[0]["title"], "Example");
    assert_eq!(items[0]["username"], "me@example.com");
    assert_eq!(items[0]["has_totp"], true);
    assert!(items[0].get("password").is_none());
    assert_eq!(
        c.err("matches", json!({"origin": "ftp://example.com"}))
            .await,
        "bad_request"
    );
    assert_eq!(c.err("matches", json!({})).await, "bad_request");
}

#[tokio::test]
async fn http_origin_needs_explicit_http_url() {
    let rig = Rig::new(true);
    let https = rig.add("Secure", "u", "s3cret", "https://router.test", None);
    let bare = rig.add("Bare", "u", "b", "router2.test", None);
    let plain = rig.add("Plain", "u", "p", "http://Router3.test/admin", None);
    let mut c = rig.client().await;
    async fn ids(c: &mut Client, origin: &str) -> HashSet<String> {
        let r = c.call("matches", json!({"origin": origin})).await;
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_str().unwrap().to_owned())
            .collect()
    }
    assert!(ids(&mut c, "http://router.test").await.is_empty());
    assert!(ids(&mut c, "http://router2.test").await.is_empty());
    assert_eq!(
        ids(&mut c, "http://router3.test").await,
        [plain.clone()].into()
    );
    assert_eq!(
        ids(&mut c, "https://router.test").await,
        [https.clone()].into()
    );
    assert_eq!(ids(&mut c, "https://router2.test").await, [bare].into());

    let h = "http://router.test";
    let e = c
        .err(
            "fill",
            json!({"item_id": https, "origin": h, "frame_origin": h}),
        )
        .await;
    assert_eq!(e, "no_match");
    let p = "http://router3.test";
    let r = c
        .call(
            "fill",
            json!({"item_id": plain, "origin": p, "frame_origin": p}),
        )
        .await;
    assert_eq!(r["password"], "p");
    let s = "https://router.test";
    let r = c
        .call(
            "fill",
            json!({"item_id": https, "origin": s, "frame_origin": s}),
        )
        .await;
    assert_eq!(r["password"], "s3cret");
    let e = c
        .err(
            "save_commit",
            json!({"origin": h, "username": "u", "password": "x", "item_id": https}),
        )
        .await;
    assert_eq!(e, "no_match");
}

#[tokio::test]
async fn fill_rules() {
    let rig = Rig::new(true);
    let id = rig.add(
        "Example",
        "me@example.com",
        "hunter2",
        "https://example.com",
        Some(TOTP),
    );
    let mut c = rig.client().await;
    let o = "https://example.com";

    let ok = c
        .call(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": o}),
        )
        .await;
    assert_eq!(ok["ok"], true);
    assert_eq!(ok["username"], "me@example.com");
    assert_eq!(ok["password"], "hunter2");
    assert_eq!(ok["totp"].as_str().unwrap().len(), 6);

    // Another site, without force: no_match. With force (https): allowed.
    let evil = "https://evil.test";
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": evil, "frame_origin": evil})
        )
        .await,
        "no_match"
    );
    let forced = c
        .call(
            "fill",
            json!({"item_id": id, "origin": evil, "frame_origin": evil, "force": true}),
        )
        .await;
    assert_eq!(forced["password"], "hunter2");
    // Never forced on http.
    let plain = "http://evil.test";
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": plain, "frame_origin": plain, "force": true})
        )
        .await,
        "denied"
    );
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": plain, "frame_origin": plain})
        )
        .await,
        "no_match"
    );
    // A cross-origin frame is refused, even for a matching item or with force.
    let ads = "https://ads.test";
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": ads})
        )
        .await,
        "denied"
    );
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": ads, "force": true})
        )
        .await,
        "denied"
    );
    // A frame on the same site is allowed, never forced; a lookalike or an http frame is not.
    let sub = "https://login.example.com";
    assert_eq!(
        c.call(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": sub})
        )
        .await["password"],
        "hunter2"
    );
    assert_eq!(
        c.call(
            "fill",
            json!({"item_id": id, "origin": sub, "frame_origin": sub})
        )
        .await["password"],
        "hunter2"
    );
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": sub, "force": true})
        )
        .await,
        "denied"
    );
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": "http://login.example.com"})
        )
        .await,
        "denied"
    );
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": o, "frame_origin": "https://example.com.evil.test"})
        )
        .await,
        "denied"
    );
    // Bad inputs.
    assert_eq!(
        c.err("fill", json!({"item_id": id, "origin": o})).await,
        "bad_request"
    );
    let data = "data:text/html,x";
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": data, "frame_origin": data})
        )
        .await,
        "bad_request"
    );
    rig.vault.purge(&id);
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": evil, "frame_origin": evil, "force": true})
        )
        .await,
        "not_found"
    );
    assert_eq!(
        c.err("fill", json!({"origin": o, "frame_origin": o})).await,
        "bad_request"
    );
}

#[tokio::test]
async fn list_pages_titles_only() {
    let rig = Rig::new(true);
    for i in 0..120 {
        rig.add(
            &format!("Site {i:03}"),
            "u",
            "p",
            &format!("https://s{i}.test"),
            None,
        );
    }
    let trashed = rig.login("Trashed", "https://t.test");
    rig.vault.trash(&trashed);
    let mut c = rig.client().await;
    let (mut seen, mut cursor, mut pages) = (Vec::new(), None::<String>, 0);
    loop {
        let args = cursor
            .as_ref()
            .map_or(json!({}), |cur| json!({"cursor": cur}));
        let r = c.call("list", args).await;
        let items = r["items"].as_array().unwrap();
        assert!(items.len() <= 50);
        for i in items {
            let mut keys: Vec<_> = i.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, ["id", "title"]);
            seen.push(i["id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        cursor = r.get("next").and_then(Value::as_str).map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen.len(), 120);
    assert_eq!(seen.iter().collect::<HashSet<_>>().len(), 120);

    let q = c.call("list", json!({"query": "Site 07"})).await;
    assert!(!q["items"].as_array().unwrap().is_empty());
    assert!(q.get("next").is_none());
    assert_eq!(c.err("list", json!({"cursor": "abc"})).await, "bad_request");
    assert_eq!(c.err("list", json!({"cursor": "-5"})).await, "bad_request");
    assert_eq!(c.err("list", json!({"cursor": 5})).await, "bad_request");
    assert!(
        c.call("list", json!({"cursor": "500"})).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn item_totp_copy_generate() {
    let rig = Rig::new(true);
    let with_code = rig.add("Coded", "me", "pw", "https://a.test", Some(TOTP));
    let plain = rig.add("Plain", "me", "pw2", "https://b.test", None);
    let mut c = rig.client().await;

    let item = c.call("item", json!({"item_id": with_code})).await;
    assert_eq!(item["title"], "Coded");
    assert_eq!(item["urls"], json!(["https://a.test"]));
    assert_eq!(item["has_totp"], true);
    assert_eq!(item["has_passkey"], false);
    assert!(item.get("password").is_none());
    assert_eq!(
        c.call("item", json!({"item_id": plain})).await["has_totp"],
        false
    );
    let gone = rig.login("Gone", "https://gone.test");
    rig.vault.purge(&gone);
    assert_eq!(c.err("item", json!({"item_id": gone})).await, "not_found");

    let t = c.call("totp", json!({"item_id": with_code})).await;
    assert_eq!(t["code"].as_str().unwrap().len(), 6);
    assert_eq!(t["period"], 30);
    assert!((1..=30).contains(&t["remaining"].as_i64().unwrap()));
    assert_eq!(c.err("totp", json!({"item_id": plain})).await, "not_found");

    assert_eq!(
        c.call("copy", json!({"item_id": plain, "field": "password"}))
            .await["ok"],
        true
    );
    assert_eq!(
        c.call("copy", json!({"item_id": with_code, "field": "totp"}))
            .await["ok"],
        true
    );
    {
        let copies = rig.ui.copies.lock().unwrap();
        assert_eq!(copies[0], "password:pw2");
        assert_eq!(copies[1].split_once(':').unwrap().0, "totp");
        assert_eq!(copies.len(), 2);
    }
    assert_eq!(
        c.err("copy", json!({"item_id": plain, "field": "totp"}))
            .await,
        "not_found"
    );
    assert_eq!(
        c.err("copy", json!({"item_id": plain, "field": "notes"}))
            .await,
        "bad_request"
    );
    assert_eq!(rig.ui.copies.lock().unwrap().len(), 2);

    assert_eq!(
        c.call("generate", json!({})).await["password"]
            .as_str()
            .unwrap()
            .len(),
        20
    );
    assert_eq!(c.err("frobnicate", json!({})).await, "bad_request");
    // A request without an integer id still gets an answer with a null id.
    let f = c.ini.frame(&json!({"op": "status"}));
    c.core.receive(c.id, &f).await;
    let r = c.ini.unframe(&c.sink.next().unwrap());
    assert_eq!(
        (r["id"].clone(), r["err"].as_str()),
        (Value::Null, Some("bad_request"))
    );
}

#[tokio::test]
async fn save_check_and_commit() {
    let rig = Rig::new(true);
    let existing = rig.add("Example", "sam", "old-pass", "https://example.com", None);
    let mut c = rig.client().await;
    let o = "https://example.com";

    assert_eq!(
        c.call(
            "save_check",
            json!({"origin": o, "username": "sam", "password": "old-pass"})
        )
        .await["state"],
        "same"
    );
    let changed = c
        .call(
            "save_check",
            json!({"origin": o, "username": "sam", "password": "new-pass"}),
        )
        .await;
    assert_eq!(changed["state"], "changed");
    assert_eq!(changed["item_id"], existing);
    let fresh = c
        .call(
            "save_check",
            json!({"origin": o, "username": "alex", "password": "x"}),
        )
        .await;
    assert_eq!(fresh["state"], "new");
    assert!(fresh.get("item_id").is_none());

    let upd = c.call("save_commit", json!({"origin": o, "username": "ignored", "password": "new-pass", "item_id": existing})).await;
    assert_eq!(upd["item_id"], existing);
    let rec = rig.vault.item(&existing);
    assert_eq!(
        (
            rec.password.as_str(),
            rec.username.as_str(),
            rec.title.as_str()
        ),
        ("new-pass", "sam", "Example")
    );
    assert_eq!(rec.urls, ["https://example.com"]);
    let other = rig.login("Other", "https://other.org");
    let e = c
        .err(
            "save_commit",
            json!({"origin": o, "username": "sam", "password": "p", "item_id": other}),
        )
        .await;
    assert_eq!(e, "no_match");
    assert_ne!(rig.vault.password_of(&other), "p");

    let made = c
        .call(
            "save_commit",
            json!({"origin": "https://www.shop.test/cart", "username": "alex", "password": "pw1"}),
        )
        .await;
    let n = rig.vault.item(made["item_id"].as_str().unwrap());
    assert_eq!(
        (n.title.as_str(), n.username.as_str(), n.password.as_str()),
        ("shop.test", "alex", "pw1")
    );
    assert_eq!(n.urls, ["https://www.shop.test"]);
    assert_eq!(
        c.err(
            "save_commit",
            json!({"origin": o, "username": "a", "password": ""})
        )
        .await,
        "bad_request"
    );
}

// ------------------------------------------------------------------------------- passkeys (7)

const ORIGIN: &str = "https://example.com";

fn hash() -> String {
    b64(&rand::<32>())
}

fn create_args(origin: &str, top: Option<&str>, rp: &str, exclude: &[String], user: &str) -> Value {
    let mut a = json!({
        "origin": origin, "rp": {"id": rp, "name": "Example"},
        "user": {"id": b64(user.as_bytes()), "name": user, "display_name": "Alice A."},
        "algorithms": [-7, -257], "client_data_hash": hash(), "exclude_credentials": exclude,
        "uv_required": false,
    });
    if let Some(t) = top {
        a["top_origin"] = json!(t);
    }
    a
}

fn list_args(origin: &str, top: Option<&str>, rp: &str) -> Value {
    let mut a = json!({"origin": origin, "rp_id": rp, "allow_credentials": []});
    if let Some(t) = top {
        a["top_origin"] = json!(t);
    }
    a
}

#[tokio::test]
async fn passkey_create_then_candidates_then_get() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let made = c
        .call(
            "passkey_create",
            create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice"),
        )
        .await;
    assert_eq!(made["ok"], true);
    let item_id = made["item_id"].as_str().unwrap().to_owned();
    let cred = made["credential_id"].as_str().unwrap().to_owned();
    for k in [
        "authenticator_data",
        "attestation_object",
        "public_key_spki_der",
    ] {
        assert!(!made[k].as_str().unwrap().is_empty(), "{k}");
    }
    assert_eq!(made["algorithm"], -7);

    let cands = c
        .call(
            "passkey_candidates",
            list_args(ORIGIN, Some(ORIGIN), "example.com"),
        )
        .await;
    let items = cands["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["item_id"], item_id);
    assert_eq!(items[0]["credential_id"], cred);
    assert_eq!(items[0]["user_name"], "alice");
    assert!(items[0]["title"].is_string());

    let mut other = list_args(ORIGIN, Some(ORIGIN), "example.com");
    other["allow_credentials"] = json!([b64(&rand::<16>())]);
    assert!(
        c.call("passkey_candidates", other).await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    assert!(rig.usage.entry(&item_id).is_none());
    let got = c
        .call(
            "passkey_get",
            json!({
                "origin": ORIGIN, "top_origin": ORIGIN, "rp_id": "example.com", "item_id": item_id,
                "client_data_hash": hash(), "uv_required": true,
            }),
        )
        .await;
    assert_eq!(got["ok"], true);
    assert_eq!(got["credential_id"], cred);
    for k in ["authenticator_data", "signature", "user_handle"] {
        assert!(!got[k].as_str().unwrap().is_empty(), "{k}");
    }
    assert_eq!(unb64(got["user_handle"].as_str().unwrap()), b"alice");
    // A successful sign-in counts as a use.
    assert_eq!(rig.usage.entry(&item_id).unwrap().count, 1);
}

#[tokio::test]
async fn excluded_credential_is_exists() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let made = c
        .call(
            "passkey_create",
            create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice"),
        )
        .await;
    let cred = made["credential_id"].as_str().unwrap().to_owned();
    let e = c
        .err(
            "passkey_create",
            create_args(ORIGIN, Some(ORIGIN), "example.com", &[cred], "bob"),
        )
        .await;
    assert_eq!(e, "exists");
    let after = c
        .call(
            "passkey_candidates",
            list_args(ORIGIN, Some(ORIGIN), "example.com"),
        )
        .await;
    assert_eq!(after["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn wrong_origin_is_a_security_error() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let made = c
        .call(
            "passkey_create",
            create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice"),
        )
        .await;
    let item_id = made["item_id"].as_str().unwrap().to_owned();
    let evil = "https://evil.com";
    for (op, args) in [
        (
            "passkey_candidates",
            list_args(evil, Some(evil), "example.com"),
        ),
        (
            "passkey_create",
            create_args(evil, Some(evil), "example.com", &[], "alice"),
        ),
        (
            "passkey_get",
            json!({"origin": evil, "top_origin": evil, "rp_id": "example.com",
            "item_id": item_id, "client_data_hash": hash()}),
        ),
    ] {
        let r = c.call(op, args).await;
        assert_eq!(r["ok"], false, "{op}");
        assert_eq!(r["err"], "bad_request", "{op}");
        assert_eq!(r["security"], true, "{op}");
    }
    let sub = "https://login.example.com";
    assert_eq!(
        c.call(
            "passkey_candidates",
            list_args(sub, Some(sub), "example.com")
        )
        .await["ok"],
        true
    );
    let plain = "http://example.com";
    let r = c
        .call(
            "passkey_candidates",
            list_args(plain, Some(plain), "example.com"),
        )
        .await;
    assert_eq!(r["err"], "bad_request");
    assert_eq!(r["security"], true);
}

#[tokio::test]
async fn cross_origin_is_refused() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let r = c
        .call(
            "passkey_candidates",
            list_args(ORIGIN, Some("https://other.com"), "example.com"),
        )
        .await;
    assert_eq!(
        (r["ok"].clone(), r["err"].clone()),
        (json!(false), json!("bad_request"))
    );
    let create = c
        .call(
            "passkey_create",
            create_args(
                ORIGIN,
                Some("https://other.com"),
                "example.com",
                &[],
                "alice",
            ),
        )
        .await;
    assert_eq!(create["err"], "bad_request");
    // A top origin that is not http(s) is a plain bad request.
    let r = c
        .call(
            "passkey_candidates",
            list_args(ORIGIN, Some("file:///x"), "example.com"),
        )
        .await;
    assert_eq!(r["err"], "bad_request");
    assert!(r.get("security").is_none());
}

#[tokio::test]
async fn get_needs_the_item_among_the_candidates() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    c.call(
        "passkey_create",
        create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice"),
    )
    .await;
    let plain_login = rig.login("No passkey here", "https://example.com");
    let args = |id: &str| {
        json!({"origin": ORIGIN, "top_origin": ORIGIN, "rp_id": "example.com",
        "item_id": id, "client_data_hash": hash()})
    };
    assert_eq!(c.err("passkey_get", args(&plain_login)).await, "no_match");
    assert_eq!(c.err("passkey_get", args("00")).await, "no_match");
    let o = "https://other.org";
    let c2 = c
        .call(
            "passkey_create",
            create_args(o, Some(o), "other.org", &[], "alice"),
        )
        .await;
    assert_eq!(
        c.err("passkey_get", args(c2["item_id"].as_str().unwrap()))
            .await,
        "no_match"
    );
    assert_eq!(
        c.err(
            "passkey_get",
            json!({"origin": ORIGIN, "rp_id": "example.com"})
        )
        .await,
        "bad_request"
    );
    assert!(rig.usage.all().is_empty());
}

#[tokio::test]
async fn passkey_malformed_requests() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    assert_eq!(
        c.err("passkey_create", json!({"origin": ORIGIN})).await,
        "bad_request"
    );
    let mut bad = create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice");
    bad["client_data_hash"] = json!("AAAA"); // not 32 bytes
    assert_eq!(c.err("passkey_create", bad).await, "bad_request");
    let mut no_algs = create_args(ORIGIN, Some(ORIGIN), "example.com", &[], "alice");
    no_algs["algorithms"] = json!([-999]);
    assert_eq!(c.err("passkey_create", no_algs).await, "bad_request");
}

// ------------------------------------------------------------------------------------ usage (8)

#[tokio::test]
async fn fill_and_copy_record_usage() {
    let rig = Rig::new(true);
    let id = rig.add("Example", "me", "hunter2", "https://example.com", None);
    let mut c = rig.client().await;
    let o = "https://example.com";
    let evil = "https://evil.test";
    // A refused fill is not a use.
    assert_eq!(
        c.err(
            "fill",
            json!({"item_id": id, "origin": evil, "frame_origin": evil})
        )
        .await,
        "no_match"
    );
    assert!(rig.usage.entry(&id).is_none());
    c.call(
        "fill",
        json!({"item_id": id, "origin": o, "frame_origin": o}),
    )
    .await;
    assert_eq!(rig.usage.entry(&id).unwrap().count, 1);
    c.call("copy", json!({"item_id": id, "field": "password"}))
        .await;
    assert_eq!(rig.usage.entry(&id).unwrap().count, 2);
    assert_eq!(rig.ui.copies.lock().unwrap().len(), 1);
    assert_eq!(
        c.err("copy", json!({"item_id": id, "field": "totp"})).await,
        "not_found"
    );
    assert_eq!(rig.usage.entry(&id).unwrap().count, 2);
}

// ----------------------------------------------------------------------------- active site (8)

async fn report(c: &mut Client, origin: Value, focused: bool, title: &str) {
    let r = c
        .call(
            "active_site",
            json!({"origin": origin, "focused": focused, "title": title}),
        )
        .await;
    assert_eq!(r["ok"], true);
    let mut keys: Vec<_> = r.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["id", "ok"]);
}

#[tokio::test]
async fn reports_store_and_resolve() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    assert!(rig.core.current_site().is_none());

    report(
        &mut c,
        json!("https://github.com/login?x=1"),
        true,
        &"Ã©".repeat(300),
    )
    .await;
    let site = rig.core.current_site().unwrap();
    assert_eq!(site.host(), "github.com");
    assert_eq!(site.origin.string(), "https://github.com");
    assert_eq!(site.browser_name, "Yab");
    assert_eq!(site.title.chars().count(), 120);

    for origin in [
        json!("chrome://settings"),
        json!("about:blank"),
        Value::Null,
        json!("garbage"),
        json!("https://u:p@x.com"),
    ] {
        report(&mut c, origin, true, "T").await;
        assert!(rig.core.current_site().is_none());
    }
    c.call("active_site", json!({"focused": true})).await;
    assert!(rig.core.current_site().is_none());
    // Wrong types are ignored rather than trusted.
    let weird = c
        .call(
            "active_site",
            json!({"origin": "https://a.com", "focused": "yes", "title": 5}),
        )
        .await;
    assert_eq!(weird["ok"], true);
    // `focused` that is not a bool counts as not focused: the report only lasts the 2 s grace.
    assert_eq!(rig.core.current_site().unwrap().host(), "a.com");
    rig.advance(3.0);
    assert!(rig.core.current_site().is_none());
}

#[tokio::test]
async fn two_second_rule() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    report(&mut c, json!("https://github.com"), true, "T").await;
    rig.advance(60.0);
    assert_eq!(rig.core.current_site().unwrap().host(), "github.com"); // still focused

    report(&mut c, json!("https://github.com"), false, "T").await;
    rig.advance(1.9);
    assert_eq!(rig.core.current_site().unwrap().host(), "github.com");
    rig.advance(0.2);
    assert!(rig.core.current_site().is_none()); // 2.1 s
}

#[tokio::test]
async fn most_recently_reported_connection_wins() {
    let rig = Rig::new(true);
    let ini = rig.paired_browser("Yab").await;
    let mut yab = rig.session(ini).await;
    let ini = rig.paired_browser("Chrome").await;
    let mut chrome = rig.session(ini).await;
    report(&mut yab, json!("https://a.example"), true, "T").await;
    rig.advance(1.0);
    report(&mut chrome, json!("https://b.example"), true, "T").await;
    assert_eq!(rig.core.current_site().unwrap().browser_name, "Chrome");
    rig.advance(1.0);
    report(&mut yab, json!("https://c.example"), true, "T").await;
    let s = rig.core.current_site().unwrap();
    assert_eq!((s.browser_name.as_str(), s.host()), ("Yab", "c.example"));

    rig.advance(5.0);
    report(&mut chrome, json!("https://b.example"), false, "T").await;
    assert_eq!(rig.core.current_site().unwrap().browser_name, "Chrome"); // just lost focus: still the latest
    rig.advance(3.0);
    assert_eq!(rig.core.current_site().unwrap().browser_name, "Yab");

    // A closed connection takes its site with it.
    rig.core.disconnect(yab.id);
    assert!(rig.core.current_site().is_none());
}

#[tokio::test]
async fn request_fill_sends_a_sealed_event() {
    let rig = Rig::new(true);
    let id = rig.login("GitHub", "https://github.com");
    let mut c = rig.client().await;
    report(&mut c, json!("https://github.com/x"), true, "T").await;
    let site = rig.core.current_site().unwrap();
    assert!(rig.core.request_fill(&id, &site));
    let ev = c.ini.unframe(&c.sink.next().unwrap());
    assert_eq!(ev["ev"], "fill");
    assert_eq!(ev["item_id"], id);
    assert_eq!(ev["origin"], "https://github.com");
    assert!(ev.get("id").is_none());

    rig.core.disconnect(c.id);
    assert!(!rig.core.request_fill(&id, &site));
}

#[tokio::test]
async fn site_sections_from_the_vault() {
    let rig = Rig::new(true);
    let gh = rig.add("GitHub", "me", "p", "https://github.com/login", None);
    let amazon_com = rig.add("Amazon", "me", "p", "https://www.amazon.com", None);
    rig.add("Bank", "me", "p", "https://bank.example", None);
    let mut c = rig.client().await;
    let ids = |rows: &[SiteRow]| rows.iter().map(|r| r.item.id.clone()).collect::<Vec<_>>();

    report(&mut c, json!("https://github.com"), true, "T").await;
    let mut s = rig
        .core
        .site_sections(&rig.core.current_site().unwrap())
        .unwrap();
    assert_eq!(ids(&s.exact), std::slice::from_ref(&gh));
    assert!(s.similar.is_empty());

    // amazon.de: no suffix matching in core, so Amazon (amazon.com) is "similar".
    report(&mut c, json!("https://www.amazon.de"), true, "T").await;
    s = rig
        .core
        .site_sections(&rig.core.current_site().unwrap())
        .unwrap();
    assert!(s.exact.is_empty());
    assert_eq!(ids(&s.similar), [amazon_com]);

    // http origin: https-saved logins are neither exact nor hidden from "similar".
    report(&mut c, json!("http://github.com"), true, "T").await;
    s = rig
        .core
        .site_sections(&rig.core.current_site().unwrap())
        .unwrap();
    assert!(s.exact.is_empty());
    assert_eq!(ids(&s.similar), [gh]);

    // Locked: an error, not an empty list.
    rig.core.lock_changed(true);
    let site = BrowserSite {
        connection_id: 1,
        browser_name: "x".into(),
        origin: ExtensionOrigin::parse("https://github.com").unwrap(),
        title: String::new(),
    };
    assert_eq!(rig.core.site_sections(&site), Err(BridgeError::Locked));
}

// ---------------------------------------------------------------------------- agent bridge (ADR 0009)

type AgentCall = (ConnId, String, String, Vec<String>, i64);

#[derive(Default)]
struct FakeAgent {
    released: Mutex<Vec<AgentCall>>,
    results: Mutex<Vec<(ConnId, String, bool, String)>>,
    refuse: Mutex<Option<String>>,
}

impl AgentHandler for FakeAgent {
    fn release(
        &self,
        conn: ConnId,
        call_id: &str,
        origin: &str,
        actions: &[String],
        tab_id: i64,
    ) -> AgentRelease {
        self.released.lock().unwrap().push((
            conn,
            call_id.to_owned(),
            origin.to_owned(),
            actions.to_vec(),
            tab_id,
        ));
        match self.refuse.lock().unwrap().clone() {
            Some(code) => AgentRelease::Refused(code),
            None => AgentRelease::Secret {
                username: Zeroizing::new("ana".into()),
                password: Zeroizing::new("agent-pw".into()),
                totp: Zeroizing::new(String::new()),
            },
        }
    }
    fn result(&self, conn: ConnId, call_id: &str, filled: bool, reason: &str) {
        self.results
            .lock()
            .unwrap()
            .push((conn, call_id.to_owned(), filled, reason.to_owned()));
    }
}

#[tokio::test]
async fn agent_ops_are_refused_without_a_handler_and_forwarded_with_one() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    let ask = json!({"call_id": "c1", "origin": "https://github.com", "actions": ["https://github.com"], "tab_id": 12});
    assert_eq!(c.err("agent_fill", ask.clone()).await, "bad_request");
    assert_eq!(
        c.err("agent_result", json!({"call_id": "c1", "filled": true}))
            .await,
        "bad_request"
    );

    let agent = Arc::new(FakeAgent::default());
    rig.core.set_agent_handler(Some(agent.clone()));
    let r = c.call("agent_fill", ask.clone()).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        (&r["username"], &r["password"], &r["totp"]),
        (&json!("ana"), &json!("agent-pw"), &json!(""))
    );
    assert_eq!(
        agent.released.lock().unwrap()[0],
        (
            c.id,
            "c1".to_owned(),
            "https://github.com".to_owned(),
            vec!["https://github.com".to_owned()],
            12
        ),
        "the handler hears which connection asked"
    );
    // `actions` is required: a build that doesn't report the form's targets can't skip the check.
    let mut no_actions = ask.clone();
    no_actions.as_object_mut().unwrap().remove("actions");
    assert_eq!(c.err("agent_fill", no_actions).await, "bad_request");
    let mut bad_actions = ask.clone();
    bad_actions["actions"] = json!(["https://github.com", 7]);
    assert_eq!(c.err("agent_fill", bad_actions).await, "bad_request");
    let mut no_tab = ask.clone();
    no_tab.as_object_mut().unwrap().remove("tab_id");
    assert_eq!(c.err("agent_fill", no_tab).await, "bad_request");
    assert_eq!(agent.released.lock().unwrap().len(), 1);

    // A refusal's code reaches the extension; anything unexpected is plain `denied`.
    for (code, shown) in [
        ("form_refused", "form_refused"),
        ("not_found", "not_found"),
        ("locked", "locked"),
        ("denied", "denied"),
        ("refused", "denied"),
        ("../../x", "denied"),
    ] {
        *agent.refuse.lock().unwrap() = Some(code.into());
        assert_eq!(c.err("agent_fill", ask.clone()).await, shown, "{code}");
    }

    let r = c
        .call(
            "agent_result",
            json!({"call_id": "c1", "filled": false, "reason": "no_tab"}),
        )
        .await;
    assert_eq!(r["ok"], true);
    assert_eq!(
        agent.results.lock().unwrap()[0],
        (c.id, "c1".to_owned(), false, "no_tab".to_owned())
    );
    assert_eq!(
        c.err("agent_result", json!({"call_id": "c1"})).await,
        "bad_request",
        "`filled` is required"
    );

    // Locked: the app answers `locked` before any handler is asked.
    let asked = agent.released.lock().unwrap().len();
    rig.core.lock_changed(true);
    let ev = c.ini.unframe(&c.sink.next().unwrap());
    assert_eq!(ev["ev"], "locked");
    assert!(c.sink.closed(), "a lock ends the sessions");
    let mut c2 = rig.client().await;
    assert_eq!(c2.err("agent_fill", ask).await, "locked");
    assert_eq!(agent.released.lock().unwrap().len(), asked);
    rig.core.set_agent_handler(None);
}

#[tokio::test]
async fn agent_target_is_the_focused_confirmed_session_on_that_exact_origin() {
    let rig = Rig::new(true);
    let mut a = rig.client().await;
    let mut b = rig.client().await;
    assert!(rig.core.agent_target("https://github.com").is_none());

    report(&mut a, json!("https://github.com/x"), false, "T").await;
    let t = rig.core.agent_target("https://github.com").unwrap();
    assert_eq!(t.connection, a.id);
    assert!(!t.automated);

    // The most recent report wins, a focused window beats an unfocused one.
    rig.advance(1.0);
    report(&mut b, json!("https://github.com/y"), true, "T").await;
    assert_eq!(
        rig.core
            .agent_target("https://github.com")
            .unwrap()
            .connection,
        b.id
    );
    rig.advance(1.0);
    report(&mut a, json!("https://github.com/z"), false, "T").await;
    assert_eq!(
        rig.core
            .agent_target("https://github.com")
            .unwrap()
            .connection,
        b.id,
        "focused first"
    );

    // Exact origin: no scheme, port or subdomain looseness.
    for other in [
        "http://github.com",
        "https://gist.github.com",
        "https://github.com:8443",
        "https://www.github.com",
    ] {
        assert!(rig.core.agent_target(other).is_none(), "{other}");
    }

    // Only a confirmed session counts, and a gone one doesn't.
    let ini = rig.paired_browser("Other").await;
    let unconfirmed = rig.session(ini).await;
    assert!(unconfirmed.sink.count() > 0);
    assert_eq!(
        rig.core
            .agent_target("https://github.com")
            .unwrap()
            .connection,
        b.id
    );
    rig.core.disconnect(b.id);
    assert_eq!(
        rig.core
            .agent_target("https://github.com")
            .unwrap()
            .connection,
        a.id
    );
    rig.core.disconnect(a.id);
    assert!(rig.core.agent_target("https://github.com").is_none());
}

#[tokio::test]
async fn agent_target_carries_the_hosts_automation_report() {
    let rig = Rig::new(true);
    let mut ini = rig.paired_browser("Chrome").await;
    let sink = Arc::new(TestSink::default());
    let id = rig.core.connect(sink.clone());
    rig.core
        .receive(id, br#"{"t":"host","v":1,"automation":true}"#)
        .await;
    let m = ini.open_message();
    rig.core.receive(id, &m).await;
    ini.finish_open(&sink.next_json().unwrap());
    let mut c = Client {
        core: rig.core.clone(),
        ini,
        sink,
        id,
        counter: 0,
    };
    report(&mut c, json!("https://github.com"), true, "T").await;
    let t = rig.core.agent_target("https://github.com").unwrap();
    assert_eq!(t.connection, id);
    assert!(t.automated);
}

#[tokio::test]
async fn send_agent_fill_is_a_sealed_event_for_a_confirmed_unlocked_session() {
    let rig = Rig::new(true);
    let mut c = rig.client().await;
    report(&mut c, json!("https://github.com"), true, "T").await;
    assert!(
        rig.core
            .send_agent_fill(c.id, "call-1", "https://github.com", "login")
    );
    let ev = c.ini.unframe(&c.sink.next().unwrap());
    assert_eq!(
        ev,
        json!({"ev": "agent", "call": "fill", "call_id": "call-1", "origin": "https://github.com", "kind": "login"})
    );
    assert!(
        !rig.core
            .send_agent_fill(9999, "x", "https://github.com", "login")
    );
    let ini = rig.paired_browser("Other").await;
    let unconfirmed = rig.session(ini).await;
    assert!(
        !rig.core
            .send_agent_fill(unconfirmed.id, "x", "https://github.com", "login")
    );
    rig.core.lock_changed(true);
    assert!(
        !rig.core
            .send_agent_fill(c.id, "x", "https://github.com", "login")
    );
}

// ------------------------------------------------------------------------------------ transport

mod transport {
    use super::*;
    use crate::server::{MAX_INBOUND_FRAME, read_frame, serve_stream};
    use tokio::io::{AsyncWriteExt, DuplexStream};

    async fn send(w: &mut DuplexStream, json: &[u8]) {
        let mut buf = (json.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(json);
        w.write_all(&buf).await.unwrap();
    }

    async fn next(w: &mut DuplexStream) -> Option<Value> {
        let f = read_frame(w, 1 << 20).await.ok().flatten()?;
        serde_json::from_slice(&f).ok()
    }

    #[tokio::test]
    async fn pairs_over_a_framed_stream() {
        let rig = Rig::new(true);
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_stream(rig.core.clone(), server));
        let mut ini = Ini::new();
        send(&mut client, &ini.pair1("Yab")).await;
        assert_eq!(next(&mut client).await.unwrap()["t"], "pair2");
        assert_eq!(next(&mut client).await.unwrap()["ok"], true);
        // An unknown message type closes the connection.
        send(&mut client, &bytes_of(&json!({"t": "nope"}))).await;
        assert!(next(&mut client).await.is_none());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn oversize_frame_closes() {
        let rig = Rig::new(true);
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_stream(rig.core.clone(), server));
        let len = u32::try_from(MAX_INBOUND_FRAME + 1).unwrap();
        client.write_all(&len.to_be_bytes()).await.unwrap();
        assert!(next(&mut client).await.is_none());
        task.await.unwrap();
        assert_eq!(MAX_INBOUND_FRAME, 65_536);
    }

    #[tokio::test]
    async fn lock_closes_the_stream_after_the_event() {
        let rig = Rig::new(true);
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_stream(rig.core.clone(), server));
        let mut ini = Ini::new();
        send(&mut client, &ini.pair1("Yab")).await;
        let p2 = next(&mut client).await.unwrap();
        ini.take_pair2(&p2);
        next(&mut client).await;
        send(&mut client, &ini.open_message()).await;
        let o2 = next(&mut client).await.unwrap();
        ini.finish_open(&o2);
        send(&mut client, &ini.frame(&json!({"id": 1, "op": "status"}))).await;
        let r = next(&mut client).await.unwrap();
        assert_eq!(ini.unframe(&bytes_of(&r))["ok"], true);
        rig.core.lock_changed(true);
        let ev = next(&mut client).await.unwrap();
        assert_eq!(ini.unframe(&bytes_of(&ev))["ev"], "locked");
        assert!(next(&mut client).await.is_none());
        task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_socket_start_stale_file_and_second_server() {
        use interprocess::local_socket::tokio::{Stream, prelude::*};
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new(true);
        // Short paths: sun_path is only 104 bytes on macOS.
        let tmp = tempfile::Builder::new()
            .prefix("kx-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = tmp.path().join("keylet").join("kx.sock");
        let cfg = ServerConfig {
            name: SocketName::File(path.clone()),
            user_sid: None,
        };

        // A stale file (nobody listening) is replaced.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        let server = start(rig.core.clone(), cfg.clone()).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        // A second server does not steal a live socket.
        assert!(matches!(
            start(rig.core.clone(), cfg.clone()),
            Err(StartError::AlreadyRunning)
        ));
        assert!(path.exists());
        // A path that cannot fit sun_path is refused.
        let long = ServerConfig {
            name: SocketName::File(format!("/tmp/{}/kx.sock", "x".repeat(120)).into()),
            user_sid: None,
        };
        assert!(matches!(
            start(rig.core.clone(), long),
            Err(StartError::PathTooLong)
        ));

        // Pair over the real socket.
        let mut conn = Stream::connect(cfg.name.to_name().unwrap()).await.unwrap();
        let mut ini = Ini::new();
        let m = ini.pair1("Yab");
        let mut buf = (m.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(&m);
        conn.write_all(&buf).await.unwrap();
        let p2 = read_frame(&mut conn, 1 << 20).await.unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&p2).unwrap()["t"], "pair2");
        let p3 = read_frame(&mut conn, 1 << 20).await.unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&p3).unwrap()["ok"], true);

        // An oversize frame closes the connection.
        conn.write_all(&[0, 1, 0, 1]).await.unwrap();
        assert!(
            read_frame(&mut conn, 1 << 20)
                .await
                .ok()
                .flatten()
                .is_none()
        );

        server.stop();
        assert!(!path.exists());
    }
}

// ------------------------------------------------------------------ preferences (section 9)

#[tokio::test]
async fn prefs_answers_with_defaults_even_while_locked() {
    let rig = Rig::new(false);
    let mut c = rig.client().await;
    let r = c.call("prefs", json!({})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["blocked"], json!([]));
    assert_eq!(r["show_list"], true);
    // Every other data op is still refused while locked.
    assert_eq!(c.err("list", json!({})).await, "locked");
}

#[tokio::test]
async fn prefs_reports_what_the_app_set_and_tells_confirmed_sessions() {
    let rig = Rig::new(true);
    let mut a = rig.client().await;
    a.call("status", json!({})).await; // the first valid frame confirms the session
    let ini = rig.paired_browser("Chrome").await;
    let b = rig.session(ini).await; // never sent a frame: not confirmed

    let p = ExtensionPreferences {
        blocked_sites: vec!["example.com".into(), "bank.co.uk".into()],
        show_list_on_focus: false,
    };
    rig.core.set_preferences(p.clone());
    let ev = a.ini.unframe(&a.sink.next().unwrap());
    assert_eq!(ev["ev"], "prefs");
    assert_eq!(
        b.sink.count(),
        1,
        "an unconfirmed session hears nothing (only its open2)"
    );
    let r = a.call("prefs", json!({})).await;
    assert_eq!(r["blocked"], json!(["example.com", "bank.co.uk"]));
    assert_eq!(r["show_list"], false);
    assert_eq!(rig.core.preferences(), p);

    // The same settings again are not news.
    let sent = a.sink.count();
    rig.core.set_preferences(p);
    assert_eq!(a.sink.count(), sent);
    // Matching the extension runs on that reply is the shared vector (prefs.rs).
    assert!(blocked_sites::is_blocked(
        "login.example.com",
        &rig.core.preferences().blocked_sites
    ));
}
