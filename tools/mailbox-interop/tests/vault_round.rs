//! `keylet-vault`'s sans-IO sync round against the real Keylet Sync server, in-process: two
//! vaults that are never online together converge through the mailbox.

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request},
};
use http_body_util::BodyExt;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tower::ServiceExt;
use keylet_crypto::random_bytes;
use keylet_sync_server::{Config, Server};
use keylet_vault::{
    DeviceKeys, HttpMethod, HttpRequest, HttpResponse, ItemData, KdfParams, LockedVault, Login,
    SyncReport, SyncRound, UnlockedVault, Vault, Welcome, device_record,
};

const PW: &str = "correct horse battery staple";
const URL: &str = "http://sync.test";
const POW_BITS: u32 = 6;

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
}

struct Net {
    app: Router,
    srv: Arc<Server>,
    mbids: Mutex<BTreeSet<[u8; 16]>>,
}

fn setup() -> Net {
    let mut c = Config::new([7u8; 32]);
    c.pow_bits = POW_BITS;
    c.rate_burst = 1_000_000;
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let srv = Server::open(
        ":memory:",
        c,
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .unwrap();
    Net {
        app: srv.clone().router(),
        srv,
        mbids: Default::default(),
    }
}

fn unhex(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

impl Net {
    async fn exec(&self, q: HttpRequest) -> HttpResponse {
        if let Some(rest) = q.url.split("/v1/mb/").nth(1) {
            self.mbids
                .lock()
                .unwrap()
                .insert(unhex(rest.split(['/', '?']).next().unwrap()));
        }
        let uri = q.url.strip_prefix(URL).expect("url under the server");
        let method = match q.method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
        };
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in &q.headers {
            b = b.header(k, v);
        }
        let mut req = b.body(Body::from(q.body)).unwrap();
        let peer: SocketAddr = "203.0.113.7:4000".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        HttpResponse {
            status: parts.status.as_u16(),
            headers: parts
                .headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
                .collect(),
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        }
    }

    /// One full round of `v`, driven the way a platform would.
    async fn round(&self, v: &mut UnlockedVault) -> SyncReport {
        let mut r = SyncRound::new(URL).unwrap().with_pow_bits(POW_BITS);
        while let Some(q) = r.next_request(v).unwrap() {
            let resp = self.exec(q).await;
            r.handle_response(v, resp).unwrap();
        }
        let rep = r.report();
        assert!(rep.finished);
        rep
    }

    fn stored_bytes(&self) -> u64 {
        self.mbids
            .lock()
            .unwrap()
            .iter()
            .filter_map(|m| self.srv.mailbox_bytes(m))
            .sum()
    }

    /// Alternating rounds until a whole pass uploads nothing.
    async fn settle(&self, devs: &mut [&mut UnlockedVault]) {
        for _ in 0..8 {
            let mut uploaded = 0;
            for d in devs.iter_mut() {
                uploaded += self.round(d).await.segments_uploaded;
            }
            if uploaded == 0 {
                return;
            }
        }
        panic!("did not settle");
    }
}

fn login(title: &str) -> Login {
    let mut l = Login::new(title, "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l
}

fn titles(v: &UnlockedVault) -> Vec<String> {
    let mut t: Vec<String> = v.list().into_iter().map(|s| s.title).collect();
    t.sort();
    t
}

fn title_of(v: &UnlockedVault, id: &[u8; 16]) -> String {
    match &v.get(id).unwrap().data {
        ItemData::Login(l) => l.title.clone(),
        #[allow(unreachable_patterns)]
        _ => panic!("not a login"),
    }
}

fn pair(dir: &Path) -> (UnlockedVault, UnlockedVault) {
    let c = Vault::create_with_params(&dir.join("a.db"), PW, params(), keys(1), None).unwrap();
    let mut a = c.vault;
    let rec = device_record(&keys(2), random_bytes().unwrap(), params());
    let s = a.sponsor(PW, rec).unwrap();
    let w = Welcome::decode(&s.welcome).unwrap();
    let b = Vault::join_with_params(&dir.join("b.db"), &w, PW, params(), keys(2), &s.export.wire)
        .unwrap();
    (a, b)
}

#[tokio::test]
async fn never_overlapping_devices_converge_and_the_server_empties() {
    let dir = tempfile::tempdir().unwrap();
    let net = setup();
    let (mut a, mut b) = pair(dir.path());

    let id = a.add(login("from a")).unwrap();
    net.round(&mut a).await;
    let rb = net.round(&mut b).await;
    assert!(rb.segments_downloaded >= 1 && rb.records_received >= 1);
    assert_eq!(titles(&b), ["from a"]);

    let mut l = login("edited by b");
    l.password = "pw1".into();
    b.update(&id, l).unwrap();
    net.round(&mut b).await;
    net.round(&mut a).await;
    assert_eq!(title_of(&a, &id), "edited by b");

    net.settle(&mut [&mut a, &mut b]).await;
    assert_eq!(titles(&a), titles(&b));
    assert!(!net.mbids.lock().unwrap().is_empty());
    assert_eq!(net.stored_bytes(), 0, "every segment was acked and deleted");
}

#[tokio::test]
async fn a_relocked_device_keeps_its_cursors() {
    let dir = tempfile::tempdir().unwrap();
    let net = setup();
    let (mut a, b0) = pair(dir.path());
    let mut b = b0;

    a.add(login("one")).unwrap();
    net.round(&mut a).await;
    net.round(&mut b).await;
    let mut b = relock(b);
    a.add(login("two")).unwrap();
    net.round(&mut a).await;
    net.round(&mut b).await;
    assert_eq!(titles(&b), ["one", "two"]);
    let mut b = relock(b);
    b.add(login("three")).unwrap();
    net.settle(&mut [&mut a, &mut b]).await;
    assert_eq!(titles(&a), ["one", "three", "two"]);
    assert_eq!(titles(&a), titles(&b));
    assert_eq!(net.stored_bytes(), 0);
}

fn relock(v: UnlockedVault) -> UnlockedVault {
    let path = v.path().to_owned();
    drop(v.lock());
    LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(2))
        .unwrap()
}

#[tokio::test]
async fn a_password_change_reaches_the_other_device_through_the_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let net = setup();
    let (mut a, mut b) = pair(dir.path());
    net.settle(&mut [&mut a, &mut b]).await;

    const NEW: &str = "brand-new-password-one";
    a.change_password(PW, NEW).unwrap();
    net.settle(&mut [&mut a, &mut b]).await;

    let path = b.path().to_owned();
    drop(b.lock());
    let locked = LockedVault::open(&path).unwrap();
    assert!(matches!(
        locked.unlock(PW, keys(2)),
        Err(keylet_vault::Error::WrongPassword)
    ));
    locked.unlock(NEW, keys(2)).unwrap();
}
