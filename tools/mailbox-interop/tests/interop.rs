//! The core mailbox client (`keylet-sync`) against the real Keylet Sync server, in-process.

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header::HeaderMap},
};
use http_body_util::BodyExt;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tower::ServiceExt;
use keylet_cbor::Value;
use keylet_crypto::{AdminKey, DeviceId, DeviceKeys, ItemId, VaultId, VaultKey};
use keylet_sync::mailbox::{decode_download_body, encode_ack_body, encode_upload_body, pow_header};
use keylet_sync::{Anchor, DeviceRecord, Download, Engine};
use keylet_sync_server::{Config, Server};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const SRV_T0: u64 = 1_800_000_000;
const POW_BITS: u32 = 8;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];

fn admin() -> AdminKey {
    AdminKey::from_bytes([7; 32])
}

fn keys(n: u8) -> DeviceKeys {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    DeviceKeys::from_secret_bytes(&b)
}

fn vk0() -> VaultKey {
    VaultKey::from_bytes([9; 32])
}

fn record_for(n: u8) -> DeviceRecord {
    let k = keys(n);
    DeviceRecord {
        device_id: IDS[usize::from(n) - 1],
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
    }
}

fn group(n: u8) -> Vec<Engine> {
    let mut g = Engine::create_vault_with_id(
        V,
        IDS[0],
        keys(1),
        vk0(),
        0,
        Some(admin().public()),
        Value::Map(vec![]),
        T0,
    )
    .unwrap();
    for i in 2..=n {
        g.add_device(record_for(i), &admin(), T0 + u64::from(i))
            .unwrap();
    }
    let ex = g.export();
    let mut out = vec![];
    for i in 2..=n {
        out.push(
            Engine::join(
                V,
                Anchor {
                    genesis_id: IDS[0],
                    genesis_dpk: keys(1).dpk(),
                    admin_pk: Some(admin().public()),
                },
                keys(i),
                vk0(),
                0,
                &ex,
                T0 + 10,
            )
            .unwrap(),
        );
        g.record_ack(IDS[usize::from(i) - 1], &ex.base_vv);
    }
    out.insert(0, g);
    out
}

fn item(n: u8) -> ItemId {
    [n; 16]
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) {
    e.put(
        item(id),
        vec![(0, Value::Int(0)), (16, Value::Text(title.into()))],
        now,
    )
    .unwrap();
}

fn same_state(a: &Engine, b: &Engine) {
    assert_eq!(*a.state_bytes(), *b.state_bytes());
    assert_eq!(a.version_vector(), b.version_vector());
}

// ---- the real server --------------------------------------------------------------------

struct T {
    app: Router,
    srv: Arc<Server>,
    clock: Arc<AtomicU64>,
    mbids: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
    posts: std::sync::atomic::AtomicUsize,
}

fn setup() -> T {
    let mut c = Config::new([7u8; 32]);
    c.pow_bits = POW_BITS;
    c.rate_burst = 1_000_000;
    let clock = Arc::new(AtomicU64::new(SRV_T0));
    let ck = clock.clone();
    let srv = Server::open(":memory:", c, Arc::new(move || ck.load(Ordering::SeqCst))).unwrap();
    T {
        app: srv.clone().router(),
        srv,
        clock,
        mbids: Default::default(),
        posts: Default::default(),
    }
}

impl T {
    async fn send(
        &self,
        method: Method,
        uri: &str,
        auth: Option<String>,
        pow: Option<String>,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(a) = auth {
            b = b.header("authorization", a);
        }
        if let Some(p) = pow {
            b = b.header("keylet-pow", p);
        }
        let mut req = b.body(Body::from(body)).unwrap();
        let peer: SocketAddr = "203.0.113.7:4000".parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes().to_vec();
        (parts.status, parts.headers, bytes)
    }

    /// Stored data bytes over every mailbox this test has touched.
    fn stored_bytes(&self) -> u64 {
        self.mbids
            .lock()
            .unwrap()
            .iter()
            .filter_map(|m| self.srv.mailbox_bytes(m))
            .sum()
    }

    /// One sync round of one device, as a platform would run it (ADR 0003 section 14).
    async fn round(&self, e: &mut Engine, now: u64) {
        let reads = e.mailbox_reads();
        let mut downs = vec![];
        for r in &reads {
            self.mbids.lock().unwrap().insert(r.mbid);
            let (mut held, mut segments) = (vec![], vec![]);
            let mut after = r.after;
            loop {
                let uri = format!(
                    "/v1/mb/{}/segments?rid={}&after={}",
                    r.mbid_hex(),
                    hex(&r.rid),
                    after
                );
                let (s, h, body) = self
                    .send(Method::GET, &uri, Some(r.authorization()), None, vec![])
                    .await;
                if s == StatusCode::NOT_FOUND {
                    break;
                }
                assert_eq!(s, StatusCode::OK, "download");
                let (hl, segs) = decode_download_body(&body).unwrap();
                held = hl;
                let more = h.get("keylet-more").is_some_and(|v| v == "1");
                if let Some((last, _)) = segs.last() {
                    after = *last;
                }
                let empty = segs.is_empty();
                segments.extend(segs);
                if !more || empty {
                    break;
                }
            }
            downs.push(Download {
                key: r.key,
                held,
                segments,
            });
        }
        let (_rep, acks) = e.mailbox_receive(downs, now);
        for (key, upto) in acks {
            let r = reads.iter().find(|r| r.key == key).unwrap();
            let uri = format!("/v1/mb/{}/ack", r.mbid_hex());
            let (s, _, _) = self
                .send(
                    Method::POST,
                    &uri,
                    Some(r.authorization()),
                    None,
                    encode_ack_body(&r.rid, upto).to_vec(),
                )
                .await;
            if s == StatusCode::NO_CONTENT {
                e.mailbox_acked(key, upto);
            } else {
                // Only a mailbox that expired under us may be missing.
                assert_eq!(s, StatusCode::NOT_FOUND, "ack");
            }
        }
        // A received rotation adds ring keys, so refresh the refs the plan may point at.
        let reads = e.mailbox_reads();
        for p in e.mailbox_plan().unwrap() {
            self.mbids.lock().unwrap().insert(p.mbid);
            let body = encode_upload_body(&p.readers, &p.writer, &p.segment).unwrap();
            let uri = format!("/v1/mb/{}/segments", hex(&p.mbid));
            // PlannedUpload has no `authorization()`; its mailbox is the read ref of the same key.
            let auth = reads
                .iter()
                .find(|r| r.key == p.key && r.mbid == p.mbid)
                .expect("planned mailbox is in the ring")
                .authorization();
            let mut r = self
                .send(Method::POST, &uri, Some(auth.clone()), None, body.clone())
                .await;
            if r.0 == StatusCode::FORBIDDEN {
                // The server answers 403 (not 404) for an unknown mailbox without proof of work.
                let (s, _, ch) = self.send(Method::GET, "/v1/pow", None, None, vec![]).await;
                assert_eq!(s, StatusCode::OK);
                let pow = pow_header(&ch, &p.mbid, POW_BITS);
                r = self
                    .send(Method::POST, &uri, Some(auth), Some(pow), body)
                    .await;
            }
            assert_eq!(r.0, StatusCode::OK, "upload");
            let id = u64::from_be_bytes(r.2.try_into().expect("8-byte id"));
            self.posts.fetch_add(1, Ordering::SeqCst);
            e.mailbox_uploaded(p.ticket, id);
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- tests ------------------------------------------------------------------------------

#[tokio::test]
async fn devices_that_never_overlap_converge_and_the_server_empties() {
    let mut e = group(2);
    let t = setup();
    put(&mut e[0], 1, "from a", T0 + 20);
    put(&mut e[1], 2, "from b", T0 + 21);
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            t.round(d, now).await;
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert_eq!(e[0].visible_items().len(), 2);
    assert!(!t.mbids.lock().unwrap().is_empty());
    assert_eq!(t.stored_bytes(), 0, "every segment was acked and deleted");
}

#[tokio::test]
async fn a_settled_pair_uploads_nothing_more() {
    let mut e = group(2);
    let t = setup();
    put(&mut e[0], 1, "x", T0 + 20);
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            t.round(d, now).await;
            now += 10;
        }
    }
    let posts = t.posts.load(Ordering::SeqCst);
    assert!(posts > 0);
    for _ in 0..3 {
        for d in e.iter_mut() {
            t.round(d, now).await;
            now += 10;
        }
    }
    assert_eq!(t.posts.load(Ordering::SeqCst), posts);
    same_state(&e[0], &e[1]);
}

#[tokio::test]
async fn rotation_reaches_a_device_still_reading_the_old_mailbox() {
    let mut e = group(3);
    let t = setup();
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    put(&mut e[0], 1, "after", T0 + 32);
    assert_eq!(e[0].epoch(), 1);
    assert_eq!(e[1].epoch(), 0);
    let mut now = T0 + 100;
    for _ in 0..3 {
        for d in e.iter_mut().take(2) {
            t.round(d, now).await;
            now += 10;
        }
    }
    assert_eq!(e[1].epoch(), 1);
    assert_eq!(e[1].write_key(), e[0].write_key());
    same_state(&e[0], &e[1]);
    assert!(e[1].item(&item(1)).is_some_and(|i| i.visible()));
    assert_eq!(t.stored_bytes(), 0);
    put(&mut e[1], 2, "from b", now);
    for i in [1, 0, 1, 0] {
        t.round(&mut e[i], now + 10).await;
        now += 10;
    }
    same_state(&e[0], &e[1]);
    assert!(e[0].item(&item(2)).is_some_and(|i| i.visible()));
    assert_eq!(t.stored_bytes(), 0);
}

#[tokio::test]
async fn a_recreated_mailbox_still_reaches_a_stale_cursor() {
    let mut e = group(2);
    let t = setup();
    put(&mut e[0], 1, "first", T0 + 20);
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            t.round(d, now).await;
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert_eq!(t.stored_bytes(), 0);
    let old_after = e[1].mailbox_reads().iter().map(|r| r.after).max().unwrap();
    assert!(old_after > 0);

    let later = SRV_T0 + 91 * 86_400;
    t.clock.store(later, Ordering::SeqCst);
    t.srv.expire(later);
    for m in t.mbids.lock().unwrap().iter() {
        assert!(t.srv.mailbox_bytes(m).is_none(), "idle mailbox expired");
    }

    put(&mut e[0], 2, "second", now);
    for _ in 0..4 {
        for d in e.iter_mut() {
            t.round(d, now).await;
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert!(e[1].item(&item(2)).is_some_and(|i| i.visible()));
    assert_eq!(t.stored_bytes(), 0);
}
