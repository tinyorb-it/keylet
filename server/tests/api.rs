use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode, header::HeaderMap},
};
use http_body_util::BodyExt;
use keylet_sync_server::{Config, Server};
use sha2::{Digest, Sha256};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tower::ServiceExt;

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const POW_BITS: u32 = 8;

struct T {
    app: Router,
    srv: Arc<Server>,
    clock: Arc<AtomicU64>,
}

fn cfg() -> Config {
    let mut c = Config::new([7u8; 32]);
    c.pow_bits = POW_BITS;
    c.rate_burst = 1_000_000;
    c
}

fn setup_with(c: Config) -> T {
    let clock = Arc::new(AtomicU64::new(T0));
    let ck = clock.clone();
    let srv = Server::open(":memory:", c, Arc::new(move || ck.load(Ordering::SeqCst))).unwrap();
    T {
        app: srv.clone().router(),
        srv,
        clock,
    }
}

fn setup() -> T {
    setup_with(cfg())
}

const MB: &str = "00112233445566778899aabbccddeeff";
const MB2: &str = "ffeeddccbbaa99887766554433221100";
const TOK: [u8; 32] = [9u8; 32];
const TOK2: [u8; 32] = [10u8; 32];

fn bearer(tok: &[u8; 32]) -> String {
    use base64::Engine;
    format!(
        "Bearer {}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tok)
    )
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    hdrs: &[(&str, String)],
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in hdrs {
        b = b.header(*k, v);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, bytes)
}

fn pow_ok(challenge: &[u8], mbid: &[u8], nonce: u64, bits: u32) -> bool {
    let mut h = Sha256::new();
    h.update(b"keylet/v1/pow");
    h.update(challenge);
    h.update(mbid);
    h.update(nonce.to_be_bytes());
    let d = h.finalize();
    let mut n = 0;
    for b in d.iter() {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n >= bits
}

async fn challenge(t: &T) -> Vec<u8> {
    let (s, _, b) = send(&t.app, Method::GET, "/v1/pow", &[], vec![]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b.len(), 24);
    assert_eq!(&b[..8], &t.clock.load(Ordering::SeqCst).to_be_bytes());
    b
}

fn pow_header(ch: &[u8], mbid_hex: &str, good: bool) -> String {
    let mbid = hex::decode(mbid_hex).unwrap();
    let nonce = (0u64..)
        .find(|n| pow_ok(ch, &mbid, *n, POW_BITS) == good)
        .unwrap();
    let mut v = ch.to_vec();
    v.extend_from_slice(&nonce.to_be_bytes());
    hex::encode(v)
}

fn upload_body(readers: &[[u8; 16]], writer: [u8; 16], seg: &[u8]) -> Vec<u8> {
    let mut v = vec![readers.len() as u8];
    for r in readers {
        v.extend_from_slice(r);
    }
    v.extend_from_slice(&writer);
    v.extend_from_slice(seg);
    v
}

async fn upload_raw(
    t: &T,
    mb: &str,
    tok: &[u8; 32],
    pow: Option<String>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut h = vec![("authorization", bearer(tok))];
    if let Some(p) = pow {
        h.push(("keylet-pow", p));
    }
    let (s, _, b) = send(
        &t.app,
        Method::POST,
        &format!("/v1/mb/{mb}/segments"),
        &h,
        body,
    )
    .await;
    (s, b)
}

/// Upload that creates the mailbox if needed (always sends a valid PoW).
async fn upload(
    t: &T,
    mb: &str,
    tok: &[u8; 32],
    readers: &[[u8; 16]],
    writer: [u8; 16],
    seg: &[u8],
) -> u64 {
    let ch = challenge(t).await;
    let (s, b) = upload_raw(
        t,
        mb,
        tok,
        Some(pow_header(&ch, mb, true)),
        upload_body(readers, writer, seg),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b:?}");
    u64::from_be_bytes(b.try_into().unwrap())
}

type Dl = (Vec<u64>, Vec<(u64, Vec<u8>)>, bool);

async fn download_status(
    t: &T,
    mb: &str,
    tok: &[u8; 32],
    rid: [u8; 16],
    after: u64,
) -> (StatusCode, Dl) {
    let (s, h, b) = send(
        &t.app,
        Method::GET,
        &format!(
            "/v1/mb/{mb}/segments?rid={}&after={after}",
            hex::encode(rid)
        ),
        &[("authorization", bearer(tok))],
        vec![],
    )
    .await;
    if s != StatusCode::OK {
        return (s, (vec![], vec![], false));
    }
    let more = h.get("keylet-more").is_some_and(|v| v == "1");
    let hn = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
    let mut p = 4;
    let mut held = vec![];
    for _ in 0..hn {
        held.push(u64::from_be_bytes(b[p..p + 8].try_into().unwrap()));
        p += 8;
    }
    let mut segs = vec![];
    while p < b.len() {
        let id = u64::from_be_bytes(b[p..p + 8].try_into().unwrap());
        let len = u32::from_be_bytes(b[p + 8..p + 12].try_into().unwrap()) as usize;
        p += 12;
        segs.push((id, b[p..p + len].to_vec()));
        p += len;
    }
    (s, (held, segs, more))
}

async fn download(t: &T, mb: &str, rid: [u8; 16], after: u64) -> Dl {
    let (s, d) = download_status(t, mb, &TOK, rid, after).await;
    assert_eq!(s, StatusCode::OK);
    d
}

async fn ack(t: &T, mb: &str, rid: [u8; 16], upto: u64) -> StatusCode {
    let mut body = rid.to_vec();
    body.extend_from_slice(&upto.to_be_bytes());
    send(
        &t.app,
        Method::POST,
        &format!("/v1/mb/{mb}/ack"),
        &[("authorization", bearer(&TOK))],
        body,
    )
    .await
    .0
}

fn stored_bytes(t: &T, mb: &str) -> u64 {
    t.srv
        .mailbox_bytes(&hex::decode(mb).unwrap().try_into().unwrap())
        .unwrap()
}

/// The n-th (1-based) id of a mailbox whose first upload happened at `secs`.
fn sid_at(secs: u64, n: u64) -> u64 {
    (secs << 20) + n - 1
}

/// The n-th id of a mailbox first written at T0.
fn sid(n: u64) -> u64 {
    sid_at(T0, n)
}

const A: [u8; 16] = [0xa1; 16];
const B: [u8; 16] = [0xb2; 16];
const C: [u8; 16] = [0xc3; 16];

#[tokio::test]
async fn health() {
    let t = setup();
    let (s, _, b) = send(&t.app, Method::GET, "/health", &[], vec![]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, b"ok");
}

#[tokio::test]
async fn pow_challenge_layout() {
    let t = setup();
    let a = challenge(&t).await;
    assert_eq!(a.len(), 24);
}

#[tokio::test]
async fn pow_required_on_creation() {
    let t = setup();
    let body = upload_body(&[B], A, b"seg");
    // missing
    let (s, _) = upload_raw(&t, MB, &TOK, None, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // garbage
    let (s, _) = upload_raw(&t, MB, &TOK, Some("zz".into()), body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // bad nonce
    let ch = challenge(&t).await;
    let (s, _) = upload_raw(&t, MB, &TOK, Some(pow_header(&ch, MB, false)), body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // forged challenge mac
    let mut forged = ch.clone();
    forged[20] ^= 1;
    let (s, _) = upload_raw(
        &t,
        MB,
        &TOK,
        Some(pow_header(&forged, MB, true)),
        body.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // expired
    t.clock.fetch_add(601, Ordering::SeqCst);
    let (s, _) = upload_raw(&t, MB, &TOK, Some(pow_header(&ch, MB, true)), body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // fresh and valid
    let ch = {
        let (_, _, b) = send(&t.app, Method::GET, "/v1/pow", &[], vec![]).await;
        b
    };
    let (s, b) = upload_raw(&t, MB, &TOK, Some(pow_header(&ch, MB, true)), body).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, sid_at(T0 + 601, 1).to_be_bytes());
    // existing mailbox needs no PoW
    let (s, b) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, b"two")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, sid_at(T0 + 601, 2).to_be_bytes());
}

#[tokio::test]
async fn auth_and_unknown() {
    let t = setup();
    let (s, _) = download_status(&t, MB, &TOK, B, 0).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(ack(&t, MB, B, sid(1)).await, StatusCode::NOT_FOUND);
    upload(&t, MB, &TOK, &[B], A, b"x").await;
    let (s, _) = download_status(&t, MB, &TOK2, B, 0).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = upload_raw(&t, MB, &TOK2, None, upload_body(&[B], A, b"y")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // missing / malformed header
    let (s, _, _) = send(
        &t.app,
        Method::GET,
        &format!("/v1/mb/{MB}/segments?rid={}&after=0", hex::encode(B)),
        &[],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(
        &t.app,
        Method::GET,
        &format!("/v1/mb/{MB}/segments?rid={}&after=0", hex::encode(B)),
        &[("authorization", "Bearer !!!".into())],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // bad mbid
    let (s, _, _) = send(
        &t.app,
        Method::GET,
        "/v1/mb/abcd/segments?rid=00&after=0",
        &[("authorization", bearer(&TOK))],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_download_per_reader() {
    let t = setup();
    let id = upload(&t, MB, &TOK, &[B, C], A, b"hello").await;
    assert_eq!(id, sid(1));
    for r in [B, C] {
        let (held, segs, more) = download(&t, MB, r, 0).await;
        assert!(held.is_empty());
        assert_eq!(segs, vec![(sid(1), b"hello".to_vec())]);
        assert!(!more);
    }
    // a non-reader sees nothing, the writer sees only its held list
    let (held, segs, _) = download(&t, MB, [0x55; 16], 0).await;
    assert!(held.is_empty() && segs.is_empty());
    let (held, segs, _) = download(&t, MB, A, 0).await;
    assert_eq!(held, vec![sid(1)]);
    assert!(segs.is_empty());
    // after skips
    let (_, segs, _) = download(&t, MB, B, sid(1)).await;
    assert!(segs.is_empty());
}

#[tokio::test]
async fn held_list_for_writer() {
    let t = setup();
    upload(&t, MB, &TOK, &[B], A, b"1").await;
    upload(&t, MB, &TOK, &[B], C, b"2").await;
    upload(&t, MB, &TOK, &[C], A, b"3").await;
    let (held, _, _) = download(&t, MB, A, 0).await;
    assert_eq!(held, vec![sid(1), sid(3)]);
    let (held, _, _) = download(&t, MB, C, 0).await;
    assert_eq!(held, vec![sid(2)]);
}

#[tokio::test]
async fn ack_deletes_when_all_readers_acked() {
    let t = setup();
    upload(&t, MB, &TOK, &[B, C], A, b"hello").await;
    assert_eq!(stored_bytes(&t, MB), 5);
    assert_eq!(ack(&t, MB, B, sid(1)).await, StatusCode::NO_CONTENT);
    // partial ack keeps it for C, hides it from B, and the writer still sees it held
    assert_eq!(stored_bytes(&t, MB), 5);
    let (_, segs, _) = download(&t, MB, B, 0).await;
    assert!(segs.is_empty());
    let (_, segs, _) = download(&t, MB, C, 0).await;
    assert_eq!(segs.len(), 1);
    let (held, _, _) = download(&t, MB, A, 0).await;
    assert_eq!(held, vec![sid(1)]);
    assert_eq!(ack(&t, MB, C, sid(1)).await, StatusCode::NO_CONTENT);
    assert_eq!(stored_bytes(&t, MB), 0);
    let (held, segs, _) = download(&t, MB, A, 0).await;
    assert!(held.is_empty() && segs.is_empty());
    // ids keep rising after deletion
    assert_eq!(upload(&t, MB, &TOK, &[B], A, b"z").await, sid(2));
}

#[tokio::test]
async fn ack_upto_only_covers_lower_ids() {
    let t = setup();
    upload(&t, MB, &TOK, &[B], A, b"1").await;
    upload(&t, MB, &TOK, &[B], A, b"2").await;
    assert_eq!(ack(&t, MB, B, sid(1)).await, StatusCode::NO_CONTENT);
    let (_, segs, _) = download(&t, MB, B, 0).await;
    assert_eq!(segs, vec![(sid(2), b"2".to_vec())]);
}

#[tokio::test]
async fn paging_and_more() {
    let mut c = cfg();
    c.max_batch = 10;
    let t = setup_with(c);
    for i in 0..3u8 {
        upload(&t, MB, &TOK, &[B], A, &[i; 4]).await;
    }
    // 4 + 4 fits in 10, the third would make 12
    let (_, segs, more) = download(&t, MB, B, 0).await;
    assert_eq!(segs.len(), 2);
    assert!(more);
    let (_, segs, more) = download(&t, MB, B, sid(2)).await;
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].0, sid(3));
    assert!(!more);
}

#[tokio::test]
async fn paging_always_returns_one_segment() {
    let mut c = cfg();
    c.max_batch = 2;
    let t = setup_with(c);
    upload(&t, MB, &TOK, &[B], A, &[1; 5]).await;
    upload(&t, MB, &TOK, &[B], A, &[2; 5]).await;
    let (_, segs, more) = download(&t, MB, B, 0).await;
    assert_eq!(segs.len(), 1);
    assert!(more);
}

#[tokio::test]
async fn malformed_and_oversize() {
    let t = setup();
    upload(&t, MB, &TOK, &[B], A, b"x").await;
    // n = 0
    let mut z = vec![0u8];
    z.extend_from_slice(&A);
    z.extend_from_slice(b"seg");
    let (s, _) = upload_raw(&t, MB, &TOK, None, z).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // n = 256 does not fit in a u8; 255 readers with a truncated body
    let mut b = vec![255u8];
    b.extend_from_slice(&[0u8; 16 * 10]);
    let (s, _) = upload_raw(&t, MB, &TOK, None, b).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // empty body, empty segment
    let (s, _) = upload_raw(&t, MB, &TOK, None, vec![]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, b"")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // segment one byte over 4 MiB
    let big = vec![0u8; 4 * 1024 * 1024 + 1];
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &big)).await;
    assert!(s == StatusCode::BAD_REQUEST || s == StatusCode::PAYLOAD_TOO_LARGE);
    // well over the request limit
    let huge = vec![0u8; 5 * 1024 * 1024];
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &huge)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    // exactly 4 MiB is fine
    let ok = vec![0u8; 4 * 1024 * 1024];
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &ok)).await;
    assert_eq!(s, StatusCode::OK);
    // bad ack bodies
    let (s, _, _) = send(
        &t.app,
        Method::POST,
        &format!("/v1/mb/{MB}/ack"),
        &[("authorization", bearer(&TOK))],
        vec![0u8; 23],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // bad query
    let (s, _, _) = send(
        &t.app,
        Method::GET,
        &format!("/v1/mb/{MB}/segments?rid=nothex&after=0"),
        &[("authorization", bearer(&TOK))],
        vec![],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn too_many_readers_is_255_max() {
    let t = setup();
    let readers: Vec<[u8; 16]> = (0..255u32)
        .map(|i| {
            let mut r = [0u8; 16];
            r[..4].copy_from_slice(&i.to_be_bytes());
            r
        })
        .collect();
    assert_eq!(upload(&t, MB, &TOK, &readers, A, b"x").await, sid(1));
}

#[tokio::test]
async fn quota_507() {
    // a segment costs len + 64 + 16 per reader
    let mut c = cfg();
    c.quota = 200;
    let t = setup_with(c);
    upload(&t, MB, &TOK, &[B], A, &[0; 30]).await;
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &[0; 30])).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE);
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &[0; 10])).await;
    assert_eq!(s, StatusCode::OK);
    // freeing space makes room again
    ack(&t, MB, B, sid(2)).await;
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&[B], A, &[0; 120])).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn expiry_after_90_days() {
    let t = setup();
    upload(&t, MB, &TOK, &[B], A, b"old").await;
    t.clock.fetch_add(89 * DAY, Ordering::SeqCst);
    t.srv.expire(T0 + 89 * DAY);
    assert_eq!(stored_bytes(&t, MB), 3);
    // a fresh segment 89 days in survives the later sweep
    upload(&t, MB, &TOK, &[B], A, b"new").await;
    t.clock.fetch_add(2 * DAY, Ordering::SeqCst);
    t.srv.expire(T0 + 91 * DAY);
    let (_, segs, _) = download(&t, MB, B, 0).await;
    assert_eq!(segs, vec![(sid_at(T0 + 89 * DAY, 1), b"new".to_vec())]);
    assert_eq!(stored_bytes(&t, MB), 3);
    // once everything is gone and the mailbox idle for 90 days, it is deleted
    t.srv.expire(T0 + 89 * DAY + 91 * DAY);
    assert!(
        t.srv
            .mailbox_bytes(&hex::decode(MB).unwrap().try_into().unwrap())
            .is_none()
    );
    let (s, _) = download_status(&t, MB, &TOK, B, 0).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn empty_mailbox_kept_until_idle_90_days() {
    let t = setup();
    upload(&t, MB, &TOK, &[B], A, b"x").await;
    ack(&t, MB, B, sid(1)).await;
    t.srv.expire(T0 + 89 * DAY);
    assert_eq!(stored_bytes(&t, MB), 0);
    t.srv.expire(T0 + 91 * DAY);
    assert!(
        t.srv
            .mailbox_bytes(&hex::decode(MB).unwrap().try_into().unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn ids_are_per_mailbox() {
    let t = setup();
    assert_eq!(upload(&t, MB, &TOK, &[B], A, b"a").await, sid(1));
    assert_eq!(upload(&t, MB, &TOK, &[B], A, b"b").await, sid(2));
    assert_eq!(upload(&t, MB2, &TOK2, &[B], A, b"c").await, sid(1));
    assert_eq!(upload(&t, MB, &TOK, &[B], A, b"d").await, sid(3));
    assert_eq!(upload(&t, MB2, &TOK2, &[B], A, b"e").await, sid(2));
}

#[tokio::test]
async fn rate_limit_429() {
    let mut c = cfg();
    c.rate_burst = 3;
    c.rate_per_sec = 0.0;
    let t = setup_with(c);
    for _ in 0..3 {
        let (s, _, _) = send(&t.app, Method::GET, "/health", &[], vec![]).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _, _) = send(&t.app, Method::GET, "/health", &[], vec![]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn ids_never_repeat_after_mailbox_deletion() {
    let t = setup();
    let old = upload(&t, MB, &TOK, &[B], A, b"one").await;
    assert_eq!(ack(&t, MB, B, old).await, StatusCode::NO_CONTENT);
    t.clock.fetch_add(91 * DAY, Ordering::SeqCst);
    t.srv.expire(T0 + 91 * DAY);
    assert!(
        t.srv
            .mailbox_bytes(&hex::decode(MB).unwrap().try_into().unwrap())
            .is_none()
    );
    let new = upload(&t, MB, &TOK, &[B], A, b"two").await;
    assert!(new > old);
    assert!(i64::try_from(new).is_ok());
    let (_, segs, _) = download(&t, MB, B, old).await;
    assert_eq!(segs, vec![(new, b"two".to_vec())]);
}

/// Sends a request with a fake TCP peer and optional X-Forwarded-For.
async fn health_from(t: &T, peer: &str, xff: Option<&str>) -> StatusCode {
    let mut b = Request::builder().method(Method::GET).uri("/health");
    if let Some(x) = xff {
        b = b.header("x-forwarded-for", x);
    }
    let mut req = b.body(Body::empty()).unwrap();
    let addr: std::net::SocketAddr = peer.parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    t.app.clone().oneshot(req).await.unwrap().status()
}

fn limited(trust: bool) -> T {
    let mut c = cfg();
    c.rate_burst = 1;
    c.rate_per_sec = 0.0;
    c.trust_proxy = trust;
    setup_with(c)
}

#[tokio::test]
async fn trusted_proxy_separates_forwarded_clients() {
    let t = limited(true);
    let p = "10.0.0.1:5000";
    assert_eq!(health_from(&t, p, Some("1.1.1.1")).await, StatusCode::OK);
    assert_eq!(health_from(&t, p, Some("2.2.2.2")).await, StatusCode::OK);
    assert_eq!(
        health_from(&t, p, Some("1.1.1.1")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // the rightmost entry counts, a spoofed leftmost one does not
    assert_eq!(
        health_from(&t, p, Some("9.9.9.9, 2.2.2.2")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // missing or junk header falls back to the peer
    assert_eq!(health_from(&t, p, None).await, StatusCode::OK);
    assert_eq!(
        health_from(&t, p, Some("junk")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn untrusted_proxy_ignores_forwarded_header() {
    let t = limited(false);
    let p = "10.0.0.1:5000";
    assert_eq!(health_from(&t, p, Some("1.1.1.1")).await, StatusCode::OK);
    assert_eq!(
        health_from(&t, p, Some("2.2.2.2")).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn ipv6_buckets_by_slash_64() {
    let t = limited(false);
    assert_eq!(
        health_from(&t, "[2001:db8:1:2::1]:1", None).await,
        StatusCode::OK
    );
    assert_eq!(
        health_from(&t, "[2001:db8:1:2:ffff::9]:1", None).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        health_from(&t, "[2001:db8:1:3::1]:1", None).await,
        StatusCode::OK
    );
    // IPv4-mapped counts as IPv4
    assert_eq!(health_from(&t, "1.2.3.4:1", None).await, StatusCode::OK);
    assert_eq!(
        health_from(&t, "[::ffff:1.2.3.4]:1", None).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn reader_rows_count_toward_quota() {
    let mut c = cfg();
    c.quota = 1024 * 1024;
    let t = setup_with(c);
    let readers: Vec<[u8; 16]> = (0..255u32)
        .map(|i| {
            let mut r = [0u8; 16];
            r[..4].copy_from_slice(&i.to_be_bytes());
            r
        })
        .collect();
    let cost = 1 + 64 + 16 * 255;
    let max = (1024 * 1024) / cost;
    for _ in 0..max {
        upload(&t, MB, &TOK, &readers, A, b"x").await;
    }
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&readers, A, b"x")).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(stored_bytes(&t, MB), max);
    // acking everything frees the quota
    for r in &readers {
        ack(&t, MB, *r, u64::MAX >> 1).await;
    }
    assert_eq!(stored_bytes(&t, MB), 0);
    let (s, _) = upload_raw(&t, MB, &TOK, None, upload_body(&readers, A, b"x")).await;
    assert_eq!(s, StatusCode::OK);
}
