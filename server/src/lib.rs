//! Keylet Sync mailbox server (ADR 0003 section 14). Binary framing, SQLite storage, no accounts.
//! This crate depends on nothing under `core/` (ADR 0002); it re-implements the small framing.

use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, RawQuery, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};
use subtle::ConstantTimeEq;

/// Largest segment a client may upload.
pub const MAX_SEGMENT: usize = 4 * 1024 * 1024;
/// Most readers one segment may list.
pub const MAX_READERS: usize = 255;
/// Largest request body: 255 readers, the writer and a full segment, plus the count byte.
pub const MAX_BODY: usize = 1 + 16 * (MAX_READERS + 1) + MAX_SEGMENT;
/// Segments and idle mailboxes expire after this many seconds.
pub const EXPIRY_SECS: u64 = 90 * 24 * 3600;
/// A proof-of-work challenge is valid this long.
pub const POW_VALID_SECS: u64 = 600;

const POW_LABEL: &[u8] = b"keylet/v1/pow";

/// Unix-seconds clock, injectable so tests can jump ahead.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Server settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// HMAC key for proof-of-work challenges.
    pub secret: [u8; 32],
    /// Leading zero bits the proof of work needs on mailbox creation.
    pub pow_bits: u32,
    /// Quota per mailbox: each segment costs its length + 64 + 16 per listed reader.
    pub quota: u64,
    /// Payload cap of one download batch.
    pub max_batch: usize,
    /// Token-bucket burst per client.
    pub rate_burst: u32,
    /// Token-bucket refill per second.
    pub rate_per_sec: f64,
    /// Behind a trusted proxy that appends `X-Forwarded-For`: key limits on its rightmost address.
    pub trust_proxy: bool,
}

impl Config {
    /// Defaults from ADR 0003 section 14.
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            pow_bits: 20,
            quota: 64 * 1024 * 1024,
            max_batch: 16 * 1024 * 1024,
            rate_burst: 120,
            rate_per_sec: 2.0,
            trust_proxy: false,
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Shared server state: the database, settings, clock and rate limiter.
pub struct Server {
    db: Mutex<Connection>,
    cfg: Config,
    clock: Clock,
    buckets: Mutex<HashMap<Option<IpAddr>, Bucket>>,
}

type R<T> = Result<T, StatusCode>;

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn db_err(_: rusqlite::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn parse_mbid(s: &str) -> R<[u8; 16]> {
    parse_hex16(s)
}

fn parse_hex16(s: &str) -> R<[u8; 16]> {
    if s.len() != 32 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let v = hex::decode(s).map_err(|_| StatusCode::BAD_REQUEST)?;
    v.try_into().map_err(|_| StatusCode::BAD_REQUEST)
}

fn bearer_hash(h: &HeaderMap) -> R<[u8; 32]> {
    let v = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let tok = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(v)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if tok.len() != 32 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(sha(&tok))
}

fn leading_zero_bits(d: &[u8]) -> u32 {
    let mut n = 0;
    for b in d {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

impl Server {
    /// Opens (or creates) the database at `path` (`:memory:` works) and applies the schema.
    pub fn open(path: &str, cfg: Config, clock: Clock) -> rusqlite::Result<Arc<Self>> {
        let conn = Connection::open(path)?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mailboxes(
                mbid BLOB PRIMARY KEY, token_hash BLOB NOT NULL, next_id INTEGER NOT NULL,
                bytes INTEGER NOT NULL, used INTEGER NOT NULL, last_active INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS segments(
                mbid BLOB NOT NULL, id INTEGER NOT NULL, writer BLOB NOT NULL,
                created INTEGER NOT NULL, cost INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(mbid, id));
             CREATE TABLE IF NOT EXISTS readers(
                mbid BLOB NOT NULL, id INTEGER NOT NULL, rid BLOB NOT NULL,
                PRIMARY KEY(mbid, id, rid));
             CREATE INDEX IF NOT EXISTS readers_rid ON readers(mbid, rid, id);
             CREATE INDEX IF NOT EXISTS segments_writer ON segments(mbid, writer, id);",
        )?;
        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            cfg,
            clock,
            buckets: Mutex::new(HashMap::new()),
        }))
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Stored segment bytes of a mailbox, or `None` if it does not exist.
    pub fn mailbox_bytes(&self, mbid: &[u8; 16]) -> Option<u64> {
        lock(&self.db)
            .query_row(
                "SELECT bytes FROM mailboxes WHERE mbid=?1",
                [&mbid[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|b| b as u64)
    }

    /// Deletes segments older than 90 days and mailboxes that are empty and idle that long.
    pub fn expire(&self, now: u64) {
        let cutoff = i(now.saturating_sub(EXPIRY_SECS));
        let mut db = lock(&self.db);
        let Ok(tx) = db.transaction() else { return };
        let r = (|| -> rusqlite::Result<()> {
            tx.execute(
                "UPDATE mailboxes SET
                    bytes = bytes - COALESCE((SELECT SUM(LENGTH(data)) FROM segments s
                        WHERE s.mbid = mailboxes.mbid AND s.created < ?1), 0),
                    used = used - COALESCE((SELECT SUM(cost) FROM segments s
                        WHERE s.mbid = mailboxes.mbid AND s.created < ?1), 0)",
                [cutoff],
            )?;
            tx.execute(
                "DELETE FROM readers WHERE EXISTS (SELECT 1 FROM segments s
                    WHERE s.mbid = readers.mbid AND s.id = readers.id AND s.created < ?1)",
                [cutoff],
            )?;
            tx.execute("DELETE FROM segments WHERE created < ?1", [cutoff])?;
            tx.execute(
                "DELETE FROM mailboxes WHERE last_active < ?1
                    AND NOT EXISTS (SELECT 1 FROM segments s WHERE s.mbid = mailboxes.mbid)",
                [cutoff],
            )?;
            Ok(())
        })();
        if r.is_ok() {
            let _ = tx.commit();
        }
    }

    /// The rate-limit key: the trusted proxy's client (if enabled) or the peer, bucketed.
    fn client_key(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let fwd = if self.cfg.trust_proxy {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.rsplit(','))
                .find_map(|p| {
                    let p = p.trim();
                    p.parse::<IpAddr>()
                        .ok()
                        .or_else(|| p.parse::<SocketAddr>().ok().map(|a| a.ip()))
                })
        } else {
            None
        };
        fwd.or(peer).map(bucket_ip)
    }

    fn rate_ok(&self, ip: Option<IpAddr>) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.buckets);
        if m.len() > 10_000 {
            let full = f64::from(self.cfg.rate_burst);
            let per = self.cfg.rate_per_sec;
            m.retain(|_, b| b.tokens + per * now.duration_since(b.last).as_secs_f64() < full);
        }
        let b = m.entry(ip).or_insert(Bucket {
            tokens: f64::from(self.cfg.rate_burst),
            last: now,
        });
        let el = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + el * self.cfg.rate_per_sec).min(f64::from(self.cfg.rate_burst));
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn challenge_mac(&self, time: &[u8; 8]) -> [u8; 16] {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.cfg.secret)
            .expect("hmac accepts any key length");
        m.update(time);
        let full = m.finalize().into_bytes();
        full[..16].try_into().expect("16 of 32 bytes")
    }

    fn pow_valid(&self, header: Option<&str>, mbid: &[u8; 16]) -> bool {
        let Some(raw) = header.and_then(|h| hex::decode(h).ok()) else {
            return false;
        };
        if raw.len() != 32 {
            return false;
        }
        let (challenge, nonce) = raw.split_at(24);
        let time: [u8; 8] = challenge[..8].try_into().expect("8 bytes");
        let mac = self.challenge_mac(&time);
        if !bool::from(mac.ct_eq(&challenge[8..])) {
            return false;
        }
        let t = u64::from_be_bytes(time);
        let now = self.now();
        if t > now || now - t > POW_VALID_SECS {
            return false;
        }
        let mut h = Sha256::new();
        h.update(POW_LABEL);
        h.update(challenge);
        h.update(mbid);
        h.update(nonce);
        leading_zero_bits(&h.finalize()) >= self.cfg.pow_bits
    }

    /// The HTTP router for this server. Serve it with connect-info so rate limits are per IP.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/v1/pow", get(pow))
            .route("/v1/mb/{mbid}/segments", post(upload).get(download))
            .route("/v1/mb/{mbid}/ack", post(ack))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(middleware::from_fn_with_state(self.clone(), rate_limit))
            .with_state(self)
    }
}

/// IPv4 (and IPv4-mapped IPv6) by address, other IPv6 by its /64 prefix.
fn bucket_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || {
                let mut o = v6.octets();
                o[8..].fill(0);
                IpAddr::V6(o.into())
            },
            IpAddr::V4,
        ),
    }
}

async fn rate_limit(State(s): State<Arc<Server>>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let ip = s.client_key(peer, req.headers());
    if s.rate_ok(ip) {
        next.run(req).await
    } else {
        StatusCode::TOO_MANY_REQUESTS.into_response()
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn pow(State(s): State<Arc<Server>>) -> Vec<u8> {
    let time = s.now().to_be_bytes();
    let mut out = time.to_vec();
    out.extend_from_slice(&s.challenge_mac(&time));
    out
}

/// A reader or writer pseudonym (ADR 0003 §14 `rid`).
type Rid = [u8; 16];

/// Decoded upload body: readers, writer and the segment bytes.
type Upload<'a> = (Vec<Rid>, Rid, &'a [u8]);

fn decode_upload(body: &[u8]) -> R<Upload<'_>> {
    let bad = StatusCode::BAD_REQUEST;
    let (&n, rest) = body.split_first().ok_or(bad)?;
    let n = usize::from(n);
    if n == 0 || rest.len() < 16 * (n + 1) {
        return Err(bad);
    }
    let (rids, seg) = rest.split_at(16 * (n + 1));
    if seg.is_empty() || seg.len() > MAX_SEGMENT {
        return Err(bad);
    }
    let (list, last) = rids.split_at(16 * n);
    let readers = list.as_chunks::<16>().0.to_vec();
    Ok((readers, last.try_into().expect("16 bytes"), seg))
}

async fn upload(
    State(s): State<Arc<Server>>,
    Path(mbid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> R<Vec<u8>> {
    let mbid = parse_mbid(&mbid)?;
    let (readers, writer, seg) = decode_upload(&body)?;
    let th = bearer_hash(&headers)?;
    let now = s.now();
    let mut db = lock(&s.db);
    let tx = db.transaction().map_err(db_err)?;
    let row: Option<(Vec<u8>, i64, i64, i64)> = tx
        .query_row(
            "SELECT token_hash, next_id, bytes, used FROM mailboxes WHERE mbid=?1",
            [&mbid[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(db_err)?;
    let (next, bytes, used) = match row {
        Some((stored, next, bytes, used)) => {
            if !bool::from(stored.ct_eq(&th)) {
                return Err(StatusCode::UNAUTHORIZED);
            }
            (next, bytes, used)
        }
        None => {
            let pow = headers.get("keylet-pow").and_then(|v| v.to_str().ok());
            if !s.pow_valid(pow, &mbid) {
                return Err(StatusCode::FORBIDDEN);
            }
            tx.execute(
                "INSERT INTO mailboxes(mbid, token_hash, next_id, bytes, used, last_active) VALUES(?1,?2,1,0,0,?3)",
                params![&mbid[..], &th[..], i(now)],
            )
            .map_err(db_err)?;
            (1, 0, 0)
        }
    };
    // Ids rise per mailbox and never repeat, even if the mailbox is deleted or restored.
    // Cap the clock term so the id stays within i64.
    let id = next.max(i(now.min(1 << 42) << 20));
    let cost = seg.len() as i64 + 64 + 16 * readers.len() as i64;
    if (used as u64).saturating_add(cost as u64) > s.cfg.quota {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    tx.execute(
        "INSERT INTO segments(mbid, id, writer, created, cost, data) VALUES(?1,?2,?3,?4,?5,?6)",
        params![&mbid[..], id, &writer[..], i(now), cost, seg],
    )
    .map_err(db_err)?;
    for r in &readers {
        tx.execute(
            "INSERT OR IGNORE INTO readers(mbid, id, rid) VALUES(?1,?2,?3)",
            params![&mbid[..], id, &r[..]],
        )
        .map_err(db_err)?;
    }
    tx.execute(
        "UPDATE mailboxes SET next_id=?2, bytes=?3, used=?4, last_active=?5 WHERE mbid=?1",
        params![
            &mbid[..],
            id + 1,
            bytes + seg.len() as i64,
            used + cost,
            i(now)
        ],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok((id as u64).to_be_bytes().to_vec())
}

/// Checks the bearer token against an existing mailbox: 404 unknown, 401 wrong token.
fn authorize(tx: &Connection, mbid: &[u8; 16], headers: &HeaderMap) -> R<()> {
    let th = bearer_hash(headers)?;
    let stored: Vec<u8> = tx
        .query_row(
            "SELECT token_hash FROM mailboxes WHERE mbid=?1",
            [&mbid[..]],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if bool::from(stored.ct_eq(&th)) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn parse_query(q: Option<String>) -> R<([u8; 16], u64)> {
    let q = q.ok_or(StatusCode::BAD_REQUEST)?;
    let (mut rid, mut after) = (None, 0u64);
    for kv in q.split('&') {
        match kv.split_once('=') {
            Some(("rid", v)) => rid = Some(parse_hex16(v)?),
            Some(("after", v)) => after = v.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
            _ => {}
        }
    }
    Ok((rid.ok_or(StatusCode::BAD_REQUEST)?, after))
}

async fn download(
    State(s): State<Arc<Server>>,
    Path(mbid): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> R<Response> {
    let mbid = parse_mbid(&mbid)?;
    let (rid, after) = parse_query(query)?;
    let db = lock(&s.db);
    authorize(&db, &mbid, &headers)?;
    let held: Vec<i64> = {
        let mut st = db
            .prepare_cached("SELECT id FROM segments WHERE mbid=?1 AND writer=?2 ORDER BY id")
            .map_err(db_err)?;
        st.query_map(params![&mbid[..], &rid[..]], |r| r.get(0))
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?
    };
    let listed: Vec<(i64, i64)> = {
        let mut st = db
            .prepare_cached(
                "SELECT s.id, LENGTH(s.data) FROM segments s JOIN readers r
                   ON r.mbid=s.mbid AND r.id=s.id
                 WHERE s.mbid=?1 AND r.rid=?2 AND s.id>?3 ORDER BY s.id",
            )
            .map_err(db_err)?;
        st.query_map(params![&mbid[..], &rid[..], i(after)], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let mut total = 0usize;
    let mut take = 0usize;
    for (n, (_, len)) in listed.iter().enumerate() {
        let len = *len as usize;
        if n > 0 && total + len > s.cfg.max_batch {
            break;
        }
        total += len;
        take = n + 1;
    }
    let mut out = Vec::with_capacity(4 + 8 * held.len() + total + 12 * take);
    out.extend_from_slice(&(held.len() as u32).to_be_bytes());
    for h in &held {
        out.extend_from_slice(&(*h as u64).to_be_bytes());
    }
    for (id, len) in &listed[..take] {
        let data: Vec<u8> = db
            .query_row(
                "SELECT data FROM segments WHERE mbid=?1 AND id=?2",
                params![&mbid[..], id],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        out.extend_from_slice(&(*id as u64).to_be_bytes());
        out.extend_from_slice(&(*len as u32).to_be_bytes());
        out.extend_from_slice(&data);
    }
    let mut resp = out.into_response();
    if take < listed.len() {
        resp.headers_mut().insert(
            HeaderName::from_static("keylet-more"),
            HeaderValue::from_static("1"),
        );
    }
    Ok(resp)
}

async fn ack(
    State(s): State<Arc<Server>>,
    Path(mbid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> R<StatusCode> {
    let mbid = parse_mbid(&mbid)?;
    if body.len() != 24 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let rid: [u8; 16] = body[..16].try_into().expect("16 bytes");
    let upto = u64::from_be_bytes(body[16..].try_into().expect("8 bytes"));
    let now = s.now();
    let mut db = lock(&s.db);
    authorize(&db, &mbid, &headers)?;
    let tx = db.transaction().map_err(db_err)?;
    tx.execute(
        "DELETE FROM readers WHERE mbid=?1 AND rid=?2 AND id<=?3",
        params![&mbid[..], &rid[..], i(upto)],
    )
    .map_err(db_err)?;
    let (freed, freed_cost): (i64, i64) = tx
        .query_row(
            "SELECT COALESCE(SUM(LENGTH(data)), 0), COALESCE(SUM(cost), 0) FROM segments s WHERE s.mbid=?1
               AND NOT EXISTS (SELECT 1 FROM readers r WHERE r.mbid=s.mbid AND r.id=s.id)",
            [&mbid[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(db_err)?;
    tx.execute(
        "DELETE FROM segments WHERE mbid=?1
           AND NOT EXISTS (SELECT 1 FROM readers r WHERE r.mbid=segments.mbid AND r.id=segments.id)",
        [&mbid[..]],
    )
    .map_err(db_err)?;
    tx.execute(
        "UPDATE mailboxes SET bytes=bytes-?2, used=used-?3, last_active=?4 WHERE mbid=?1",
        params![&mbid[..], freed, freed_cost, i(now)],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}
