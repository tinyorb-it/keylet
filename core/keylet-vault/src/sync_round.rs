//! A sans-IO mailbox sync round (ADR 0003 section 14, "Sync round" and "Server API (v1)").
//!
//! The platform owns the network: it calls [`SyncRound::next_request`], performs the plain HTTP
//! request it returns, and feeds the answer to [`SyncRound::handle_response`], until
//! `next_request` returns `None`.

use crate::{Error, UnlockedVault};
use keylet_sync::mailbox::{
    POW_BITS, decode_download_body, encode_ack_body, encode_upload_body, pow_header,
};
use keylet_sync::{Download, KeyId, MailboxRef, PlannedUpload};
use sha2::{Digest, Sha256};

/// An HTTP method the round uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// A request for the platform to perform.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl core::fmt::Debug for HttpRequest {
    /// Never prints the `Authorization` value (a mailbox token).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let v = if k.eq_ignore_ascii_case("authorization") {
                    "[redacted]"
                } else {
                    v.as_str()
                };
                (k.as_str(), v)
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// The server's answer, as the platform saw it. Header names compare case-insensitively.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Most pages read from one mailbox in a round; the next round resumes where this one stopped.
const MAX_PAGES: u32 = 64;
/// Most bytes read from one mailbox in a round.
const MAX_BYTES: usize = 64 << 20;

/// What a round did so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub segments_downloaded: u32,
    pub records_received: u32,
    pub segments_uploaded: u32,
    pub finished: bool,
    /// An accepted "Lock all devices" from this device (ADR 0008 §2). Its high-water mark is
    /// already saved: the platform locks now (or once an admin sheet closes).
    pub lock_from: Option<[u8; 16]>,
    /// This device holds a wipe order that counts (ADR 0008 §3): the platform wipes it.
    pub wipe_ordered: bool,
    /// Removed devices that reported they wiped themselves.
    pub wiped_reports: u32,
}

enum Phase {
    Start,
    /// Reading mailbox `idx` of `reads`.
    Download {
        reads: Vec<MailboxRef>,
        idx: usize,
        after: u64,
        held: Vec<u64>,
        segments: Vec<(u64, Vec<u8>)>,
        downs: Vec<Download>,
        pages: u32,
        bytes: usize,
    },
    Ack {
        reads: Vec<MailboxRef>,
        acks: Vec<(KeyId, u64)>,
        idx: usize,
    },
    Upload {
        plan: Vec<PlannedUpload>,
        idx: usize,
        /// The challenge was fetched (`FetchPow`) and solved for the current upload.
        pow: Option<String>,
        fetching_pow: bool,
    },
    Done,
    Aborted,
}

/// One sync round of one device: download, receive, ack, plan, upload, save.
///
/// Any unexpected answer abandons the round; what was already saved stays and the next round
/// starts afresh. Neither errors nor `Debug` output carry mailbox tokens.
pub struct SyncRound {
    base: String,
    pow_bits: u32,
    phase: Phase,
    inflight: bool,
    report: SyncReport,
    server: [u8; 32],
    #[cfg(test)]
    fail_plan: bool,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bad_flow() -> Error {
    Error::Sync(keylet_sync::Error::Malformed("sync round"))
}

impl SyncRound {
    /// A round against the server at `server_url` (`http://` or `https://`; one trailing `/`
    /// is dropped).
    pub fn new(server_url: &str) -> Result<Self, Error> {
        let rest = server_url
            .strip_prefix("http://")
            .or_else(|| server_url.strip_prefix("https://"));
        let base = server_url.strip_suffix('/').unwrap_or(server_url);
        if rest.is_none_or(|r| r.strip_suffix('/').unwrap_or(r).is_empty()) {
            return Err(Error::InvalidServerUrl);
        }
        // Scheme and host compare case-insensitively; the path does not.
        let at = base.find("://").map_or(0, |i| i + 3);
        let end = base[at..].find('/').map_or(base.len(), |i| at + i);
        let normalized = format!("{}{}", base[..end].to_ascii_lowercase(), &base[end..]);
        Ok(Self {
            base: base.to_owned(),
            pow_bits: POW_BITS,
            phase: Phase::Start,
            inflight: false,
            report: SyncReport::default(),
            server: Sha256::digest(normalized.as_bytes()).into(),
            #[cfg(test)]
            fail_plan: false,
        })
    }

    /// Proof-of-work difficulty for a mailbox's first upload (default [`POW_BITS`]); tests use
    /// a low value against a test server.
    #[must_use]
    pub fn with_pow_bits(mut self, bits: u32) -> Self {
        self.pow_bits = bits;
        self
    }

    /// The next request to perform, or `None` when the round is over (finished or abandoned).
    pub fn next_request(&mut self, v: &mut UnlockedVault) -> Result<Option<HttpRequest>, Error> {
        let r = self.next_inner(v);
        self.guard(v, r)
    }

    /// Feeds the answer to the request last returned by [`SyncRound::next_request`].
    pub fn handle_response(&mut self, v: &mut UnlockedVault, r: HttpResponse) -> Result<(), Error> {
        let res = self.handle_inner(v, r);
        self.guard(v, res)
    }

    /// What the round has done so far.
    pub fn report(&self) -> SyncReport {
        self.report.clone()
    }

    fn guard<T>(&mut self, v: &mut UnlockedVault, r: Result<T, Error>) -> Result<T, Error> {
        if r.is_err() {
            // Keep cursors and held segments learned so far; the round is over either way.
            if matches!(self.phase, Phase::Ack { .. } | Phase::Upload { .. }) {
                let _ = v.mailbox_commit();
            }
            self.phase = Phase::Aborted;
        }
        r
    }

    /// Moves through the phases that need no network until a request is due or the round ends.
    fn advance(&mut self, v: &mut UnlockedVault) -> Result<(), Error> {
        loop {
            match core::mem::replace(&mut self.phase, Phase::Aborted) {
                Phase::Start => {
                    // Cursors belong to one server: drop them before the first request.
                    v.mailbox_bind_server(self.server);
                    let reads = v.mailbox_reads();
                    self.phase = Self::download_of(reads, 0, Vec::new());
                }
                Phase::Download {
                    reads,
                    idx,
                    downs,
                    after,
                    held,
                    segments,
                    pages,
                    bytes,
                } => {
                    if idx < reads.len() {
                        self.phase = Phase::Download {
                            reads,
                            idx,
                            after,
                            held,
                            segments,
                            downs,
                            pages,
                            bytes,
                        };
                        return Ok(());
                    }
                    self.report.segments_downloaded += downs
                        .iter()
                        .map(|d| u32::try_from(d.segments.len()).unwrap_or(u32::MAX))
                        .fold(0u32, u32::saturating_add);
                    let (rep, acks) = v.mailbox_receive(downs)?;
                    if rep.lock_from.is_some() {
                        self.report.lock_from = rep.lock_from;
                    }
                    self.report.wiped_reports = self
                        .report
                        .wiped_reports
                        .saturating_add(u32::try_from(rep.wiped.len()).unwrap_or(u32::MAX));
                    self.report.wipe_ordered = v.wipe_order().is_some();
                    self.report.records_received = self
                        .report
                        .records_received
                        .saturating_add(u32::try_from(rep.accepted).unwrap_or(u32::MAX));
                    self.phase = Phase::Ack {
                        reads,
                        acks,
                        idx: 0,
                    };
                }
                Phase::Ack { reads, acks, idx } => {
                    if idx < acks.len() {
                        self.phase = Phase::Ack { reads, acks, idx };
                        return Ok(());
                    }
                    #[cfg(test)]
                    let planned = if self.fail_plan {
                        Err(bad_flow())
                    } else {
                        v.mailbox_plan()
                    };
                    #[cfg(not(test))]
                    let planned = v.mailbox_plan();
                    let plan = match planned {
                        Ok(p) => p,
                        Err(e) => {
                            // Keep what the round learned (acks, cursors).
                            let _ = v.mailbox_commit();
                            return Err(e);
                        }
                    };
                    self.phase = Phase::Upload {
                        plan,
                        idx: 0,
                        pow: None,
                        fetching_pow: false,
                    };
                }
                Phase::Upload {
                    plan,
                    idx,
                    pow,
                    fetching_pow,
                } => {
                    if idx < plan.len() {
                        self.phase = Phase::Upload {
                            plan,
                            idx,
                            pow,
                            fetching_pow,
                        };
                        return Ok(());
                    }
                    v.mailbox_commit()?;
                    self.report.finished = true;
                    self.phase = Phase::Done;
                }
                done @ (Phase::Done | Phase::Aborted) => {
                    self.phase = done;
                    return Ok(());
                }
            }
        }
    }

    /// The phase for reading mailbox `idx`, starting at that mailbox's cursor.
    fn download_of(reads: Vec<MailboxRef>, idx: usize, downs: Vec<Download>) -> Phase {
        let after = reads.get(idx).map_or(0, |r| r.after);
        Phase::Download {
            reads,
            idx,
            after,
            held: Vec::new(),
            segments: Vec::new(),
            downs,
            pages: 0,
            bytes: 0,
        }
    }

    fn next_inner(&mut self, v: &mut UnlockedVault) -> Result<Option<HttpRequest>, Error> {
        if matches!(self.phase, Phase::Done | Phase::Aborted) {
            return Ok(None);
        }
        if self.inflight {
            return Err(bad_flow());
        }
        self.advance(v)?;
        let base = &self.base;
        let req = match &self.phase {
            Phase::Download {
                reads, idx, after, ..
            } => {
                let r = &reads[*idx];
                HttpRequest {
                    method: HttpMethod::Get,
                    url: format!(
                        "{base}/v1/mb/{}/segments?rid={}&after={after}",
                        r.mbid_hex(),
                        hex(&r.rid)
                    ),
                    headers: vec![("authorization".into(), r.authorization())],
                    body: Vec::new(),
                }
            }
            Phase::Ack { reads, acks, idx } => {
                let (key, upto) = acks[*idx];
                let r = reads.iter().find(|r| r.key == key).ok_or_else(bad_flow)?;
                HttpRequest {
                    method: HttpMethod::Post,
                    url: format!("{base}/v1/mb/{}/ack", r.mbid_hex()),
                    headers: vec![("authorization".into(), r.authorization())],
                    body: encode_ack_body(&r.rid, upto).to_vec(),
                }
            }
            Phase::Upload {
                plan,
                idx,
                pow,
                fetching_pow,
            } => {
                if *fetching_pow {
                    HttpRequest {
                        method: HttpMethod::Get,
                        url: format!("{base}/v1/pow"),
                        headers: Vec::new(),
                        body: Vec::new(),
                    }
                } else {
                    let p = &plan[*idx];
                    let mut headers = vec![("authorization".into(), p.authorization())];
                    if let Some(pow) = pow {
                        headers.push(("keylet-pow".into(), pow.clone()));
                    }
                    HttpRequest {
                        method: HttpMethod::Post,
                        url: format!("{base}/v1/mb/{}/segments", p.mbid_hex()),
                        headers,
                        body: encode_upload_body(&p.readers, &p.writer, &p.segment)?,
                    }
                }
            }
            Phase::Start | Phase::Done | Phase::Aborted => return Ok(None),
        };
        self.inflight = true;
        Ok(Some(req))
    }

    fn handle_inner(&mut self, v: &mut UnlockedVault, r: HttpResponse) -> Result<(), Error> {
        if !core::mem::take(&mut self.inflight) {
            return Err(bad_flow());
        }
        let status = r.status;
        let unexpected = || Error::SyncServer { status };
        match &mut self.phase {
            Phase::Download {
                reads,
                idx,
                after,
                held,
                segments,
                downs,
                pages,
                bytes,
            } => {
                let mut last_page = status == 404;
                if status == 200 {
                    let (hl, segs) = decode_download_body(&r.body)?;
                    *held = hl;
                    let more = r.header("keylet-more") == Some("1");
                    // Every page that promises more must move the cursor forward.
                    match segs.last() {
                        Some((last, _)) if *last > *after => *after = *last,
                        _ if more => return Err(bad_flow()),
                        _ => {}
                    }
                    *pages += 1;
                    *bytes = bytes.saturating_add(segs.iter().map(|(_, b)| b.len()).sum());
                    last_page =
                        !more || segs.is_empty() || *pages >= MAX_PAGES || *bytes >= MAX_BYTES;
                    segments.extend(segs);
                } else if status != 404 {
                    return Err(unexpected());
                }
                if last_page {
                    downs.push(Download {
                        key: reads[*idx].key,
                        held: core::mem::take(held),
                        segments: core::mem::take(segments),
                    });
                    let (reads, idx, downs) =
                        (core::mem::take(reads), *idx + 1, core::mem::take(downs));
                    self.phase = Self::download_of(reads, idx, downs);
                }
            }
            Phase::Ack { acks, idx, .. } => {
                match status {
                    204 => {
                        let (key, upto) = acks[*idx];
                        v.mailbox_acked(key, upto);
                    }
                    // Only a mailbox that expired under us may be missing.
                    404 => {}
                    _ => return Err(unexpected()),
                }
                *idx += 1;
            }
            Phase::Upload {
                plan,
                idx,
                pow,
                fetching_pow,
            } => {
                if *fetching_pow {
                    if status != 200 {
                        return Err(unexpected());
                    }
                    *pow = Some(pow_header(&r.body, &plan[*idx].mbid, self.pow_bits));
                    *fetching_pow = false;
                } else if status == 403 && pow.is_none() {
                    // An unknown mailbox answers 403 until its first upload carries proof of work.
                    *fetching_pow = true;
                } else if status == 200 {
                    let id = <[u8; 8]>::try_from(r.body.as_slice())
                        .map(u64::from_be_bytes)
                        .map_err(|_| bad_flow())?;
                    v.mailbox_uploaded(plan[*idx].ticket, id);
                    self.report.segments_uploaded += 1;
                    *idx += 1;
                    *pow = None;
                } else {
                    return Err(unexpected());
                }
            }
            Phase::Start | Phase::Done | Phase::Aborted => return Err(bad_flow()),
        }
        self.advance(v)
    }
}

/// The POSTs that deliver a removed device's `wiped` report (ADR 0008 §3 step 4) to the server
/// at `server_url`. The genesis mailbox already exists, so no proof of work is needed; the
/// answers don't matter. Built from [`crate::UnlockedVault::wiped_report`] before the wipe.
pub fn wiped_report_requests(
    server_url: &str,
    uploads: &[PlannedUpload],
) -> Result<Vec<HttpRequest>, Error> {
    let round = SyncRound::new(server_url)?;
    uploads
        .iter()
        .map(|p| {
            Ok(HttpRequest {
                method: HttpMethod::Post,
                url: format!("{}/v1/mb/{}/segments", round.base, p.mbid_hex()),
                headers: vec![("authorization".into(), p.authorization())],
                body: encode_upload_body(&p.readers, &p.writer, &p.segment)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKeys, KdfParams, Vault, Welcome, device_record};
    use keylet_crypto::random_bytes;

    const PW: &str = "correct horse battery staple";

    fn keys(n: u8) -> DeviceKeys {
        DeviceKeys::from_secret_bytes(&[n; 96])
    }

    /// Device A with a sponsored peer B (not opened), so A has someone to write to.
    fn vault_with_peer() -> (tempfile::TempDir, UnlockedVault) {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfParams::INSECURE_TEST;
        let c = Vault::create_with_params(&dir.path().join("a.db"), PW, p, keys(1), None).unwrap();
        let mut a = c.vault;
        let rec = device_record(&keys(2), random_bytes().unwrap(), p);
        let s = a.sponsor(PW, rec).unwrap();
        let w = Welcome::decode(&s.welcome).unwrap();
        drop(
            Vault::join_with_params(&dir.path().join("b.db"), &w, PW, p, keys(2), &s.export.wire)
                .unwrap(),
        );
        (dir, a)
    }

    fn header<'a>(r: &'a HttpRequest, name: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn resp(status: u16, body: Vec<u8>) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![],
            body,
        }
    }

    #[test]
    fn url_validation() {
        assert!(SyncRound::new("http://localhost:8080").is_ok());
        assert!(SyncRound::new("https://sync.example.com/").is_ok());
        for bad in ["", "ftp://x", "sync.example.com", "http:/x", "https://"] {
            assert!(
                matches!(SyncRound::new(bad), Err(Error::InvalidServerUrl)),
                "{bad}"
            );
        }
    }

    #[test]
    fn trailing_slash_is_stripped_once() {
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("https://sync.example.com/").unwrap();
        let q = r.next_request(&mut a).unwrap().unwrap();
        assert!(
            q.url.starts_with("https://sync.example.com/v1/mb/"),
            "{}",
            q.url
        );
    }

    #[test]
    fn empty_server_gets_gets_then_an_announcing_upload_with_pow() {
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("http://srv").unwrap().with_pow_bits(4);
        let mut seq: Vec<(HttpMethod, String)> = vec![];
        let mut pow_seen = false;
        let mut forbidden_once = false;
        while let Some(q) = r.next_request(&mut a).unwrap() {
            seq.push((q.method, q.url.clone()));
            let rsp = if q.method == HttpMethod::Get && q.url.contains("/v1/pow") {
                assert!(header(&q, "authorization").is_none());
                resp(200, vec![5; 32])
            } else if q.method == HttpMethod::Get {
                assert!(header(&q, "authorization").unwrap().starts_with("Bearer "));
                resp(404, vec![])
            } else if q.url.ends_with("/segments") {
                if header(&q, "keylet-pow").is_some() {
                    pow_seen = true;
                    resp(200, 77u64.to_be_bytes().to_vec())
                } else {
                    forbidden_once = true;
                    resp(403, vec![])
                }
            } else {
                panic!("unexpected {}", q.url)
            };
            r.handle_response(&mut a, rsp).unwrap();
        }
        assert!(forbidden_once && pow_seen);
        let kinds: Vec<_> = seq.iter().map(|(m, _)| *m).collect();
        assert_eq!(kinds[0], HttpMethod::Get);
        assert!(seq[0].1.contains("/segments?rid=") && seq[0].1.ends_with("&after=0"));
        let first_post = kinds.iter().position(|m| *m == HttpMethod::Post).unwrap();
        assert!(kinds[..first_post].iter().all(|m| *m == HttpMethod::Get));
        assert!(seq.iter().any(|(_, u)| u.ends_with("/v1/pow")));
        let rep = r.report();
        assert!(rep.finished);
        // The records segment and the one-time v2 hello (ADR 0008 §5).
        assert_eq!(rep.segments_uploaded, 2);
        assert!(r.next_request(&mut a).unwrap().is_none());
    }

    #[test]
    fn a_500_aborts_and_the_round_stays_over() {
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("http://srv").unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        let e = r.handle_response(&mut a, resp(500, vec![])).unwrap_err();
        assert!(matches!(e, Error::SyncServer { status: 500 }), "{e:?}");
        assert!(r.next_request(&mut a).unwrap().is_none());
        assert!(!r.report().finished);
    }

    #[test]
    fn debug_redacts_the_token() {
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("http://srv").unwrap();
        let q = r.next_request(&mut a).unwrap().unwrap();
        let tok = header(&q, "authorization").unwrap().to_owned();
        let dbg = format!("{q:?}");
        assert!(!dbg.contains(&tok) && !dbg.contains(tok.trim_start_matches("Bearer ")));
    }

    // ---- review fixes -------------------------------------------------------------------

    fn page(segs: &[(u64, &[u8])], more: bool) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: if more {
                vec![("Keylet-More".into(), "1".into())]
            } else {
                vec![]
            },
            body: keylet_sync::mailbox::encode_download_body(&[], segs),
        }
    }

    fn after_of(q: &HttpRequest) -> u64 {
        q.url.rsplit("after=").next().unwrap().parse().unwrap()
    }

    /// A real segment sealed for the vault's own mailbox, taken from a first round's upload.
    fn real_segment(a: &mut UnlockedVault) -> Vec<u8> {
        let mut r = SyncRound::new("http://srv").unwrap().with_pow_bits(4);
        let mut seg = None;
        while let Some(q) = r.next_request(a).unwrap() {
            let rsp = if q.method == HttpMethod::Get && q.url.contains("/v1/pow") {
                resp(200, vec![5; 32])
            } else if q.method == HttpMethod::Get {
                resp(404, vec![])
            } else if header(&q, "keylet-pow").is_some() {
                seg = Some(keylet_sync::mailbox::decode_upload_body(&q.body).unwrap().2);
                resp(200, 77u64.to_be_bytes().to_vec())
            } else {
                resp(403, vec![])
            };
            r.handle_response(a, rsp).unwrap();
        }
        seg.unwrap()
    }

    #[test]
    fn a_page_that_does_not_advance_aborts_the_round() {
        for first in [vec![], vec![(0u64, vec![1u8])]] {
            let (_d, mut a) = vault_with_peer();
            let mut r = SyncRound::new("http://srv").unwrap();
            r.next_request(&mut a).unwrap().unwrap();
            let segs: Vec<(u64, &[u8])> = first.iter().map(|(i, b)| (*i, b.as_slice())).collect();
            let e = r.handle_response(&mut a, page(&segs, true)).unwrap_err();
            assert!(matches!(e, Error::Sync(_)), "{e:?}");
            assert!(r.next_request(&mut a).unwrap().is_none());
            assert!(!r.report().finished);
        }
        // A later page that repeats the cursor is refused as well.
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("http://srv").unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        r.handle_response(&mut a, page(&[(5, b"x")], true)).unwrap();
        let q = r.next_request(&mut a).unwrap().unwrap();
        assert_eq!(after_of(&q), 5);
        assert!(r.handle_response(&mut a, page(&[(5, b"x")], true)).is_err());
    }

    #[test]
    fn a_mailbox_is_paged_at_most_64_times_per_round() {
        let (_d, mut a) = vault_with_peer();
        let mut r = SyncRound::new("http://srv").unwrap();
        let mut gets = 0u64;
        loop {
            let q = r.next_request(&mut a).unwrap().unwrap();
            if q.method == HttpMethod::Post {
                break;
            }
            gets += 1;
            assert!(gets <= 64, "paging never stopped");
            r.handle_response(&mut a, page(&[(gets, b"x")], true))
                .unwrap();
        }
        assert_eq!(gets, 64);
    }

    #[test]
    fn a_junk_segment_does_not_move_the_ack() {
        let (_d, mut a) = vault_with_peer();
        let seg = real_segment(&mut a);
        let mut r = SyncRound::new("http://srv").unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        let junk = vec![9u8; 200];
        r.handle_response(&mut a, page(&[(3, &seg), (u64::MAX, &junk)], false))
            .unwrap();
        let q = r.next_request(&mut a).unwrap().unwrap();
        assert!(q.url.ends_with("/ack"), "{}", q.url);
        let (_, upto) = keylet_sync::mailbox::decode_ack_body(&q.body).unwrap();
        assert_eq!(upto, 3);
    }

    #[test]
    fn another_server_starts_from_zero() {
        let (_d, mut a) = vault_with_peer();
        let seg = real_segment(&mut a);
        let mut r = SyncRound::new("http://srv").unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        r.handle_response(&mut a, page(&[(3, &seg)], false))
            .unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        r.handle_response(&mut a, resp(204, vec![])).unwrap();
        // Same server (spelled with a trailing slash and another host case): resumes.
        let mut same = SyncRound::new("http://SRV/").unwrap();
        assert_eq!(after_of(&same.next_request(&mut a).unwrap().unwrap()), 3);
        // Another server: from the start.
        let mut other = SyncRound::new("http://other").unwrap();
        assert_eq!(after_of(&other.next_request(&mut a).unwrap().unwrap()), 0);
    }

    #[test]
    fn a_failed_plan_still_commits_the_cursor() {
        let (_d, mut a) = vault_with_peer();
        let seg = real_segment(&mut a);
        let mut r = SyncRound::new("http://srv").unwrap();
        r.fail_plan = true;
        r.next_request(&mut a).unwrap().unwrap();
        r.handle_response(&mut a, page(&[(3, &seg)], false))
            .unwrap();
        r.next_request(&mut a).unwrap().unwrap();
        r.handle_response(&mut a, resp(204, vec![])).unwrap_err();
        assert!(r.next_request(&mut a).unwrap().is_none());
        // Locked and unlocked again: the cursor was saved.
        let mut b = a.lock().unlock(PW, keys(1)).unwrap();
        assert_eq!(b.mailbox_reads()[0].after, 3);
        let mut again = SyncRound::new("http://srv").unwrap();
        assert_eq!(after_of(&again.next_request(&mut b).unwrap().unwrap()), 3);
    }
}
