//! An in-memory Keylet Sync server (ADR 0003 §14 "Server API") and a platform-style round.

use keylet_sync::mailbox::{
    decode_ack_body, decode_download_body, decode_upload_body, encode_ack_body,
    encode_download_body, encode_upload_body,
};
use keylet_sync::{Download, Engine, PlannedUpload, ReceiveReport};
use std::collections::{BTreeMap, BTreeSet};

pub struct Seg {
    pub id: u64,
    pub readers: BTreeSet<[u8; 16]>,
    pub writer: [u8; 16],
    pub bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Mb {
    pub token: [u8; 32],
    pub next: u64,
    pub segs: Vec<Seg>,
}

#[derive(Default)]
pub struct Server {
    pub boxes: BTreeMap<[u8; 16], Mb>,
    pub posts: usize,
    /// Every segment ever accepted, kept after acks (what a malicious server could hand out).
    pub log: Vec<Vec<u8>>,
}

impl Server {
    pub fn post(&mut self, mbid: &[u8; 16], token: &[u8; 32], body: &[u8]) -> Option<u64> {
        let (readers, writer, seg) = decode_upload_body(body).ok()?;
        let b = self.boxes.entry(*mbid).or_insert_with(|| Mb {
            token: *token,
            next: 1,
            segs: vec![],
        });
        if b.token != *token {
            return None;
        }
        let id = b.next;
        b.next += 1;
        b.segs.push(Seg {
            id,
            readers: readers.into_iter().collect(),
            writer,
            bytes: seg.clone(),
        });
        self.log.push(seg);
        self.posts += 1;
        Some(id)
    }

    pub fn post_upload(&mut self, p: &PlannedUpload) -> u64 {
        let body = encode_upload_body(&p.readers, &p.writer, &p.segment).unwrap();
        self.post(&p.mbid, &p.token, &body)
            .expect("upload accepted")
    }

    pub fn get(&self, mbid: &[u8; 16], token: &[u8; 32], rid: &[u8; 16], after: u64) -> Vec<u8> {
        let Some(b) = self.boxes.get(mbid).filter(|b| b.token == *token) else {
            return encode_download_body(&[], &[]);
        };
        let held: Vec<u64> = b
            .segs
            .iter()
            .filter(|s| s.writer == *rid)
            .map(|s| s.id)
            .collect();
        let segs: Vec<(u64, &[u8])> = b
            .segs
            .iter()
            .filter(|s| s.id > after && s.readers.contains(rid))
            .map(|s| (s.id, s.bytes.as_slice()))
            .collect();
        encode_download_body(&held, &segs)
    }

    pub fn ack(&mut self, mbid: &[u8; 16], token: &[u8; 32], body: &[u8]) {
        let (rid, upto) = decode_ack_body(body).unwrap();
        let Some(b) = self.boxes.get_mut(mbid).filter(|b| b.token == *token) else {
            return;
        };
        for s in &mut b.segs {
            if s.id <= upto {
                s.readers.remove(&rid);
            }
        }
        b.segs.retain(|s| !s.readers.is_empty());
    }

    pub fn total(&self) -> usize {
        self.boxes.values().map(|b| b.segs.len()).sum()
    }
}

/// Every segment addressed to `e` (by any of its mailboxes), unacked, as downloads.
pub fn downloads(e: &Engine, s: &Server) -> Vec<Download> {
    e.mailbox_reads()
        .iter()
        .map(|r| {
            let body = s.get(&r.mbid, &r.token, &r.rid, r.after);
            let (held, segments) = decode_download_body(&body).unwrap();
            Download {
                key: r.key,
                held,
                segments,
            }
        })
        .collect()
}

/// One sync round of one device, as a platform would run it; returns the receive report.
pub fn round(e: &mut Engine, s: &mut Server, now: u64) -> ReceiveReport {
    let reads = e.mailbox_reads();
    let downs = downloads(e, s);
    let (rep, acks) = e.mailbox_receive(downs, now);
    for (key, upto) in acks {
        let r = reads.iter().find(|r| r.key == key).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
        e.mailbox_acked(key, upto);
    }
    for p in e.mailbox_plan().unwrap() {
        let id = s.post_upload(&p);
        e.mailbox_uploaded(p.ticket, id);
    }
    rep
}
