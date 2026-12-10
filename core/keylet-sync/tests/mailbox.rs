//! The client half of the Keylet Sync mailbox (ADR 0003 §14) against an in-memory fake server.

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, ItemId, Olk, VaultId, VaultKey};
use keylet_sync::mailbox::{
    MAX_READERS, MAX_SEGMENT, POW_BITS, Segment, decode_ack_body, decode_download_body,
    decode_upload_body, encode_ack_body, encode_download_body, encode_upload_body, open_segment,
    pow_header, pow_ok, pow_solve, seal_segment,
};
use keylet_sync::{DeviceRecord, Download, Engine, KeyId, SyncState, VersionVector};
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];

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
        ext: Default::default(),
    }
}

/// Device 1 creates the vault and adds 2..=n, who join from its export. Like a sponsor,
/// device 1 records the export VV as each joiner's ack.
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
                common::anchor(IDS[0], keys(1).dpk()),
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

// ---- the fake server (ADR 0003 §14 "Server API") ----------------------------------------

struct Seg {
    id: u64,
    readers: BTreeSet<[u8; 16]>,
    writer: [u8; 16],
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Mb {
    token: [u8; 32],
    next: u64,
    segs: Vec<Seg>,
}

#[derive(Default)]
struct Server {
    boxes: BTreeMap<[u8; 16], Mb>,
    posts: usize,
}

impl Server {
    fn post(&mut self, mbid: &[u8; 16], token: &[u8; 32], body: &[u8]) -> Option<u64> {
        let (readers, writer, seg) = decode_upload_body(body).ok()?;
        if seg.len() > MAX_SEGMENT {
            return None;
        }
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
            bytes: seg,
        });
        self.posts += 1;
        Some(id)
    }

    fn get(&self, mbid: &[u8; 16], token: &[u8; 32], rid: &[u8; 16], after: u64) -> Vec<u8> {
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

    fn ack(&mut self, mbid: &[u8; 16], token: &[u8; 32], body: &[u8]) {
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

    fn total(&self) -> usize {
        self.boxes.values().map(|b| b.segs.len()).sum()
    }

    fn drop_all(&mut self) {
        for b in self.boxes.values_mut() {
            b.segs.clear();
        }
    }
}

/// One sync round of one device, as a platform would run it.
fn round(e: &mut Engine, s: &mut Server, now: u64) {
    let reads = e.mailbox_reads();
    let mut downs = vec![];
    for r in &reads {
        let body = s.get(&r.mbid, &r.token, &r.rid, r.after);
        let (held, segments) = decode_download_body(&body).unwrap();
        downs.push(Download {
            key: r.key,
            held,
            segments,
        });
    }
    let (_rep, acks) = e.mailbox_receive(downs, now);
    for (key, upto) in acks {
        let r = reads.iter().find(|r| r.key == key).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
        e.mailbox_acked(key, upto);
    }
    for p in e.mailbox_plan().unwrap() {
        let body = encode_upload_body(&p.readers, &p.writer, &p.segment).unwrap();
        let id = s.post(&p.mbid, &p.token, &body).expect("upload accepted");
        e.mailbox_uploaded(p.ticket, id);
    }
}

fn same_state(a: &Engine, b: &Engine) {
    assert_eq!(*a.state_bytes(), *b.state_bytes());
    assert_eq!(a.version_vector(), b.version_vector());
}

// a ------------------------------------------------------------------------------------

#[test]
fn devices_that_never_overlap_converge_and_the_server_empties() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "from a", T0 + 20);
    put(&mut e[1], 2, "from b", T0 + 21);
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            round(d, &mut s, now);
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert_eq!(e[0].visible_items().len(), 2);
    assert_eq!(s.total(), 0, "every segment was acked and deleted");
}

#[test]
fn a_settled_pair_uploads_nothing_more() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "x", T0 + 20);
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            round(d, &mut s, now);
            now += 10;
        }
    }
    let posts = s.posts;
    for d in e.iter_mut() {
        round(d, &mut s, now);
        now += 10;
    }
    assert_eq!(s.posts, posts);
}

// b ------------------------------------------------------------------------------------

#[test]
fn rotation_reaches_a_device_still_reading_the_old_mailbox() {
    let mut e = group(3);
    let mut s = Server::default();
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    put(&mut e[0], 1, "after", T0 + 32);
    assert_eq!(e[0].epoch(), 1);
    assert_eq!(e[1].epoch(), 0);
    let mut now = T0 + 100;
    for _ in 0..3 {
        for d in e.iter_mut().take(2) {
            round(d, &mut s, now);
            now += 10;
        }
    }
    assert_eq!(e[1].epoch(), 1);
    assert_eq!(e[1].write_key(), e[0].write_key());
    same_state(&e[0], &e[1]);
    assert!(e[1].item(&item(1)).is_some_and(|i| i.visible()));
    assert_eq!(s.total(), 0);
    // B's next edit travels through the new mailbox.
    put(&mut e[1], 2, "from b", now);
    for i in [1, 0, 1, 0] {
        round(&mut e[i], &mut s, now + 10);
        now += 10;
    }
    same_state(&e[0], &e[1]);
    assert!(e[0].item(&item(2)).is_some_and(|i| i.visible()));
    assert_eq!(s.total(), 0);
}

// c ------------------------------------------------------------------------------------

#[test]
fn a_dropped_segment_is_sent_again() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "x", T0 + 20);
    round(&mut e[0], &mut s, T0 + 100);
    // The records, and the one-time v2 announcement (ADR 0008 §2).
    assert_eq!(s.total(), 2);
    s.drop_all();
    let before = s.posts;
    round(&mut e[0], &mut s, T0 + 110);
    assert_eq!(s.posts, before + 1, "the lost segment was planned again");
    let mut now = T0 + 120;
    for _ in 0..3 {
        for d in e.iter_mut() {
            round(d, &mut s, now);
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert_eq!(s.total(), 0);
}

// d ------------------------------------------------------------------------------------

fn genesis_olk(e: &Engine) -> (KeyId, Olk) {
    let k = e.key_ring().genesis().unwrap();
    (k, Olk::derive(&vk0(), &V, k.0))
}

fn deliver(e: &mut Engine, key: KeyId, segs: Vec<Vec<u8>>, now: u64) {
    let segments = segs
        .into_iter()
        .enumerate()
        .map(|(i, b)| (i as u64 + 1, b))
        .collect::<Vec<_>>();
    let held = segments.iter().map(|(i, _)| *i).collect();
    let (_, acks) = e.mailbox_receive(
        vec![Download {
            key,
            held,
            segments,
        }],
        now,
    );
    assert_eq!(acks.len(), 1);
}

#[test]
fn only_a_verified_active_writer_counts_for_acks() {
    let mut e = group(3);
    // C is removed; B learns of it.
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    let recs = e[0].records_missing_from(e[1].version_vector());
    e[1].receive(&recs, T0 + 31);
    let (key, olk) = genesis_olk(&e[1]);
    let mut forged = VersionVector::new();
    forged.set(IDS[0], 999);
    forged.set(IDS[1], 999);

    // 1. A removed writer with a valid signature of its own.
    let seg = Segment {
        writer: IDS[2],
        vv: forged.clone(),
        records: vec![],
    };
    let wire = seal_segment(&olk, &V, key, &seg, |m| keys(3).sign(m)).unwrap();
    let before = e[1].sync_state().acks;
    deliver(&mut e[1], key, vec![wire], T0 + 40);
    assert_eq!(e[1].sync_state().acks, before);

    // 2. An honest writer's name signed with someone else's key.
    let seg = Segment {
        writer: IDS[0],
        vv: forged.clone(),
        records: vec![],
    };
    let wire = seal_segment(&olk, &V, key, &seg, |m| keys(3).sign(m)).unwrap();
    deliver(&mut e[1], key, vec![wire], T0 + 41);
    assert_eq!(e[1].sync_state().acks, before);

    // 3. Control: the same segment signed by the active writer counts.
    let seg = Segment {
        writer: IDS[0],
        vv: forged,
        records: vec![],
    };
    let wire = seal_segment(&olk, &V, key, &seg, |m| keys(1).sign(m)).unwrap();
    deliver(&mut e[1], key, vec![wire], T0 + 42);
    assert_eq!(e[1].sync_state().acks[&IDS[0]].get(&IDS[0]), 999);
}

// e ------------------------------------------------------------------------------------

fn sample_segment() -> (Olk, KeyId, Segment) {
    let mut vv = VersionVector::new();
    vv.set(IDS[0], 4);
    vv.set(IDS[1], 2);
    let seg = Segment {
        writer: IDS[0],
        vv,
        records: vec![vec![1, 2, 3], vec![9; 500]],
    };
    (Olk::from_bytes([5; 32]), (3, [8; 32]), seg)
}

#[test]
fn segment_round_trips_and_is_padded() {
    let (olk, key, seg) = sample_segment();
    let wire = seal_segment(&olk, &V, key, &seg, |m| keys(1).sign(m)).unwrap();
    assert!(wire.len() >= 1024);
    let o = open_segment(&olk, &V, key, &wire).unwrap();
    assert_eq!(o.writer, seg.writer);
    assert_eq!(o.vv, seg.vv);
    assert_eq!(o.records, seg.records);
    assert!(o.verify(&keys(1).dpk()));
    assert!(!o.verify(&keys(2).dpk()));
}

#[test]
fn bad_segments_are_rejected() {
    let (olk, key, seg) = sample_segment();
    let wire = seal_segment(&olk, &V, key, &seg, |m| keys(1).sign(m)).unwrap();
    // Tampered.
    for i in [0usize, 3, 9, 30, wire.len() / 2, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(open_segment(&olk, &V, key, &bad).is_err(), "byte {i}");
    }
    assert!(open_segment(&olk, &V, key, &wire[..wire.len() - 1]).is_err());
    // Oversized.
    assert!(open_segment(&olk, &V, key, &vec![0u8; MAX_SEGMENT + 1]).is_err());
    // Wrong epoch, commit, vault or key.
    assert!(open_segment(&olk, &V, (4, key.1), &wire).is_err());
    assert!(open_segment(&olk, &V, (3, [1; 32]), &wire).is_err());
    assert!(open_segment(&olk, &[1; 16], key, &wire).is_err());
    assert!(open_segment(&Olk::from_bytes([6; 32]), &V, key, &wire).is_err());
}

#[test]
fn upload_body_round_trips_and_is_strict() {
    let readers = [[1u8; 16], [2; 16]];
    let body = encode_upload_body(&readers, &[3; 16], b"seg").unwrap();
    assert_eq!(body[0], 2);
    assert_eq!(
        decode_upload_body(&body).unwrap(),
        (readers.to_vec(), [3; 16], b"seg".to_vec())
    );
    assert!(encode_upload_body(&[], &[3; 16], b"seg").is_err());
    let many = vec![[0u8; 16]; MAX_READERS];
    assert!(encode_upload_body(&many, &[3; 16], b"s").is_ok());
    let too_many = vec![[0u8; 16]; MAX_READERS + 1];
    assert!(encode_upload_body(&too_many, &[3; 16], b"s").is_err());
    // n = 0 and truncation on the wire.
    let mut zero = body.clone();
    zero[0] = 0;
    assert!(decode_upload_body(&zero).is_err());
    assert!(decode_upload_body(&body[..10]).is_err());
    assert!(decode_upload_body(&[]).is_err());
    // n = 256 can't be expressed; a body claiming 255 readers but short is rejected.
    let mut short = vec![255u8];
    short.extend_from_slice(&[0; 16 * 10]);
    assert!(decode_upload_body(&short).is_err());
}

#[test]
fn download_body_round_trips_and_is_strict() {
    let body = encode_download_body(&[5, 9], &[(6, b"abc"), (7, b"")]);
    let (held, segs) = decode_download_body(&body).unwrap();
    assert_eq!(held, vec![5, 9]);
    assert_eq!(segs, vec![(6, b"abc".to_vec()), (7, vec![])]);
    assert_eq!(
        decode_download_body(&encode_download_body(&[], &[])).unwrap(),
        (vec![], vec![])
    );
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(decode_download_body(&trailing).is_err());
    assert!(decode_download_body(&body[..body.len() - 1]).is_err());
    assert!(decode_download_body(&[0, 0, 0]).is_err());
    // A huge held count with no data behind it.
    assert!(decode_download_body(&[0xff, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn ack_body_round_trips_and_is_strict() {
    let body = encode_ack_body(&[7; 16], 42);
    assert_eq!(body.len(), 24);
    assert_eq!(decode_ack_body(&body).unwrap(), ([7; 16], 42));
    let mut longer = body.clone();
    longer.push(0);
    assert!(decode_ack_body(&longer).is_err());
    assert!(decode_ack_body(&body[..23]).is_err());
}

// f ------------------------------------------------------------------------------------

#[test]
fn proof_of_work_solves_and_verifies() {
    assert_eq!(POW_BITS, 20);
    let (challenge, mbid) = ([1u8; 24], [2u8; 16]);
    let nonce = pow_solve(&challenge, &mbid, 8);
    assert!(pow_ok(&challenge, &mbid, nonce, 8));
    // `pow_solve` returns the smallest nonce, so every smaller one must fail.
    for n in 0..nonce {
        assert!(!pow_ok(&challenge, &mbid, n, 8), "nonce {n}");
    }
    assert!(pow_ok(&challenge, &mbid, nonce, 0));
    assert!(!pow_ok(&challenge, &mbid, nonce, 256));
}

// g ------------------------------------------------------------------------------------

#[test]
fn mailbox_state_survives_encode_and_restore() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "x", T0 + 20);
    round(&mut e[0], &mut s, T0 + 100);
    round(&mut e[0], &mut s, T0 + 110);
    let st = e[0].sync_state();
    assert!(!st.mailboxes.is_empty(), "an upload left mailbox state");
    assert!(st.mailboxes.values().any(|m| !m.held.is_empty()));
    assert!(st.mailboxes.values().any(|m| m.announced.is_some()));
    let bytes = st.encode();
    assert_eq!(SyncState::decode(&bytes, &V).unwrap(), st);

    let mut disk = Disk::default();
    disk.save(&mut e[0]);
    let r = disk.restore_input(&e[0]);
    let back = Engine::restore(
        r,
        keys(1),
        VaultKey::from_bytes(*e[0].write_vk().expose()),
        T0 + 200,
    )
    .unwrap();
    assert_eq!(back.sync_state(), st);
    assert_eq!(
        back.mailbox_reads()
            .iter()
            .map(|r| (r.key, r.after))
            .collect::<Vec<_>>(),
        e[0].mailbox_reads()
            .iter()
            .map(|r| (r.key, r.after))
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_state_without_mailboxes_decodes_as_empty() {
    let e = group(2);
    let st = e[0].sync_state();
    assert!(st.mailboxes.is_empty());
    let back = SyncState::decode(&st.encode(), &V).unwrap();
    assert!(back.mailboxes.is_empty());
}

#[test]
fn mailbox_ref_debug_hides_the_token() {
    let e = group(1);
    let r = &e[0].mailbox_reads()[0];
    let dbg = format!("{r:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains(&format!("{:?}", *r.token)));
}

#[test]
fn pow_header_is_challenge_then_nonce_in_hex() {
    let (challenge, mbid) = ([0xabu8; 24], [2u8; 16]);
    let h = pow_header(&challenge, &mbid, 8);
    assert_eq!(h.len(), (24 + 8) * 2);
    assert!(
        h.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    let bytes: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(&bytes[..24], &challenge);
    let nonce = u64::from_be_bytes(bytes[24..].try_into().unwrap());
    assert_eq!(nonce, pow_solve(&challenge, &mbid, 8));
    assert!(pow_ok(&challenge, &mbid, nonce, 8));
}

#[test]
fn mailbox_ref_header_helpers_match_hand_computed_values() {
    let mut r = group(1)[0].mailbox_reads()[0].clone();
    r.mbid = [
        0x00, 0x01, 0x0a, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
        0xc0,
    ];
    assert_eq!(r.mbid_hex(), "00010aff102030405060708090a0b0c0");
    // 32 bytes 0xfb 0xff ... exercise the url-safe alphabet and the 2-byte tail.
    let mut t = [0xffu8; 32];
    t[0] = 0xfb;
    r.token = zeroize::Zeroizing::new(t);
    assert_eq!(r.authorization(), format!("Bearer -{}8", "_".repeat(41)));
    r.token = zeroize::Zeroizing::new([0u8; 32]);
    assert_eq!(r.authorization(), format!("Bearer {}", "A".repeat(43)));
    assert!(!format!("{r:?}").contains("AAAA"));
}

// ---- record size cap -------------------------------------------------------------------

fn big_put(e: &mut Engine, id: u8, n: usize, now: u64) -> Result<Vec<u8>, keylet_sync::Error> {
    e.put(
        item(id),
        vec![(0, Value::Int(0)), (16, Value::Text("x".repeat(n)))],
        now,
    )
}

#[test]
fn an_oversized_record_is_refused_and_the_engine_stays_usable() {
    let mut e = group(1);
    let e = &mut e[0];
    let vv = e.version_vector().clone();
    let before = e.state_bytes().to_vec();
    let r = big_put(e, 1, keylet_sync::MAX_RECORD + 10, T0 + 20);
    assert!(
        matches!(r, Err(keylet_sync::Error::RecordTooLarge)),
        "{r:?}"
    );
    assert_eq!(*e.version_vector(), vv);
    assert_eq!(*e.state_bytes(), before);
    put(e, 2, "fine", T0 + 21);
    assert_eq!(e.visible_items().len(), 1);
}

/// Largest text length whose record still fits.
fn largest_fit() -> usize {
    let (mut lo, mut hi) = (0usize, keylet_sync::MAX_RECORD);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let mut probe = group(1).remove(0);
        if big_put(&mut probe, 1, mid, T0 + 30).is_ok() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

#[test]
fn a_record_just_under_the_cap_travels_and_converges() {
    let mut e = group(2);
    let n = largest_fit();
    assert!(n > keylet_sync::MAX_RECORD / 2);
    let rec = big_put(&mut e[0], 1, n, T0 + 30).unwrap();
    assert!(rec.len() <= keylet_sync::MAX_RECORD);
    let mut s = Server::default();
    let mut now = T0 + 100;
    for _ in 0..4 {
        for d in e.iter_mut() {
            round(d, &mut s, now);
            now += 10;
        }
    }
    same_state(&e[0], &e[1]);
    assert_eq!(e[1].visible_items().len(), 1);
}

#[test]
fn an_oversized_received_record_is_dropped() {
    let mut e = group(2);
    let (a, b) = e.split_at_mut(1);
    let mut rec = put_record(&mut a[0]);
    rec.resize(keylet_sync::MAX_RECORD + 1, 0);
    let rep = b[0].receive(&[rec], T0 + 50);
    assert_eq!(rep.invalid, 1);
    assert!(b[0].visible_items().is_empty());
}

fn put_record(e: &mut Engine) -> Vec<u8> {
    e.put(item(9), vec![(16, Value::Text("hi".into()))], T0 + 40)
        .unwrap()
}

// ---- review fixes ------------------------------------------------------------------------

#[test]
fn a_junk_segment_does_not_move_the_cursor() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "x", T0 + 20);
    round(&mut e[0], &mut s, T0 + 100);
    let real = s
        .boxes
        .values()
        .flat_map(|b| b.segs.iter())
        .next()
        .unwrap()
        .bytes
        .clone();
    let (key, _) = genesis_olk(&e[1]);
    let (_, acks) = e[1].mailbox_receive(
        vec![Download {
            key,
            held: vec![],
            segments: vec![(5, real), (u64::MAX, vec![7; 300])],
        }],
        T0 + 200,
    );
    assert_eq!(acks, vec![(key, 5)]);
    // Only junk: nothing to ack at all.
    let (_, acks) = e[1].mailbox_receive(
        vec![Download {
            key,
            held: vec![],
            segments: vec![(u64::MAX, vec![7; 300])],
        }],
        T0 + 210,
    );
    assert!(acks.is_empty());
}

#[test]
fn binding_another_server_resets_cursors_and_held_segments() {
    let mut e = group(2);
    let mut s = Server::default();
    put(&mut e[0], 1, "x", T0 + 20);
    let mut now = T0 + 100;
    for _ in 0..3 {
        for d in e.iter_mut() {
            round(d, &mut s, now);
            now += 10;
        }
    }
    let a = [1u8; 32];
    e[0].mailbox_bind_server(a);
    e[1].mailbox_bind_server(a);
    // Rebuild some state under server A.
    put(&mut e[0], 2, "y", now);
    round(&mut e[0], &mut s, now + 1);
    round(&mut e[1], &mut s, now + 2);
    assert!(e[1].mailbox_reads().iter().any(|r| r.after > 0));
    assert!(
        e[0].sync_state()
            .mailboxes
            .values()
            .any(|m| !m.held.is_empty())
    );
    // The same server changes nothing.
    e[1].mailbox_bind_server(a);
    assert!(e[1].mailbox_reads().iter().any(|r| r.after > 0));
    // Another one resets everything, including held segments.
    e[1].mailbox_bind_server([2; 32]);
    e[0].mailbox_bind_server([2; 32]);
    assert!(e[1].mailbox_reads().iter().all(|r| r.after == 0));
    let st = e[0].sync_state();
    assert!(
        st.mailboxes
            .values()
            .all(|m| m.held.is_empty() && m.after == 0)
    );
    assert_eq!(st.mailbox_server, Some([2; 32]));
    let back = SyncState::decode(&st.encode(), &V).unwrap();
    assert_eq!(back, st);
}

#[test]
fn a_server_binding_alone_round_trips() {
    let e = group(2);
    let mut st = e[0].sync_state();
    st.mailbox_server = Some([9; 32]);
    assert_eq!(SyncState::decode(&st.encode(), &V).unwrap(), st);
}
