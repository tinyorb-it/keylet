//! ADR 0013 step 3c: the clean cutover over the mailbox. Real engines, real signatures, an
//! in-memory Keylet Sync server. End to end (one device starts, a concurrent start, joins by
//! password, the 90-day removal, relays of a removal, a purge and a wipe, retirement, archive
//! deletion), B-T9 (V5), B-T12 (N4), persistence, and an unchanged vault's byte-identical traffic.

mod common;

use common::mbserver::{Server, downloads};
use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{
    DeviceId, DeviceKeys, DevicePqKey, ItemId, KdfClass, VaultId, VaultKey, XWingKeyPair,
};
use keylet_sync::cutover::Decision;
use keylet_sync::mailbox::{decode_download_body, encode_ack_body, open_segment};
use keylet_sync::qchain::{ChainId, QKeys};
use keylet_sync::qreg::InviteeKeys;
use keylet_sync::qsync::{ARCHIVE_KEEP_MS, DeviceChain, JOIN_WINDOW_MS, QSigner, QSync};
use keylet_sync::{DeviceRecord, Download, Engine, Error, KeyId, PlannedUpload, WipeStatus};
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 3600 * 1000;
const PW: &str = "correct horse battery staple";

fn id(n: u8) -> DeviceId {
    [n; 16]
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
        device_id: id(n),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn item(n: u8) -> ItemId {
    [n; 16]
}

struct Dev {
    n: u8,
    e: Engine,
    q: QSync,
    keys: DeviceKeys,
    pq: DevicePqKey,
    qkeys: QKeys,
}

impl Dev {
    fn new(n: u8, e: Engine) -> Self {
        let pq = DevicePqKey::from_seed(&[n.wrapping_add(100); 32]);
        let fresh = XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]);
        Self {
            n,
            e,
            q: QSync::new(V, id(n)),
            keys: keys(n),
            qkeys: QKeys::new(&pq, fresh.public()),
            pq,
        }
    }

    fn me(&self) -> DeviceId {
        id(self.n)
    }

    /// One master-password entry.
    fn entry(&mut self, now: u64) -> keylet_sync::qsync::EntryReport {
        let signer = QSigner {
            keys: &self.keys,
            pq: &self.pq,
            qkeys: &self.qkeys,
            qdk: &XWingKeyPair::from_seed(&[self.n.wrapping_add(200); 32]),
        };
        let (rep, _keys) = self
            .q
            .password_entry(&self.e, PW, self.keys.dkpk_pair(), &signer, now)
            .unwrap();
        rep
    }

    /// "Upgrade vault protection" from the old view.
    fn start(&mut self, now: u64) -> ChainId {
        let signer = QSigner {
            keys: &self.keys,
            pq: &self.pq,
            qkeys: &self.qkeys,
            qdk: &XWingKeyPair::from_seed(&[self.n.wrapping_add(200); 32]),
        };
        let old = self.e.old_view();
        let plan = self
            .q
            .cutover()
            .plan_from_old(&old, QSync::nonce().unwrap());
        assert!(plan.unsealable.is_empty());
        let (c, _, _) = self
            .q
            .start(
                &self.e,
                plan,
                PW,
                KdfClass::Constrained.params(),
                &signer,
                now,
            )
            .unwrap();
        c
    }

    fn current(&self) -> Option<ChainId> {
        self.q.cutover().current()
    }

    /// The thief's "Upgrade vault protection" (a member nobody removed, F6): its plan also
    /// invites a phantom device under keys it chose.
    fn start_with_phantom(&mut self, phantom: u8, now: u64) -> ChainId {
        let signer = QSigner {
            keys: &self.keys,
            pq: &self.pq,
            qkeys: &self.qkeys,
            qdk: &XWingKeyPair::from_seed(&[self.n.wrapping_add(200); 32]),
        };
        let old = self.e.old_view();
        let mut plan = self
            .q
            .cutover()
            .plan_from_old(&old, QSync::nonce().unwrap());
        plan.invitees.insert(
            id(phantom),
            InviteeKeys {
                dpk: keys(phantom).dpk(),
                dkpk: keys(phantom).dkpk().as_bytes().to_vec(),
            },
        );
        let (c, _, _) = self
            .q
            .start(
                &self.e,
                plan,
                PW,
                KdfClass::Constrained.params(),
                &signer,
                now,
            )
            .unwrap();
        c
    }

    /// The owner's answer to "Unknown device in this upgrade".
    fn answer(&mut self, c: &ChainId, join: bool, now: u64) -> keylet_sync::qsync::EntryReport {
        let signer = QSigner {
            keys: &self.keys,
            pq: &self.pq,
            qkeys: &self.qkeys,
            qdk: &XWingKeyPair::from_seed(&[self.n.wrapping_add(200); 32]),
        };
        self.q
            .answer_unknown_invitees(&self.e, c, join, &signer, now)
            .unwrap()
    }

    fn live(&self) -> BTreeSet<ItemId> {
        let c = self.current().unwrap();
        self.q.cutover().chain(&c).unwrap().content().live_items()
    }
}

/// Old chain: device 1 creates the vault and adds 2..=4 (who join) and 5 (never runs).
fn group() -> Vec<Dev> {
    let mut g = Engine::create_vault_with_id(
        V,
        id(1),
        keys(1),
        vk0(),
        0,
        Some(admin().public()),
        Value::Map(vec![]),
        T0,
    )
    .unwrap();
    for i in 2..=5 {
        g.add_device(record_for(i), &admin(), T0 + u64::from(i))
            .unwrap();
    }
    let ex = g.export();
    let mut out = vec![];
    for i in 2..=4 {
        let e = Engine::join(
            V,
            common::anchor(id(1), keys(1).dpk()),
            keys(i),
            vk0(),
            0,
            &ex,
            T0 + 10,
        )
        .unwrap();
        g.record_ack(id(i), &ex.base_vv);
        out.push(Dev::new(i, e));
    }
    out.insert(0, Dev::new(1, g));
    out
}

fn ack_tops(tops: impl IntoIterator<Item = (KeyId, u64)>) -> BTreeMap<KeyId, u64> {
    let mut m = BTreeMap::new();
    for (k, t) in tops {
        let e = m.entry(k).or_insert(0);
        *e = (*e).max(t);
    }
    m
}

fn q_downloads(d: &Dev, s: &Server) -> Vec<Download> {
    d.q.reads()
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

/// One platform round of one device: the old mailbox (engine and cutover objects), the
/// q-mailboxes, the archive state, then both plans.
fn round(d: &mut Dev, s: &mut Server, now: u64) -> Vec<PlannedUpload> {
    let reads = d.e.mailbox_reads();
    let downs = downloads(&d.e, s);
    let qtops = d.q.receive_old(&d.e, &downs);
    let (_rep, acks) = d.e.mailbox_receive(downs, now);
    for (key, upto) in ack_tops(acks.into_iter().chain(qtops)) {
        let r = reads.iter().find(|r| r.key == key).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
        d.e.mailbox_acked(key, upto);
    }
    let qreads = d.q.reads();
    let qdowns = q_downloads(d, s);
    for (key, upto) in d.q.receive_q(&qdowns, now).tops {
        let r = qreads.iter().find(|r| r.key == key).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
        d.q.acked(key, upto);
    }
    d.q.apply_archive(&mut d.e, now);
    let mut posted = Vec::new();
    for p in d.e.mailbox_plan().unwrap() {
        let id = s.post_upload(&p);
        d.e.mailbox_uploaded(p.ticket, id);
        posted.push(p);
    }
    let signer = QSigner {
        keys: &d.keys,
        pq: &d.pq,
        qkeys: &d.qkeys,
        qdk: &XWingKeyPair::from_seed(&[d.n.wrapping_add(200); 32]),
    };
    for p in d.q.plan(&d.e, &signer).unwrap() {
        let id = s.post_upload(&p);
        d.q.uploaded(p.ticket, id);
        posted.push(p);
    }
    posted
}

fn rounds(devs: &mut [Dev], s: &mut Server, k: usize, now: u64) {
    for i in 0..k {
        for d in devs.iter_mut() {
            round(d, s, now + i as u64);
        }
    }
}

fn removed_everywhere(d: &Dev) -> BTreeSet<DeviceId> {
    d.q.cutover().removed_anywhere()
}

fn wiped_on(d: &Dev, c: &ChainId) -> BTreeSet<DeviceId> {
    let ch = d.q.cutover().chain(c).unwrap();
    ch.reg().wipes(ch.records())
}

#[test]
fn end_to_end_cutover_over_the_mailbox() {
    let mut s = Server::default();
    let mut g = group();
    // ---- the old chain: content, an old purge (by 2), an old removal and wipe (of 5, by 1) --
    for d in g.iter_mut() {
        let n = d.n;
        d.e.put(
            item(n),
            vec![(16, Value::Text(format!("from {n}")))],
            T0 + 100,
        )
        .unwrap();
    }
    g[1].e
        .put(item(20), vec![(16, Value::Text("doomed".into()))], T0 + 101)
        .unwrap();
    g[1].e.purge(item(20), T0 + 102).unwrap();
    g[0].e
        .remove_and_wipe(&[id(5)], &admin(), T0 + 103)
        .unwrap();
    rounds(&mut g, &mut s, 4, T0 + 200);
    for d in &g {
        assert!(
            d.e.registry().is_removed(&id(5)),
            "device {} sees 5 removed",
            d.n
        );
        assert!(d.q.is_idle());
    }

    // ---- two devices start a cutover at the same moment (CU1, CU7) ------------------------
    let t1 = T0 + DAY;
    let a = g[0].start(t1);
    let b = g[2].start(t1);
    assert_ne!(a, b);
    // Each author is on its own chain at once; nothing old can be written any more there.
    rounds(&mut g[..3], &mut s, 2, t1 + 10);
    assert!(matches!(
        g[0].e.put(item(30), vec![(16, Value::Int(1))], t1 + 20),
        Err(Error::Archived)
    ));

    // ---- 4 sees the geneses and 2's enrolment but types no password (B-T12) ---------------
    // 2 joins by password: it opens both invites and moves to the better chain.
    let r2 = g[1].entry(t1 + 30);
    assert_eq!(r2.opened.len(), 2, "both invites open with the password");
    let best = g[1].current().expect("2 crossed");
    assert!(best == a || best == b);
    let loser_author = if best == a { 2 } else { 0 };
    // The losing author learns of the better chain and moves at its next password entry.
    rounds(&mut g, &mut s, 3, t1 + 40);
    assert_eq!(
        g[3].q.device_chain(&id(2)),
        DeviceChain::Elsewhere(best),
        "4 can't open any chain yet, but sees where 2 went"
    );
    assert!(g[3].q.pending_invites().len() == 2 && g[3].current().is_none());
    for i in [0, 2] {
        let r = g[i].entry(t1 + 50);
        assert_eq!(r.opened.len(), 1, "the other author's invite");
        if i == loser_author {
            assert_eq!(r.decision, Some(Decision::Move(best)));
        }
    }
    rounds(&mut g[..3], &mut s, 4, t1 + 60);
    for d in &g[..3] {
        assert_eq!(d.current(), Some(best), "device {} on the main chain", d.n);
        assert_eq!(d.q.device_chain(&id(1)), DeviceChain::Here);
        assert_eq!(d.q.device_chain(&id(3)), DeviceChain::Here);
    }

    // ---- what crossed, and what was relayed between the two chains (CU4, CU8, V7) ---------
    let live = g[0].live();
    for d in &g[..3] {
        assert_eq!(d.live(), live, "device {} has the same content", d.n);
        for c in [a, b] {
            assert!(
                removed_everywhere(d).contains(&id(5)),
                "5's old removal crossed"
            );
            assert!(
                wiped_on(d, &c).contains(&id(5)),
                "5's wipe is on chain {c:02x?}"
            );
        }
        for c in [a, b] {
            let ch = d.q.cutover().chain(&c).unwrap();
            assert!(ch.snapshot().is_some(), "every snapshot arrived on {}", d.n);
            assert!(
                !ch.content().live_items().contains(&item(20)),
                "2's old purge holds on both chains"
            );
        }
    }
    assert_eq!(live, [1, 2, 3, 4].map(item).into());

    // ---- the 90-day limit (V9) ------------------------------------------------------------
    assert!(g[0].q.expired_invitees(t1 + JOIN_WINDOW_MS - 1).is_empty());
    assert!(!g[0].q.old_mailbox_retired(t1 + 70), "4 is still pending");
    let t2 = t1 + JOIN_WINDOW_MS + DAY;
    let r = g[0].entry(t2);
    assert_eq!(r.expired, vec![id(4)], "4 never joined: removed");
    rounds(&mut g[..3], &mut s, 4, t2 + 10);
    for d in &g[..3] {
        assert!(
            removed_everywhere(d).contains(&id(4)),
            "{} sees 4 removed",
            d.n
        );
        assert!(d.q.expired_invitees(t2 + 100).is_empty());
        // Every invitee settled: the old mailbox is retired (V5).
        assert!(d.q.old_mailbox_retired(t2 + 100));
        assert!(d.e.archive().retired && d.e.archive().read_only);
        assert!(!d.e.archive().deleted);
        // The archive still reads.
        assert!(d.e.item(&item(1)).is_some_and(|i| i.value(16).is_some()));
    }
    // A retired old mailbox gets nothing but wipe-pending deliveries (none left: 5's order is
    // older than the delivery window).
    let posts = s.posts;
    for d in g[..3].iter_mut() {
        d.e.put(item(31), vec![(16, Value::Int(1))], t2 + 200)
            .unwrap_err();
        assert!(d.e.mailbox_plan().unwrap().is_empty());
    }
    assert_eq!(s.posts, posts);

    // ---- archive deletion, 90 days after the last invitee settled (owner answer 5) --------
    let due = g[0].q.archive_delete_at(t2 + 100).unwrap();
    assert!(due > t2 && due <= t2 + 20 + ARCHIVE_KEEP_MS);
    rounds(&mut g[..3], &mut s, 1, due - 1);
    assert!(g[0].e.item(&item(1)).is_some_and(|i| i.value(16).is_some()));
    rounds(&mut g[..3], &mut s, 1, due);
    for d in &g[..3] {
        assert!(d.e.archive().deleted, "{} deleted the archive", d.n);
        assert!(d.e.items().all(|i| i.is_purged()), "no old content left");
        assert_eq!(d.live(), live, "the new chain is untouched");
    }
    // Deleted means deleted after a restart too: the deltas tombstoned every item.
    let mut disk = Disk::default();
    disk.save(&mut g[0].e);
    let back = Engine::restore(disk.restore_input(&g[0].e), keys(1), vk0(), due + 10).unwrap();
    assert!(back.items().count() > 0 && back.items().all(|i| i.is_purged()));
    assert!(
        back.registry().is_removed(&id(5)),
        "device ops stay (wipe delivery, registry)"
    );
}

/// B-T9 (V5): retiring the old mailbox keeps the wipe-pending delivery until the target reports
/// `wiped`; the archive's deletion date comes from new-chain records only.
#[test]
fn bt9_retired_old_mailbox_keeps_wipe_delivery_and_deletion_reads_new_records_only() {
    let mut s = Server::default();
    let mut g = group();
    for d in g.iter_mut() {
        let n = d.n;
        d.e.put(item(n), vec![(16, Value::Int(n.into()))], T0 + 100)
            .unwrap();
    }
    rounds(&mut g, &mut s, 3, T0 + 200);
    let t1 = T0 + DAY;
    let c = g[0].start(t1);
    rounds(&mut g[..2], &mut s, 2, t1 + 10);
    g[1].entry(t1 + 20);
    rounds(&mut g[..2], &mut s, 2, t1 + 30);
    assert_eq!(g[1].current(), Some(c));
    // 3, 4 and 5 are lost: the owner removes them on the new chain, and on the old chain with a
    // wipe so a device that never crosses still obeys (V4, "pending removals and wipes").
    let d0 = &mut g[0];
    let signer = QSigner {
        keys: &d0.keys,
        pq: &d0.pq,
        qkeys: &d0.qkeys,
        qdk: &XWingKeyPair::from_seed(&[d0.n.wrapping_add(200); 32]),
    };
    let bodies: Vec<_> = [3, 4, 5]
        .iter()
        .flat_map(|n| {
            [
                keylet_sync::qbody::QBody::Remove {
                    target: id(*n),
                    cutoff: 0,
                    origin: keylet_sync::qbody::RemoveOrigin::Chain(c),
                    lost: true,
                },
                keylet_sync::qbody::QBody::Wipe { target: id(*n) },
            ]
        })
        .collect();
    d0.q.write(&c, &bodies, &signer, t1 + 40).unwrap();
    g[0].e
        .remove_and_wipe(&[id(3), id(4), id(5)], &admin(), t1 + 41)
        .unwrap();
    let settled = g[0].q.archive_delete_at(t1 + 50).expect("all settled");
    assert!(g[0].q.old_mailbox_retired(t1 + 50));
    // Retired: the only old-mailbox uploads are the wipe deliveries to 3 and 4.
    let posted = round(&mut g[0], &mut s, t1 + 50);
    let old_boxes: BTreeSet<[u8; 16]> = g[0].e.mailbox_reads().iter().map(|r| r.mbid).collect();
    let wipe_rids: BTreeSet<[u8; 16]> = [3, 4, 5]
        .iter()
        .map(|n| g[0].e.old_rid(&g[0].e.old_route(&id(*n)).unwrap(), &id(*n)))
        .collect();
    let old: Vec<&PlannedUpload> = posted
        .iter()
        .filter(|p| old_boxes.contains(&p.mbid))
        .collect();
    assert!(!old.is_empty(), "the wipe deliveries go out");
    for p in &old {
        assert_eq!(p.readers.len(), 1);
        assert!(
            wipe_rids.contains(&p.readers[0]),
            "only to a wipe-pending device"
        );
    }
    // 2 crossed too: nothing of the old log goes to it although it lacks the remove.
    rounds(&mut g[..2], &mut s, 3, t1 + 60);
    assert!(
        !g[1].e.registry().is_removed(&id(3)),
        "2 got no old records"
    );
    // The segments wait on the server for 3 until it reads them.
    let waiting = |s: &Server| {
        s.boxes
            .values()
            .flat_map(|b| b.segs.iter())
            .filter(|sg| sg.readers.iter().any(|r| wipe_rids.contains(r)))
            .count()
    };
    assert!(waiting(&s) >= 2);
    // 3 comes back without crossing: it honours the old wipe (V4) and reports `wiped`.
    round(&mut g[2], &mut s, t1 + 70);
    let order = g[2].e.wipe_order().expect("3 sees its wipe order");
    for p in g[2].e.wiped_uploads(&order, t1 + 71).unwrap() {
        s.post_upload(&p);
    }
    round(&mut g[0], &mut s, t1 + 72);
    assert!(matches!(
        g[0].e.wipe_status(&id(3)),
        WipeStatus::Reported { .. }
    ));
    assert!(matches!(
        g[0].e.wipe_status(&id(4)),
        WipeStatus::Pending { .. }
    ));
    // Old-chain traffic (the report, the old removes, anything forged) never moves the date.
    assert_eq!(g[0].q.archive_delete_at(t1 + 80), Some(settled));
    assert_eq!(g[1].q.archive_delete_at(t1 + 80), Some(settled));
    assert!(!g[0].q.archive(settled - 1).deleted);
    assert!(g[0].q.archive(settled).deleted);
    // Before crossing a device is never retired or read-only, whatever the old chain holds.
    assert_eq!(
        g[2].q.archive(settled),
        keylet_sync::engine::Archive::default()
    );
}

/// The cutover state survives a restart: geneses, records and snapshots re-verify.
#[test]
fn cutover_state_round_trips() {
    let mut s = Server::default();
    let mut g = group();
    g[0].e
        .put(item(1), vec![(16, Value::Int(1))], T0 + 100)
        .unwrap();
    rounds(&mut g, &mut s, 2, T0 + 200);
    let t1 = T0 + DAY;
    let c = g[0].start(t1);
    rounds(&mut g[..2], &mut s, 2, t1 + 10);
    g[1].entry(t1 + 20);
    rounds(&mut g[..2], &mut s, 2, t1 + 30);
    for d in &g[..2] {
        let bytes = d.q.encode();
        let back = QSync::decode(V, d.me(), &bytes).unwrap();
        assert_eq!(*back.encode(), *bytes);
        assert_eq!(back.cutover().current(), Some(c));
        assert_eq!(back.cutover().parts(), d.q.cutover().parts());
        let (x, y) = (
            back.cutover().chain(&c).unwrap(),
            d.q.cutover().chain(&c).unwrap(),
        );
        assert_eq!(x.records(), y.records());
        assert_eq!(x.snapshot(), y.snapshot());
        assert!(!back.has_keys(&c), "chain keys are never in the state");
    }
    // Uncrossed with a stored invite (4 read the old mailbox once).
    round(&mut g[3], &mut s, t1 + 40);
    let back = QSync::decode(V, id(4), &g[3].q.encode()).unwrap();
    assert_eq!(back.pending_invites(), vec![c]);
    // A truncated state is refused (the vault seals it; this is only the decoder's strictness).
    let bad = g[0].q.encode().to_vec();
    assert!(QSync::decode(V, id(1), &bad[..bad.len() - 1]).is_err());
}

/// An unchanged vault syncs byte for byte as before: the same reads, the same uploads (same
/// mailbox, token, writer, readers and plain content) and the same state. Segment ciphertext
/// can't be compared byte for byte (every seal draws a fresh nonce), so each upload is opened and
/// its plain content compared, together with its length.
#[test]
fn an_unchanged_vault_round_trips_with_identical_mailbox_traffic() {
    let mut g = group();
    for d in g.iter_mut() {
        let n = d.n;
        d.e.put(item(n), vec![(16, Value::Int(n.into()))], T0 + 100)
            .unwrap();
    }
    let mut s0 = Server::default();
    rounds(&mut g, &mut s0, 2, T0 + 150);
    g[0].e
        .put(item(9), vec![(16, Value::Int(9))], T0 + 180)
        .unwrap();
    // Two identical copies of device 1 and of the server.
    let mut disk = Disk::default();
    disk.save(&mut g[0].e);
    let copy = || Engine::restore(disk.restore_input(&g[0].e), keys(1), vk0(), T0 + 190).unwrap();
    let (mut plain, mut with_q) = (copy(), copy());
    let mut q = QSync::new(V, id(1));
    let mut s1 = Server::default();
    let mut s2 = Server::default();
    for (mb, b) in &s0.boxes {
        for sg in &b.segs {
            for s in [&mut s1, &mut s2] {
                let body = keylet_sync::mailbox::encode_upload_body(
                    &sg.readers.iter().copied().collect::<Vec<_>>(),
                    &sg.writer,
                    &sg.bytes,
                )
                .unwrap();
                s.post(mb, &b.token, &body).unwrap();
            }
        }
    }
    let (k1, pq1) = (keys(1), DevicePqKey::from_seed(&[101; 32]));
    let qk = QKeys::new(&pq1, XWingKeyPair::from_seed(&[201; 32]).public());
    for step in 0..3u64 {
        let now = T0 + 200 + step;
        // The old path.
        let reads_a = plain.mailbox_reads();
        let downs_a = downloads(&plain, &s1);
        let (_, acks_a) = plain.mailbox_receive(downs_a, now);
        for (key, upto) in &acks_a {
            let r = reads_a.iter().find(|r| r.key == *key).unwrap();
            s1.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, *upto));
            plain.mailbox_acked(*key, *upto);
        }
        let ups_a = plain.mailbox_plan().unwrap();
        // The new path with an idle cutover.
        let reads_b = with_q.mailbox_reads();
        assert!(q.reads().is_empty());
        let downs_b = downloads(&with_q, &s2);
        let qt = q.receive_old(&with_q, &downs_b);
        assert!(qt.is_empty(), "no v3 segment on an unchanged vault");
        let (_, acks_b) = with_q.mailbox_receive(downs_b, now);
        assert_eq!(acks_a, acks_b);
        for (key, upto) in &acks_b {
            let r = reads_b.iter().find(|r| r.key == *key).unwrap();
            s2.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, *upto));
            with_q.mailbox_acked(*key, *upto);
        }
        assert!(q.receive_q(&[], T0).tops.is_empty());
        assert!(!q.apply_archive(&mut with_q, now));
        let ups_b = with_q.mailbox_plan().unwrap();
        let signer = QSigner {
            keys: &k1,
            pq: &pq1,
            qkeys: &qk,
            qdk: &XWingKeyPair::from_seed(&[201; 32]),
        };
        assert!(q.plan(&with_q, &signer).unwrap().is_empty());
        assert!(q.is_idle());
        // Same reads and uploads.
        assert_eq!(reads_a.len(), reads_b.len());
        for (x, y) in reads_a.iter().zip(&reads_b) {
            assert_eq!(
                (x.key, x.mbid, *x.token, x.rid, x.after),
                (y.key, y.mbid, *y.token, y.rid, y.after)
            );
        }
        assert_eq!(ups_a.len(), ups_b.len());
        for (x, y) in ups_a.iter().zip(&ups_b) {
            assert_eq!(
                (
                    x.key,
                    x.mbid,
                    *x.token,
                    x.writer,
                    &x.readers,
                    x.segment.len()
                ),
                (
                    y.key,
                    y.mbid,
                    *y.token,
                    y.writer,
                    &y.readers,
                    y.segment.len()
                )
            );
            let olk = keylet_crypto::Olk::derive(&vk0(), &V, x.key.0);
            let (ox, oy) = (
                open_segment(&olk, &V, x.key, &x.segment).unwrap(),
                open_segment(&olk, &V, y.key, &y.segment).unwrap(),
            );
            assert_eq!(
                (ox.writer, &ox.vv, &ox.records, &ox.controls, ox.v2),
                (oy.writer, &oy.vv, &oy.records, &oy.controls, oy.v2)
            );
            let (ia, ib) = (s1.post_upload(x), s2.post_upload(y));
            assert_eq!(ia, ib);
            plain.mailbox_uploaded(x.ticket, ia);
            with_q.mailbox_uploaded(y.ticket, ib);
        }
        assert_eq!(*plain.state_bytes(), *with_q.state_bytes());
        assert_eq!(plain.sync_state(), with_q.sync_state());
        assert_eq!(with_q.archive(), keylet_sync::engine::Archive::default());
    }
}

/// B-T15 (sync side): a build from before the cutover (it publishes no protocol 3) gets the
/// genesis and its invite on the old mailbox and drops them without error: its state doesn't
/// change, it keeps syncing the old chain, and it never joins. The upgraded device lists it as
/// not supporting the cutover ("Needs an update") and keeps it pending.
#[test]
fn bt15_an_unpatched_build_ignores_invites_and_q_segments() {
    use keylet_sync::caps::Capability;
    let mut s = Server::default();
    let mut devs = group();
    // Device 5 was added but never ran; now it runs a pre-caps build.
    let ex = devs[0].e.export();
    let mut old = Engine::join(
        V,
        common::anchor(id(1), keys(1).dpk()),
        keys(5),
        vk0(),
        0,
        &ex,
        T0 + 20,
    )
    .unwrap();
    old.emulate_pre_caps();
    for d in devs.iter_mut() {
        d.e.publish_caps(T0 + 50).unwrap();
    }
    rounds(&mut devs, &mut s, 2, T0 + 100);
    common::mbserver::round(&mut old, &mut s, T0 + 100);
    assert!(!devs[0].e.supports(&id(5), Capability::CleanCutover));
    assert!(devs[0].e.supports(&id(2), Capability::CleanCutover));
    let c = devs[0].start(T0 + 200);
    rounds(&mut devs, &mut s, 2, T0 + 300);
    let before_vv = old.version_vector().clone();
    let before_items = old.state_bytes();
    // Its downloads now hold v3 segments (the genesis and its invite): no error, nothing taken.
    let downs = common::mbserver::downloads(&old, &s);
    assert!(downs.iter().any(|d| !d.segments.is_empty()));
    let rep = common::mbserver::round(&mut old, &mut s, T0 + 400);
    assert_eq!(rep.accepted, 0);
    assert_eq!(old.version_vector(), &before_vv);
    assert_eq!(old.state_bytes(), before_items);
    // It still reads and writes the old chain: its own write reaches an uncrossed peer.
    old.put(item(77), vec![(1, Value::Int(77))], T0 + 410)
        .unwrap();
    common::mbserver::round(&mut old, &mut s, T0 + 420);
    // The author keeps it pending (it never enrols).
    rounds(&mut devs, &mut s, 2, T0 + 500);
    assert!(
        devs[0]
            .q
            .pending_invitees()
            .iter()
            .any(|p| p.device_id == id(5))
    );
    assert_eq!(devs[0].current(), Some(c));
    // An uncrossed peer (device 4, no password typed yet) still gets the old device's write.
    assert!(devs[3].e.item(&item(77)).is_some());
}

/// ADR 0013 F6: a member nobody removed (the thief, 4) starts an upgrade that also invites a
/// phantom device (6) under keys it chose, after an honest one (1's). A device that opens both
/// doesn't cross silently: the phantom makes 1's chain fail the list check, the thief's chain is
/// the best, and the device asks first ("Unknown device in this upgrade"). "Don't join" refuses
/// the thief's chain for good (kept in the state): its list adds no unknown device, it is out,
/// and the device joins the honest chain. "Continue" joins the thief's chain (the insider limit,
/// the owner's call). Devices the old chain knows never make a question.
#[test]
fn f6_unknown_invitee_asks_before_joining_and_dont_join_is_kept() {
    let mut s = Server::default();
    let mut g = group();
    rounds(&mut g, &mut s, 2, T0 + 200);
    let t1 = T0 + DAY;
    let h = g[0].start(t1);
    let t = g[3].start_with_phantom(6, t1 + 5);
    rounds(&mut g, &mut s, 3, t1 + 10);

    // 2 enters its password: both invites open, nothing is joined, the owner is asked.
    let r = g[1].entry(t1 + 20);
    assert_eq!(r.opened.len(), 2);
    assert_eq!(r.decision, Some(Decision::Confirm(t)));
    assert_eq!(g[1].current(), None, "no silent crossing");
    assert_eq!(
        g[1].q.unknown_invitees_question(&g[1].e),
        Some((t, vec![id(6)])),
        "only the phantom is unknown (5 never ran but the old chain knows it)"
    );
    assert_eq!(
        g[1].q.cutover().unknown_invitees(&g[1].e.old_view(), &h),
        BTreeSet::new(),
        "the honest chain has no unknown invitee"
    );
    // Only the chain asked about can be answered.
    let before = g[1].q.encode();
    {
        let d = &mut g[1];
        let signer = QSigner {
            keys: &d.keys,
            pq: &d.pq,
            qkeys: &d.qkeys,
            qdk: &XWingKeyPair::from_seed(&[d.n.wrapping_add(200); 32]),
        };
        assert!(
            d.q.answer_unknown_invitees(&d.e, &h, false, &signer, t1 + 21)
                .is_err()
        );
    }
    assert_eq!(
        *g[1].q.encode(),
        *before,
        "a refused answer changes nothing"
    );

    // "Don't join": the thief's chain is out, the phantom is no candidate, 2 joins 1's chain.
    let r = g[1].answer(&t, false, t1 + 22);
    assert_eq!(r.decision, Some(Decision::Move(h)));
    assert_eq!(g[1].current(), Some(h));
    let old = g[1].e.old_view();
    let cut = g[1].q.cutover();
    assert!(cut.refused().contains(&t));
    assert_eq!(cut.level(&old, &t), 0);
    assert!(!cut.candidates(&old).contains(&id(6)));
    assert_eq!(
        cut.invite_keys(&old, &id(6)),
        None,
        "V1 takes no keys from it"
    );
    assert_eq!(g[1].q.unknown_invitees_question(&g[1].e), None);
    // The answer survives a restart, and the next password entry asks nothing.
    let back = QSync::decode(V, id(2), &g[1].q.encode()).unwrap();
    assert_eq!(back.cutover().parts(), g[1].q.cutover().parts());
    assert!(back.cutover().refused().contains(&t));
    let r = g[1].entry(t1 + 30);
    assert_eq!(r.decision, Some(Decision::Stay));
    // Nothing is relayed into the refused chain (2 never enrols there).
    rounds(&mut g, &mut s, 3, t1 + 40);
    for d in &g {
        if let Some(ch) = d.q.cutover().chain(&t) {
            assert!(
                !ch.records().values().any(|r| r.author == id(2)),
                "2 wrote nothing on the refused chain (seen by {})",
                d.n
            );
        }
    }

    // 3 answers "Continue": it joins the thief's chain (the owner accepted the device).
    let r = g[2].entry(t1 + 50);
    assert_eq!(r.decision, Some(Decision::Confirm(t)));
    let r = g[2].answer(&t, true, t1 + 51);
    assert_eq!(r.decision, Some(Decision::Move(t)));
    assert_eq!(g[2].current(), Some(t));
    assert_eq!(g[2].q.unknown_invitees_question(&g[2].e), None);

    // 1 (crossed, on its own chain) is asked too before it moves.
    let r = g[0].entry(t1 + 60);
    assert_eq!(r.decision, Some(Decision::Confirm(t)));
    assert_eq!(g[0].current(), Some(h), "it stays until the owner answers");
}
