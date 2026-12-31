//! ADR 0013 step 3d: wipe, LockAll and pairing after a clean cutover. Real engines, real
//! signatures, an in-memory Keylet Sync server. V4 (B-T11), q-chain LockAll and `wiped` with the
//! ADR 0008 protections, q-chain wipes delivered to removed members, the old-chain wipe of a
//! device that never joined, V6 (B-T13), V10 (B-T10), and one end-to-end run.

mod common;

use common::admin;
use common::mbserver::{Server, downloads};
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKeyQ, DeviceId, DeviceKeys, DevicePqKey, ItemId, KdfClass, RecoveryKey, VaultId, VaultKey,
    XWingKeyPair, q_mailbox_keys,
};
use keylet_sync::engine::Archive;
use keylet_sync::mailbox::{
    QSegment, decode_download_body, encode_ack_body, open_segment_v3, seal_segment_v3,
};
use keylet_sync::op::OpKind;
use keylet_sync::qbody::{QBody, RemoveOrigin};
use keylet_sync::qchain::{ChainId, QKeys, QSlot, kind as qkind, split_qop};
use keylet_sync::qsync::{
    QReceived, QRemoveWipe, QSigner, QSponsored, QSync, QWipeOrder, SponsorMode,
};
use keylet_sync::{
    DeviceRecord, Download, Engine, Error, KeyId, PlannedUpload, VersionVector, WipeStatus,
};
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 3600 * 1000;
const SEC: u64 = 1000;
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

fn pq(n: u8) -> DevicePqKey {
    DevicePqKey::from_seed(&[n.wrapping_add(100); 32])
}

fn qkeys(n: u8) -> QKeys {
    let fresh = XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]);
    QKeys::new(&pq(n), fresh.public())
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

/// A device: its old engine (none for a device paired onto a q-chain) and its cutover.
struct Dev {
    n: u8,
    e: Option<Engine>,
    q: QSync,
    keys: DeviceKeys,
    pq: DevicePqKey,
    qkeys: QKeys,
}

macro_rules! signer {
    ($d:expr) => {
        QSigner {
            keys: &$d.keys,
            pq: &$d.pq,
            qkeys: &$d.qkeys,
            qdk: &XWingKeyPair::from_seed(&[$d.n.wrapping_add(200); 32]),
        }
    };
}

impl Dev {
    fn new(n: u8, e: Option<Engine>, q: QSync) -> Self {
        Self {
            n,
            e,
            q,
            keys: keys(n),
            pq: pq(n),
            qkeys: qkeys(n),
        }
    }

    fn e(&self) -> &Engine {
        self.e.as_ref().unwrap()
    }

    fn em(&mut self) -> &mut Engine {
        self.e.as_mut().unwrap()
    }

    fn entry(&mut self, now: u64) {
        let signer = signer!(self);
        self.q
            .password_entry(
                self.e.as_ref().unwrap(),
                PW,
                self.keys.dkpk_pair(),
                &signer,
                now,
            )
            .unwrap();
    }

    fn start(&mut self, now: u64) -> ChainId {
        let signer = signer!(self);
        let e = self.e.as_ref().unwrap();
        let plan = self
            .q
            .cutover()
            .plan_from_old(&e.old_view(), QSync::nonce().unwrap());
        assert!(plan.needs_kit, "a cutover asks for a new Kit");
        self.q
            .start(e, plan, PW, KdfClass::Constrained.params(), &signer, now)
            .unwrap()
            .0
    }

    fn current(&self) -> Option<ChainId> {
        self.q.cutover().current()
    }

    fn live(&self) -> BTreeSet<ItemId> {
        let c = self.current().unwrap();
        self.q.cutover().chain(&c).unwrap().content().live_items()
    }

    fn active(&self, c: &ChainId) -> BTreeSet<DeviceId> {
        self.q.cutover().reg(c).active.clone()
    }

    fn lock(&mut self, now: u64) -> Result<usize, Error> {
        let signer = signer!(self);
        self.q.lock_all(&signer, now)
    }

    /// Remove and wipe on the chain (with the old admin key if `old_admin`).
    fn rw(&mut self, ids: &[u8], old_admin: bool, now: u64) -> Result<QRemoveWipe, Error> {
        let signer = signer!(self);
        let ids: Vec<DeviceId> = ids.iter().map(|n| id(*n)).collect();
        let a = admin();
        let e = self.e.as_mut().unwrap();
        self.q
            .remove_and_wipe(e, &ids, old_admin.then_some(&a), &signer, now)
    }

    fn set_kit(&mut self, rpk: &[u8], now: u64) -> Result<(), Error> {
        let signer = signer!(self);
        let fpk = keylet_crypto::FrodoKeyPair::from_seed(&[rpk[0]; keylet_crypto::FRODO_SEED_LEN]);
        self.q.set_kit(rpk, fpk.public().as_bytes(), &signer, now)
    }

    /// A Kit without FPK, as builds before ADR 0013 Phase 4 wrote it (test-only feature).
    fn set_kit_pre_phase4(&mut self, rpk: &[u8], now: u64) -> Result<(), Error> {
        let signer = signer!(self);
        self.q.set_kit_pre_phase4(rpk, &signer, now)
    }

    fn sponsor(&mut self, n: u8, now: u64) -> Result<QSponsored, Error> {
        let signer = signer!(self);
        self.q
            .sponsor(&id(n), &keys(n).dpk(), &qkeys(n), &signer, now)
    }

    fn report(&mut self, o: &QWipeOrder, now: u64) -> Vec<PlannedUpload> {
        let signer = signer!(self);
        self.q.wiped_uploads(o, &signer, now).unwrap()
    }

    fn write(&mut self, c: &ChainId, b: &[QBody], now: u64) {
        let signer = signer!(self);
        self.q.write(c, b, &signer, now).unwrap();
    }
}

/// Old chain: device 1 creates the vault and adds 2..=5 (2..=4 run; 5 never does).
fn group() -> Vec<Dev> {
    let mut g = Engine::create_vault_with_id(
        V,
        id(1),
        keys(1),
        VaultKey::from_bytes([9; 32]),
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
            VaultKey::from_bytes([9; 32]),
            0,
            &ex,
            T0 + 10,
        )
        .unwrap();
        g.record_ack(id(i), &ex.base_vv);
        out.push(Dev::new(i, Some(e), QSync::new(V, id(i))));
    }
    out.insert(0, Dev::new(1, Some(g), QSync::new(V, id(1))));
    for d in &mut out {
        d.q.set_unlocked_at(T0);
    }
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

/// What one round saw.
#[derive(Default)]
struct Seen {
    posted: Vec<PlannedUpload>,
    old_lock: Option<DeviceId>,
    old_wiped: Vec<DeviceId>,
    q: QReceived,
}

/// One platform round of one device: old mailbox (if it has an old chain), q-mailboxes, the
/// archive state, then the plans.
fn round(d: &mut Dev, s: &mut Server, now: u64) -> Seen {
    let mut seen = Seen::default();
    if let Some(e) = d.e.as_mut() {
        let reads = e.mailbox_reads();
        let downs = downloads(e, s);
        let qtops = d.q.receive_old(e, &downs);
        let (rep, acks) = e.mailbox_receive(downs, now);
        seen.old_lock = rep.lock_from;
        seen.old_wiped = rep.wiped;
        for (key, upto) in ack_tops(acks.into_iter().chain(qtops)) {
            let r = reads.iter().find(|r| r.key == key).unwrap();
            s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
            e.mailbox_acked(key, upto);
        }
    }
    let qreads = d.q.reads();
    let qdowns: Vec<Download> = qreads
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
        .collect();
    seen.q = d.q.receive_q(&qdowns, now);
    for (key, upto) in &seen.q.tops {
        let r = qreads.iter().find(|r| r.key == *key).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, *upto));
        d.q.acked(*key, *upto);
    }
    let signer = signer!(d);
    let ups = match d.e.as_mut() {
        Some(e) => {
            d.q.apply_archive(e, now);
            let mut ups = Vec::new();
            for p in e.mailbox_plan().unwrap() {
                let i = s.post_upload(&p);
                e.mailbox_uploaded(p.ticket, i);
                ups.push(p);
            }
            for p in d.q.plan(e, &signer).unwrap() {
                let i = s.post_upload(&p);
                d.q.uploaded(p.ticket, i);
                ups.push(p);
            }
            ups
        }
        None => {
            let mut ups = Vec::new();
            for p in d.q.plan_q(&signer).unwrap() {
                let i = s.post_upload(&p);
                d.q.uploaded(p.ticket, i);
                ups.push(p);
            }
            ups
        }
    };
    seen.posted = ups;
    seen
}

/// `k` rounds of every device; returns, per device, every lock request and wipe report seen.
fn rounds(devs: &mut [Dev], s: &mut Server, k: usize, now: u64) -> BTreeMap<u8, Vec<Seen>> {
    let mut out: BTreeMap<u8, Vec<Seen>> = BTreeMap::new();
    for i in 0..k {
        for d in devs.iter_mut() {
            let seen = round(d, s, now + i as u64);
            out.entry(d.n).or_default().push(seen);
        }
    }
    out
}

fn q_locked_by(seen: &BTreeMap<u8, Vec<Seen>>, n: u8) -> Option<DeviceId> {
    seen.get(&n)?.iter().find_map(|x| x.q.lock_from)
}

fn old_locked_by(seen: &BTreeMap<u8, Vec<Seen>>, n: u8) -> Option<DeviceId> {
    seen.get(&n)?.iter().find_map(|x| x.old_lock)
}

/// The old chain with content, then 1 starts a cutover and every device in `join` (indices)
/// joins by password. The others get their invite but don't join.
fn crossed(join: &[usize]) -> (Vec<Dev>, Server, ChainId, u64) {
    let mut s = Server::default();
    let mut g = group();
    for d in g.iter_mut() {
        let n = d.n;
        d.em()
            .put(item(n), vec![(16, Value::Int(n.into()))], T0 + 100)
            .unwrap();
    }
    rounds(&mut g, &mut s, 3, T0 + 200);
    let t1 = T0 + DAY;
    let c = g[0].start(t1);
    rounds(&mut g, &mut s, 2, t1 + SEC);
    for i in join {
        g[*i].entry(t1 + 2 * SEC);
    }
    rounds(&mut g, &mut s, 3, t1 + 3 * SEC);
    for i in join {
        assert_eq!(g[*i].current(), Some(c));
    }
    for (i, d) in g.iter().enumerate().skip(1) {
        if !join.contains(&i) {
            assert_eq!(d.current(), None);
            assert!(!d.q.pending_invites().is_empty(), "it holds an invite");
        }
    }
    (g, s, c, t1 + 10 * SEC)
}

// ---- V4 / B-T11 ---------------------------------------------------------------------------

/// B-T11: an old-chain wipe executes on an uncrossed device that holds an invite, never on a
/// crossed one; an old-mailbox LockAll locks an uncrossed device and is ignored once crossed.
#[test]
fn bt11_old_wipe_and_lock_all_count_only_until_crossing() {
    let (mut g, mut s, _c, t) = crossed(&[1]);
    // Old LockAll from 4, which hasn't crossed: 3 (uncrossed, holds an invite) locks, while 1
    // and 2 (crossed) ignore it.
    g[3].em().lock_all(t).unwrap();
    let seen = rounds(&mut g, &mut s, 2, t + SEC);
    assert_eq!(old_locked_by(&seen, 3), Some(id(4)));
    assert_eq!(old_locked_by(&seen, 1), None);
    assert_eq!(old_locked_by(&seen, 2), None);
    // The same message did reach the crossed devices' old engines: only V4 dropped it. A fresh
    // LockAll is taken once the archive switch is off (as before the crossing).
    let saved = g[1].e().archive();
    g[1].em().set_archive(Archive::default());
    g[3].em().lock_all(t + 40 * SEC).unwrap();
    rounds(&mut g[3..], &mut s, 1, t + 41 * SEC);
    let r = round(&mut g[1], &mut s, t + 42 * SEC);
    assert_eq!(r.old_lock, Some(id(4)));
    g[1].em().set_archive(saved);
    // An old-chain removal and wipe of 2 (crossed) and 3 (uncrossed), as a crossed device can
    // still write for devices left behind.
    let recs = g[0]
        .em()
        .remove_and_wipe(&[id(2), id(3)], &admin(), t + 50 * SEC)
        .unwrap();
    assert!(!recs.is_empty());
    rounds(&mut g, &mut s, 3, t + 60 * SEC);
    assert!(
        g[2].e().wipe_order().is_some(),
        "uncrossed: the old wipe executes"
    );
    assert!(g[1].e().wipe_order().is_none(), "crossed: never");
    let saved = g[1].e().archive();
    g[1].em().set_archive(Archive::default());
    assert!(
        g[1].e().wipe_order().is_some(),
        "the order is there; only V4 ignores it"
    );
    g[1].em().set_archive(saved);
    // A restart keeps it that way: the archive state comes from the cutover state.
    let mut q2 = QSync::decode(V, id(2), &g[1].q.encode()).unwrap();
    let mut e2 = g[1].e.take().unwrap();
    e2.set_archive(Archive::default());
    q2.apply_archive(&mut e2, t + 70 * SEC);
    assert!(e2.wipe_order().is_none());
}

// ---- LockAll on the new mailbox -------------------------------------------------------------

#[test]
fn q_lock_all_reaches_members_with_the_adr0008_protections() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    // 1, 2 and 3 are members; 4 never joined.
    assert_eq!(g[0].lock(t).unwrap(), 2);
    assert!(matches!(
        g[0].lock(t + 10 * SEC),
        Err(Error::RateLimited { .. })
    ));
    let seen = rounds(&mut g, &mut s, 2, t + SEC);
    assert_eq!(q_locked_by(&seen, 2), Some(id(1)));
    assert_eq!(q_locked_by(&seen, 3), Some(id(1)));
    assert_eq!(q_locked_by(&seen, 4), None, "4 can't read the chain");
    assert_eq!(old_locked_by(&seen, 2), None, "nothing on the old mailbox");
    let lock_ups: Vec<PlannedUpload> = seen[&1]
        .iter()
        .flat_map(|x| x.posted.iter())
        .filter(|p| p.key == (0, c))
        .cloned()
        .collect();
    assert!(!lock_ups.is_empty());
    // Replay of the same segments: refused by the per-sender high-water mark, also after a
    // restart (it is persisted).
    for p in &lock_ups {
        s.post_upload(p);
    }
    let (_, vkq, ask) = g[1].q.chain_keys().unwrap();
    let mut q2 = QSync::decode(V, id(2), &g[1].q.encode()).unwrap();
    q2.set_chain_keys(&c, vkq, Some(ask));
    g[1].q = q2;
    let r = round(&mut g[1], &mut s, t + 5 * SEC);
    assert_eq!(r.q.lock_from, None, "replay after a restart");
    // A removed sender: 3 asks, but 2 learns of 3's removal in the same download first.
    g[2].lock(t + 60 * SEC).unwrap();
    round(&mut g[2], &mut s, t + 60 * SEC);
    g[0].rw(&[3], false, t + 61 * SEC).unwrap();
    round(&mut g[0], &mut s, t + 62 * SEC);
    let r = round(&mut g[1], &mut s, t + 63 * SEC);
    assert!(!g[1].active(&c).contains(&id(3)));
    assert_eq!(r.q.lock_from, None, "a removed sender can't lock");
    // Stale: a LockAll from well before this device's unlock is dropped.
    g[1].q.set_unlocked_at(t + DAY);
    g[0].lock(t + 120 * SEC).unwrap();
    round(&mut g[0], &mut s, t + 121 * SEC);
    let r = round(&mut g[1], &mut s, t + 122 * SEC);
    assert_eq!(r.q.lock_from, None, "stale");
    // A fresh one after a new unlock is taken.
    g[1].q.set_unlocked_at(t + 150 * SEC);
    g[0].lock(t + 160 * SEC).unwrap();
    round(&mut g[0], &mut s, t + 161 * SEC);
    let r = round(&mut g[1], &mut s, t + 162 * SEC);
    assert_eq!(r.q.lock_from, Some(id(1)));
    // An uncrossed device can't send one on a chain.
    assert!(matches!(g[3].lock(t + 200 * SEC), Err(Error::NotActive)));
}

// ---- wipes on the new chain -----------------------------------------------------------------

/// The kinds of the q-records in uploads addressed to `rid` alone.
fn kinds_sent_to(
    ups: &[PlannedUpload],
    c: &ChainId,
    olk: &keylet_crypto::Olk,
    rid: [u8; 16],
) -> Vec<u8> {
    let mut out = Vec::new();
    for p in ups.iter().filter(|p| p.readers == vec![rid]) {
        let seg = open_segment_v3(olk, &V, c, (0, *c), &p.segment).unwrap();
        for r in &seg.segment.records {
            out.push(split_qop(r).unwrap().0.kind);
        }
    }
    out
}

#[test]
fn a_joined_device_removed_on_the_chain_gets_its_wipe_and_reports() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    let out = g[0].rw(&[3], false, t).unwrap();
    // The removal, the wipe and the vault-key rotation it triggers (QK6).
    assert_eq!(out.q_written, 3);
    assert!(out.left_behind.is_empty() && out.old_records.is_empty());
    let seen = rounds(&mut g, &mut s, 3, t + SEC);
    // Only device ops went to 3 after its removal: never content.
    let (vkq, _) = {
        let (_, v, a) = g[0].q.chain_keys().unwrap();
        (v, a)
    };
    let (olk, _, mbt) = q_mailbox_keys(&vkq, &V, &c, 0);
    let rid3 = keylet_crypto::mailbox_reader_id(&mbt, &id(3));
    let ups: Vec<PlannedUpload> = seen
        .values()
        .flatten()
        .flat_map(|x| x.posted.clone())
        .collect();
    let kinds = kinds_sent_to(&ups, &c, &olk, rid3);
    assert!(!kinds.is_empty(), "the wipe delivery went out");
    let device_ops = [
        qkind::Q_ENROL,
        qkind::Q_TAINT,
        OpKind::DeviceAdd.code(),
        OpKind::DeviceRemove.code(),
        OpKind::DeviceLost.code(),
        OpKind::DeviceWipe.code(),
    ];
    assert!(kinds.iter().all(|k| device_ops.contains(k)), "{kinds:?}");
    assert!(kinds.contains(&OpKind::DeviceWipe.code()));
    // 3 sees its order on the chain (its old engine has none: V4 would ignore one anyway).
    let order = g[2].q.wipe_order().expect("3 sees its q wipe order");
    assert_eq!(order.chain, c);
    assert_eq!(order.wipe.0, id(1));
    assert!(g[2].e().wipe_order().is_none());
    assert!(matches!(
        g[1].q.wipe_status(&id(3)),
        WipeStatus::Pending { .. }
    ));
    // 3 reports, signed before it deletes anything; 1 and 2 accept it once.
    let report = g[2].report(&order, t + 10 * SEC);
    assert!(!report.is_empty());
    for p in &report {
        s.post_upload(p);
    }
    let seen = rounds(&mut g[..2], &mut s, 1, t + 11 * SEC);
    assert_eq!(seen[&1][0].q.wiped, vec![id(3)]);
    assert_eq!(seen[&2][0].q.wiped, vec![id(3)]);
    assert!(matches!(
        g[0].q.wipe_status(&id(3)),
        WipeStatus::Reported { .. }
    ));
    for p in &report {
        s.post_upload(p);
    }
    let r = round(&mut g[0], &mut s, t + 12 * SEC);
    assert!(r.q.wiped.is_empty(), "accepted once");
    // Nothing more goes to 3, also after a restart (what was sent and the report persist).
    let (_, vkq1, ask1) = g[0].q.chain_keys().unwrap();
    let mut q1 = QSync::decode(V, id(1), &g[0].q.encode()).unwrap();
    q1.set_chain_keys(&c, vkq1, Some(ask1));
    assert!(matches!(
        q1.wipe_status(&id(3)),
        WipeStatus::Reported { .. }
    ));
    g[0].q = q1;
    let r = round(&mut g[0], &mut s, t + 13 * SEC);
    assert!(kinds_sent_to(&r.posted, &c, &olk, rid3).is_empty());
    // A member that was not removed has no order.
    assert!(g[1].q.wipe_order().is_none());
}

#[test]
fn a_device_that_never_joined_is_wiped_through_the_old_chain() {
    let (mut g, mut s, c, t) = crossed(&[1]);
    // 4 got its invite but never joined (a lost device). The old admin key is needed.
    assert!(matches!(g[0].rw(&[4], false, t), Err(Error::NoAdminKey)));
    assert!(matches!(g[0].rw(&[1], false, t), Err(Error::SelfRemoval)));
    assert!(matches!(g[0].rw(&[9], false, t), Err(Error::UnknownDevice)));
    let out = g[0].rw(&[4], true, t).unwrap();
    assert_eq!(out.left_behind, vec![id(4)]);
    assert!(!out.old_records.is_empty());
    // The removal, the wipe and the vault-key rotation it triggers (QK6).
    assert_eq!(out.q_written, 3);
    rounds(&mut g, &mut s, 3, t + SEC);
    // It still obeys the old chain (V4: it hasn't crossed).
    let order = g[3].e().wipe_order().expect("4 sees its old wipe order");
    assert!(g[0].q.cutover().removed_anywhere().contains(&id(4)));
    assert!(g[1].q.cutover().removed_anywhere().contains(&id(4)));
    assert!(!g[1].active(&c).contains(&id(4)));
    // Its report goes to the old mailbox and the crossed remover still takes it (V5).
    let e4 = g[3].e.as_mut().unwrap();
    for p in e4.wiped_uploads(&order, t + 10 * SEC).unwrap() {
        s.post_upload(&p);
    }
    let r = round(&mut g[0], &mut s, t + 11 * SEC);
    assert_eq!(r.old_wiped, vec![id(4)]);
    assert!(matches!(
        g[0].e().wipe_status(&id(4)),
        WipeStatus::Reported { .. }
    ));
}

// ---- V6 / B-T13 -------------------------------------------------------------------------------

#[test]
fn bt13_a_kit_counts_only_under_its_setter_and_a_recut_asks_for_a_new_one() {
    let (mut g, mut s, c, t) = crossed(&[1]);
    assert!(g[0].q.needs_kit() && g[1].q.needs_kit());
    assert!(!g[2].q.needs_kit(), "an uncrossed device has its old Kit");
    let rk = RecoveryKey::generate().unwrap();
    let rpk = rk.public_key().as_bytes().to_vec();
    g[0].set_kit(&rpk, t).unwrap();
    assert_eq!(g[0].q.kit(), Some((id(1), rpk.clone())));
    rounds(&mut g[..2], &mut s, 2, t + SEC);
    assert_eq!(g[1].q.kit(), Some((id(1), rpk.clone())));
    assert!(!g[1].q.needs_kit());
    assert!(matches!(g[2].set_kit(&rpk, t), Err(Error::NotActive)));
    // The setter is removed: its Kit gets no new seals, and the app asks for a new one.
    g[1].rw(&[1], false, t + 10 * SEC).unwrap();
    assert_eq!(g[1].q.kit(), None);
    assert!(g[1].q.needs_kit());
    let rk2 = RecoveryKey::generate().unwrap();
    let rpk2 = rk2.public_key().as_bytes().to_vec();
    g[1].set_kit(&rpk2, t + 11 * SEC).unwrap();
    assert_eq!(g[1].q.kit(), Some((id(2), rpk2)));
    // A re-cut and "Reset vault keys" (a re-cut) never inherit a Kit.
    let old = g[1].e().old_view();
    let plan = g[1]
        .q
        .cutover()
        .plan_recut(&old, QSync::nonce().unwrap())
        .unwrap();
    assert!(plan.needs_kit);
    let _ = c;
}

/// ADR 0013 Phase 4b, review S5 (the FPK ratchet): once a Kit with FPK is on the chain, a Kit
/// without FPK never counts there again: not a newer one (the downgrade attempt), not an older one
/// after the FPK Kit's setter is removed (the chain asks for a new Kit instead). Before any FPK Kit,
/// a pre-Phase-4 Kit still counts (and asks for the upgrade).
#[test]
fn s5_a_kit_without_fpk_never_counts_once_one_with_fpk_is_on_the_chain() {
    let (mut g, mut s, _c, t) = crossed(&[1]);
    let rpk = |n: u8| {
        RecoveryKey::from_bytes([n; 16])
            .public_key()
            .as_bytes()
            .to_vec()
    };
    // A pre-Phase-4 Kit by device 2 counts while nothing better exists.
    g[1].set_kit_pre_phase4(&rpk(2), t).unwrap();
    assert_eq!(g[1].q.kit(), Some((id(2), rpk(2))));
    assert!(g[1].q.kit_needs_upgrade());
    rounds(&mut g[..2], &mut s, 2, t + SEC);
    // Device 1 makes a Kit with FPK: it counts everywhere.
    g[0].set_kit(&rpk(1), t + 2 * SEC).unwrap();
    rounds(&mut g[..2], &mut s, 2, t + 3 * SEC);
    for x in &g[..2] {
        assert_eq!(x.q.kit(), Some((id(1), rpk(1))));
        assert!(x.q.kit_fpk().is_some() && !x.q.kit_needs_upgrade());
    }
    // The downgrade: a newer Kit without FPK (an ASKq holder on an old build) doesn't count.
    assert_eq!(
        g[1].set_kit_pre_phase4(&rpk(3), t + 4 * SEC),
        Err(Error::Malformed("kit did not count"))
    );
    rounds(&mut g[..2], &mut s, 2, t + 5 * SEC);
    for x in &g[..2] {
        assert_eq!(x.q.kit(), Some((id(1), rpk(1))));
        assert!(x.q.kit_fpk().is_some());
    }
    // The FPK Kit's setter is removed: its Kit is void, and the chain does NOT fall back to
    // device 2's Kits without FPK; it asks for a new Kit.
    g[1].rw(&[1], false, t + 10 * SEC).unwrap();
    assert_eq!(g[1].q.kit(), None);
    assert!(g[1].q.needs_kit() && !g[1].q.kit_needs_upgrade());
    assert!(g[1].set_kit_pre_phase4(&rpk(4), t + 11 * SEC).is_err());
    assert_eq!(g[1].q.kit(), None);
    // A new Kit with FPK counts.
    g[1].set_kit(&rpk(5), t + 12 * SEC).unwrap();
    assert_eq!(g[1].q.kit(), Some((id(2), rpk(5))));
    assert!(g[1].q.kit_fpk().is_some());
}

// ---- V10 / B-T10 ------------------------------------------------------------------------------

#[test]
fn bt10_a_crossed_sponsor_pairs_onto_its_chain_only() {
    let (mut g, mut s, c, t) = crossed(&[1]);
    assert_eq!(g[0].q.sponsor_mode(), SponsorMode::Chain(c));
    assert_eq!(
        g[2].q.sponsor_mode(),
        SponsorMode::Refuse,
        "invite, not joined"
    );
    assert_eq!(QSync::new(V, id(9)).sponsor_mode(), SponsorMode::Old);
    assert!(g[2].sponsor(6, t).is_err());
    // 1 pairs device 6 onto the chain.
    assert!(g[0].sponsor(2, t).is_err(), "already a member");
    let sp = g[0].sponsor(6, t).unwrap();
    assert_eq!(sp.chain_id, c);
    let join = |chain: &ChainId, ask: AdminKeyQ, mine: &QKeys, export: &[u8]| {
        QSync::join_sponsored(
            V,
            id(6),
            chain,
            VaultKey::from_bytes(*sp.vkq.expose()),
            ask,
            mine,
            export,
            t,
        )
    };
    let ask = || AdminKeyQ::from_bytes(sp.ask.expose(), &V);
    assert!(join(&c, AdminKeyQ::generate(&V).unwrap(), &qkeys(6), &sp.export).is_err());
    assert!(join(&[1; 32], ask(), &qkeys(6), &sp.export).is_err());
    assert!(join(&c, ask(), &qkeys(7), &sp.export).is_err());
    let mut bad = sp.export.to_vec();
    let n = bad.len();
    bad[n - 10] ^= 1;
    assert!(join(&c, ask(), &qkeys(6), &bad).is_err());
    let q6 = join(&c, ask(), &qkeys(6), &sp.export).unwrap();
    assert_eq!(
        q6.cutover().current(),
        Some(c),
        "the joiner lands on the chain"
    );
    assert_eq!(q6.sponsor_mode(), SponsorMode::Chain(c));
    let mut d6 = Dev::new(6, None, q6);
    assert_eq!(d6.live(), g[0].live());
    assert!(d6.active(&c).contains(&id(6)));
    // Both ways over the chain's mailbox.
    d6.write(
        &c,
        &[QBody::ItemPut {
            item_id: item(66),
            writes: vec![(16, keylet_sync::SecretValue::new(Value::Int(66)))],
        }],
        t + SEC,
    );
    g[0].write(
        &c,
        &[QBody::ItemPut {
            item_id: item(11),
            writes: vec![(16, keylet_sync::SecretValue::new(Value::Int(11)))],
        }],
        t + SEC,
    );
    for i in 0..3 {
        round(&mut d6, &mut s, t + 2 * SEC + i);
        rounds(&mut g[..2], &mut s, 1, t + 2 * SEC + i);
    }
    for d in [&g[0], &g[1], &d6] {
        assert!(d.live().contains(&item(66)) && d.live().contains(&item(11)));
        assert!(d.active(&c).contains(&id(6)));
    }
    assert_eq!(g[1].live(), d6.live());
    // The pairing export holds no old-chain record: the joiner has no old chain at all.
    assert!(
        d6.q.cutover()
            .frozen_view()
            .is_some_and(|v| v.active.is_empty())
    );
}

// ---- end to end -------------------------------------------------------------------------------

/// After a cutover: pair 6 onto the chain, LockAll from 6, then remove and wipe 3 (joined) and
/// 4 (never joined); both wipe and report, and the rest of the chain carries on.
#[test]
fn end_to_end_pair_lock_all_and_wipe_after_a_cutover() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    let sp = g[0].sponsor(6, t).unwrap();
    let q6 = QSync::join_sponsored(
        V,
        id(6),
        &sp.chain_id,
        VaultKey::from_bytes(*sp.vkq.expose()),
        AdminKeyQ::from_bytes(sp.ask.expose(), &V),
        &qkeys(6),
        &sp.export,
        t,
    )
    .unwrap();
    let mut d6 = Dev::new(6, None, q6);
    d6.q.set_unlocked_at(t);
    g.push(d6);
    rounds(&mut g, &mut s, 2, t + SEC);
    // LockAll from the new device: every member locks; 4 (never joined) can't read the chain.
    assert_eq!(g[4].lock(t + 10 * SEC).unwrap(), 3);
    let seen = rounds(&mut g, &mut s, 2, t + 11 * SEC);
    for n in [1, 2, 3] {
        assert_eq!(q_locked_by(&seen, n), Some(id(6)), "device {n} locks");
    }
    assert_eq!(q_locked_by(&seen, 4), None);
    // Remove and wipe 3 (joined) and 4 (never joined), from 2.
    let out = g[1].rw(&[3, 4], true, t + 20 * SEC).unwrap();
    assert_eq!(out.left_behind, vec![id(4)]);
    rounds(&mut g, &mut s, 3, t + 21 * SEC);
    let o3 = g[2].q.wipe_order().expect("3: q order");
    let o4 = g[3].e().wipe_order().expect("4: old order (V4)");
    for p in g[2].report(&o3, t + 30 * SEC) {
        s.post_upload(&p);
    }
    for p in g[3].em().wiped_uploads(&o4, t + 30 * SEC).unwrap() {
        s.post_upload(&p);
    }
    rounds(&mut g, &mut s, 2, t + 31 * SEC);
    assert!(matches!(
        g[1].q.wipe_status(&id(3)),
        WipeStatus::Reported { .. }
    ));
    assert!(matches!(
        g[4].q.wipe_status(&id(3)),
        WipeStatus::Reported { .. }
    ));
    assert!(matches!(
        g[1].e().wipe_status(&id(4)),
        WipeStatus::Reported { .. }
    ));
    // The chain carries on without them: 1, 2 and 6 are its active members, same content.
    for i in [0, 1, 4] {
        let a = g[i].active(&c);
        assert_eq!(a, [id(1), id(2), id(6)].into_iter().collect(), "device {i}");
        assert_eq!(g[i].live(), g[0].live());
    }
}

// ---- new-chain VK rotation on removal (ADR 0013 QK1–QK9) -------------------------------------

fn put(d: &mut Dev, c: &ChainId, n: u8, now: u64) {
    d.write(
        c,
        &[QBody::ItemPut {
            item_id: item(n),
            writes: vec![(16, keylet_sync::SecretValue::new(Value::Int(n.into())))],
        }],
        now,
    );
}

/// Every segment the server ever took, acked or not (fresh ids above any ack).
fn every_segment(s: &Server) -> Vec<(u64, Vec<u8>)> {
    s.log
        .iter()
        .enumerate()
        .map(|(i, x)| (1_000_000 + i as u64, x.clone()))
        .collect()
}

/// A malicious server: hands `d` every segment of every mailbox under every key it reads.
fn feed_everything(d: &mut Dev, s: &Server, now: u64) {
    let all = every_segment(s);
    let downs: Vec<Download> =
        d.q.reads()
            .iter()
            .map(|r| Download {
                key: r.key,
                held: vec![],
                segments: all.clone(),
            })
            .collect();
    d.q.receive_q(&downs, now);
}

/// The items of every record any segment the server ever took opens to under the keys of chain `c`
/// that `q` holds (its VKq and its ring): what a holder of those keys can read, whatever the
/// server does.
fn items_openable(q: &QSync, c: &ChainId, s: &Server) -> BTreeSet<ItemId> {
    let mut keys: Vec<(KeyId, VaultKey)> = q.chain_ring(c);
    if let Some((cc, vkq, _)) = q.chain_keys()
        && cc == *c
    {
        keys.push(((0, *c), vkq));
    }
    let mut out = BTreeSet::new();
    for (k, vk) in &keys {
        let (olk, _, _) = q_mailbox_keys(vk, &V, c, k.0);
        {
            for seg in &s.log {
                let Ok(o) = open_segment_v3(&olk, &V, c, *k, seg) else {
                    continue;
                };
                for r in &o.segment.records {
                    let (op, _, _) = split_qop(r).unwrap();
                    if let Ok((QBody::ItemPut { item_id, .. }, _)) = QBody::decode(&op) {
                        out.insert(item_id);
                    }
                }
            }
        }
    }
    out
}

/// The targeted QK test: a removed device that gets every segment of every mailbox from a
/// malicious server can't decrypt anything written after its removal; the members still share
/// everything.
#[test]
fn qk_a_removed_device_given_every_segment_reads_nothing_written_after_its_removal() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    put(&mut g[0], &c, 30, t);
    rounds(&mut g, &mut s, 3, t + SEC);
    assert!(g[2].live().contains(&item(30)), "3 reads while a member");
    let before = g[0].q.write_key(&c).expect("the genesis key is clean");
    assert_eq!(before, (0, c));
    // 1 removes 3: the same action rotates the vault key (QK6).
    g[0].rw(&[3], false, t + 5 * SEC).unwrap();
    let k = g[0]
        .q
        .write_key(&c)
        .expect("a clean key after the rotation");
    assert_eq!(k.0, 1);
    put(&mut g[0], &c, 31, t + 6 * SEC);
    rounds(&mut g[..2], &mut s, 3, t + 7 * SEC);
    assert!(g[1].live().contains(&item(31)), "2 got the new key");
    assert_eq!(g[1].q.write_key(&c), Some(k));
    put(&mut g[1], &c, 32, t + 10 * SEC);
    rounds(&mut g[..2], &mut s, 3, t + 11 * SEC);
    assert!(g[0].live().contains(&item(32)));
    // 3 holds no new key, and no record says it does.
    assert!(!g[2].q.chain_ring(&c).iter().any(|(x, _)| *x == k));
    assert!(!g[0].q.cutover().chain(&c).unwrap().keys().holds(&id(3), &k));
    // The malicious server: 3's engine gets everything, and nothing new opens.
    feed_everything(&mut g[2], &s, t + 20 * SEC);
    assert!(g[2].q.chain_ring(&c).is_empty(), "no delivery to 3 opens");
    let live3 = g[2].q.cutover().chain(&c).unwrap().content().live_items();
    assert!(!live3.contains(&item(31)) && !live3.contains(&item(32)));
    // The raw crypto: 3's keys open the old content, never the new; a member's open both.
    let open3 = items_openable(&g[2].q, &c, &s);
    assert!(open3.contains(&item(30)));
    assert!(!open3.contains(&item(31)) && !open3.contains(&item(32)));
    let open1 = items_openable(&g[0].q, &c, &s);
    assert!(open1.contains(&item(31)) && open1.contains(&item(32)));
}

/// Concurrent removals: 1 removes 3 while 2 removes 4. Each rotation went to a device the other
/// removed, so both keys are exposed once the removals meet and the chain rotates again; no key
/// a member then writes with is held by 3 or 4.
#[test]
fn qk_concurrent_removals_rotate_again_and_end_clean() {
    let (mut g, mut s, c, t) = crossed(&[1, 2, 3]);
    put(&mut g[0], &c, 40, t);
    rounds(&mut g, &mut s, 3, t + SEC);
    g[0].rw(&[3], false, t + 5 * SEC).unwrap();
    g[1].rw(&[4], false, t + 5 * SEC).unwrap();
    let (k1, k2) = (g[0].q.write_key(&c).unwrap(), g[1].q.write_key(&c).unwrap());
    assert_eq!((k1.0, k2.0), (1, 1));
    assert_ne!(k1, k2);
    rounds(&mut g[..2], &mut s, 4, t + 6 * SEC);
    let k = g[0].q.write_key(&c).expect("a clean key");
    assert!(k.0 >= 2, "both epoch-1 keys are exposed: {k:?}");
    assert_eq!(g[1].q.write_key(&c), Some(k), "the members agree");
    put(&mut g[0], &c, 41, t + 20 * SEC);
    put(&mut g[1], &c, 42, t + 20 * SEC);
    rounds(&mut g[..2], &mut s, 3, t + 21 * SEC);
    for d in &g[..2] {
        assert!(d.live().contains(&item(41)) && d.live().contains(&item(42)));
    }
    let view = g[0].q.cutover().chain(&c).unwrap().keys();
    assert!(!view.holds(&id(3), &k) && !view.holds(&id(4), &k));
    for x in [2, 3] {
        feed_everything(&mut g[x], &s, t + 30 * SEC);
        let open = items_openable(&g[x].q, &c, &s);
        assert!(open.contains(&item(40)));
        assert!(
            !open.contains(&item(41)) && !open.contains(&item(42)),
            "removed {} reads new content",
            g[x].n
        );
    }
}

/// An offline member catches up: the rotation waits for it in the genesis mailbox, its delivery
/// opens, and it then reads the new key's mailbox from the start.
#[test]
fn qk_an_offline_member_catches_up_through_the_rotation() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g, &mut s, 2, t);
    g[0].rw(&[3], false, t + SEC).unwrap();
    put(&mut g[0], &c, 50, t + 2 * SEC);
    rounds(&mut g[..1], &mut s, 3, t + 3 * SEC);
    assert!(!g[1].live().contains(&item(50)));
    rounds(&mut g[..2], &mut s, 3, t + DAY);
    assert!(g[1].live().contains(&item(50)));
    assert_eq!(g[1].q.write_key(&c), g[0].q.write_key(&c));
    assert_eq!(g[1].q.chain_ring(&c).len(), 1);
}

/// A device that enrols after a rotation wasn't in its deliveries: a member grants it the key
/// (QK7) and it reads the content written under it.
#[test]
fn qk_a_late_enrolment_is_granted_the_new_key() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    g[0].rw(&[3], false, t).unwrap();
    put(&mut g[0], &c, 60, t + SEC);
    rounds(&mut g[..2], &mut s, 3, t + 2 * SEC);
    // 4 held an invite and enrols now.
    round(&mut g[3], &mut s, t + 3 * SEC);
    g[3].entry(t + 4 * SEC);
    assert_eq!(g[3].current(), Some(c));
    for i in 0..4 {
        rounds(&mut g[..2], &mut s, 1, t + 5 * SEC + i);
        round(&mut g[3], &mut s, t + 5 * SEC + i);
    }
    let granted = g[0]
        .q
        .cutover()
        .chain(&c)
        .unwrap()
        .records()
        .values()
        .any(|r| matches!(&r.body, QBody::Grant { device_id, .. } if *device_id == id(4)));
    assert!(granted, "a member granted 4 the key");
    assert!(g[3].live().contains(&item(60)));
    assert_eq!(g[3].q.write_key(&c), g[0].q.write_key(&c));
}

/// V10 after a rotation: the sponsor's export carries the ring, so the joiner reads content
/// under the new key at once and writes with it.
#[test]
fn qk_a_device_paired_after_a_rotation_gets_the_ring() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    g[0].rw(&[3], false, t).unwrap();
    put(&mut g[0], &c, 70, t + SEC);
    rounds(&mut g[..2], &mut s, 3, t + 2 * SEC);
    let sp = g[0].sponsor(6, t + 3 * SEC).unwrap();
    let q6 = QSync::join_sponsored(
        V,
        id(6),
        &c,
        VaultKey::from_bytes(*sp.vkq.expose()),
        AdminKeyQ::from_bytes(sp.ask.expose(), &V),
        &qkeys(6),
        &sp.export,
        t + 3 * SEC,
    )
    .unwrap();
    let mut d6 = Dev::new(6, None, q6);
    assert!(d6.live().contains(&item(70)), "the export carries the ring");
    assert_eq!(d6.q.chain_ring(&c).len(), 1);
    put(&mut d6, &c, 71, t + 4 * SEC);
    for i in 0..3 {
        round(&mut d6, &mut s, t + 5 * SEC + i);
        rounds(&mut g[..2], &mut s, 1, t + 5 * SEC + i);
    }
    assert!(g[0].live().contains(&item(71)) && g[1].live().contains(&item(71)));
}

/// The ring survives the sealed cutover state (version 3), and keys under it are checked.
#[test]
fn qk_the_ring_round_trips_in_the_state() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    g[0].rw(&[3], false, t).unwrap();
    put(&mut g[0], &c, 80, t + SEC);
    rounds(&mut g[..2], &mut s, 3, t + 2 * SEC);
    for d in &g[..2] {
        let bytes = d.q.encode();
        let mut back = QSync::decode(V, id(d.n), &bytes).unwrap();
        assert_eq!(*back.encode(), *bytes);
        let ring: Vec<KeyId> = back.chain_ring(&c).into_iter().map(|x| x.0).collect();
        let want: Vec<KeyId> = d.q.chain_ring(&c).into_iter().map(|x| x.0).collect();
        assert_eq!(ring, want);
        assert_eq!(ring.len(), 1);
        let (_, vkq, ask) = d.q.chain_keys().unwrap();
        back.set_chain_keys(&c, vkq, Some(ask));
        assert_eq!(back.write_key(&c), d.q.write_key(&c));
    }
    // A key learned out of band must match a rotation's commit.
    let mut q2 = QSync::decode(V, id(2), &g[1].q.encode()).unwrap();
    let e = g[1].q.chain_ring(&c)[0].0.0;
    assert_eq!(
        q2.add_ring_keys(&c, vec![(e, VaultKey::from_bytes([1; 32]))]),
        0
    );
}

// ---- build note 1.6i: a false "arrived" or a junk record can't keep a removal away -------------

/// Seals `records` for the genesis mailbox of `c` as `from`, whose signature on the segment is
/// genuine: what any holder of the genesis key can post.
fn genesis_segment(from: &Dev, vkq: &VaultKey, c: &ChainId, records: Vec<Vec<u8>>) -> Vec<u8> {
    let (olk, _, _) = q_mailbox_keys(vkq, &V, c, 0);
    seal_segment_v3(
        &olk,
        &V,
        c,
        (0, *c),
        &QSegment {
            writer: id(from.n),
            vv: VersionVector::new(),
            records,
            controls: vec![],
        },
        &from.keys,
        &from.pq,
    )
    .unwrap()
}

/// Every record in genesis-mailbox segments the server took, with its author and kind.
fn genesis_records(vkq: &VaultKey, c: &ChainId, s: &Server) -> Vec<(DeviceId, u64, u8, Vec<u8>)> {
    let (olk, _, _) = q_mailbox_keys(vkq, &V, c, 0);
    let mut out = vec![];
    for seg in &s.log {
        if let Ok(o) = open_segment_v3(&olk, &V, c, (0, *c), seg) {
            for r in &o.segment.records {
                let (op, _, _) = split_qop(r).unwrap();
                out.push((op.device_id, op.seq, op.kind, r.clone()));
            }
        }
    }
    out
}

/// A removed device posts junk in the slot of the removal before it arrives. The genuine record
/// still gets the slot, also after the state was saved and loaded with the junk in it.
#[test]
fn a_junk_record_never_takes_the_place_of_a_removal() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    g[0].rw(&[3], false, t + SEC).unwrap();
    round(&mut g[0], &mut s, t + 2 * SEC);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    let (a, seq, _, real) = genesis_records(&vkq, &c, &s)
        .into_iter()
        .find(|(_, _, k, _)| *k == OpKind::DeviceRemove.code())
        .unwrap();
    // More junk copies than the slot keeps, each a well-formed record with a broken signature.
    let junk: Vec<Vec<u8>> = (0..9)
        .map(|i| {
            let mut r = real.clone();
            let n = r.len();
            r[n - 1 - i] ^= 1;
            r
        })
        .collect();
    let feed = |q: &mut QSync, id: u64, seg: Vec<u8>| {
        q.receive_q(
            &[Download {
                key: (0, c),
                held: vec![],
                segments: vec![(id, seg)],
            }],
            t + 3 * SEC,
        );
    };
    let bad = genesis_segment(&g[2], &vkq, &c, junk);
    feed(&mut g[1].q, 500, bad.clone());
    assert!(!g[1].q.cutover().reg(&c).cut.contains_key(&id(3)));
    let state = g[1].q.encode();
    let (_, k, ask) = g[1].q.chain_keys().unwrap();
    let mut back = QSync::decode(V, id(2), &state).unwrap();
    back.set_chain_keys(&c, k, Some(ask));
    assert_eq!(*back.encode(), *state);
    let good = genesis_segment(&g[0], &vkq, &c, vec![real.clone()]);
    for q in [&mut g[1].q, &mut back] {
        feed(q, 501, good.clone());
        assert!(q.cutover().reg(&c).cut.contains_key(&id(3)));
        // Junk that comes later changes nothing.
        feed(q, 502, bad.clone());
        let ch = q.cutover().chain(&c).unwrap();
        assert!(ch.records().contains_key(&(a, seq)));
    }
    assert_eq!(*g[1].q.encode(), *back.encode());
}

/// Someone who knows a device's genesis mailboxes (any removed device, or the server) says "I
/// have it" in its name for everything there. That needs only the reader token.
fn false_ack(d: &Dev, s: &mut Server) {
    for r in d.q.reads() {
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, u64::MAX));
    }
}

/// How many of `ups` carry `d`'s removal under the chain's genesis key.
fn removals_in(ups: &[PlannedUpload], vkq: &VaultKey, c: &ChainId) -> usize {
    let (olk, _, _) = q_mailbox_keys(vkq, &V, c, 0);
    ups.iter()
        .filter_map(|p| open_segment_v3(&olk, &V, c, (0, *c), &p.segment).ok())
        .filter(|o| {
            o.segment
                .records
                .iter()
                .any(|r| split_qop(r).unwrap().0.kind == OpKind::DeviceRemove.code())
        })
        .count()
}

/// Whether `d` counts device 3 as removed.
fn knows_removal(d: &Dev, c: &ChainId) -> bool {
    d.q.cutover().reg(c).cut.contains_key(&id(3))
}

/// The done-check of 1.6i: a false answer takes the removal off the server before device 2 reads
/// it. It is sent again a day later, and again after longer waits, until 2 itself shows it.
#[test]
fn a_false_answer_no_longer_stops_a_removal() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    assert!(removals_in(&round(&mut g[0], &mut s, t + 2 * SEC).posted, &vkq, &c) > 0);
    false_ack(&g[1], &mut s);
    round(&mut g[1], &mut s, t + 3 * SEC);
    assert!(
        !knows_removal(&g[1], &c),
        "the answer took it off the server"
    );

    // Not before a day is over, however often the devices sync and whatever else is written.
    for h in 1..24 {
        put(&mut g[0], &c, 100 + h as u8, t + h * DAY / 24);
        let up = round(&mut g[0], &mut s, t + h * DAY / 24).posted;
        assert_eq!(removals_in(&up, &vkq, &c), 0, "hour {h}");
        false_ack(&g[1], &mut s);
    }
    // The state is saved and loaded in between: the wait goes on.
    let state = g[0].q.encode();
    let (_, k, ask) = g[0].q.chain_keys().unwrap();
    let ring = g[0].q.chain_ring(&c);
    let mut back = QSync::decode(V, id(1), &state).unwrap();
    back.set_chain_keys(&c, k, Some(ask));
    back.add_ring_keys(&c, ring.into_iter().map(|(k, v)| (k.0, v)).collect());
    back.set_unlocked_at(T0);
    g[0].q = back;
    assert_eq!(*g[0].q.encode(), *state);

    // The waits between copies grow, and each false answer costs the attacker another race.
    let mut days = vec![];
    for day in 1..=62 {
        let now = t + day * DAY + 10 * SEC;
        let up = round(&mut g[0], &mut s, now).posted;
        if removals_in(&up, &vkq, &c) > 0 {
            days.push(day);
        }
        if day < 62 {
            false_ack(&g[1], &mut s);
        }
    }
    assert_eq!(days, vec![1, 3, 7, 15, 31, 61]);
    // The last copy was lost too. The next one arrives.
    let now = t + 91 * DAY + 20 * SEC;
    assert!(!knows_removal(&g[1], &c));
    assert!(removals_in(&round(&mut g[0], &mut s, now).posted, &vkq, &c) > 0);
    let seen = round(&mut g[1], &mut s, now + SEC);
    assert!(knows_removal(&g[1], &c), "the removal arrived");
    // 2 says so in its own signed state, and nothing more is sent.
    assert!(!seen.posted.is_empty(), "2 shows its state");
    round(&mut g[0], &mut s, now + 2 * SEC);
    for day in 1..=70 {
        let up = round(&mut g[0], &mut s, now + day * DAY).posted;
        assert_eq!(removals_in(&up, &vkq, &c), 0, "day {day}");
    }
}

/// With nobody interfering: devices that are up to date fall silent (answers don't start
/// answers), a removed device gets neither copies nor answers, and nothing is sent twice.
#[test]
fn quiet_devices_send_no_copies_and_no_answers() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    rounds(&mut g[..2], &mut s, 4, t + 2 * SEC);
    assert!(knows_removal(&g[1], &c));
    let gone: BTreeSet<[u8; 16]> = g[2].q.reads().iter().map(|r| r.rid).collect();
    for day in 1..=40 {
        for d in &mut g[..2] {
            let up = round(d, &mut s, t + day * DAY).posted;
            assert_eq!(removals_in(&up, &vkq, &c), 0, "day {day}");
            assert!(
                up.iter()
                    .all(|p| p.readers.iter().all(|r| !gone.contains(r)))
            );
            // Day 1 may bring the one answer that was held back for 12 hours.
            assert!(
                up.len() <= usize::from(day == 1),
                "day {day}: device {}",
                d.n
            );
        }
    }
}

/// 2's answer is lost (someone acks it in 1's name). 1 sends the removal again, and 2 answers
/// again, though it has nothing new to say.
#[test]
fn a_lost_answer_is_given_again() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    round(&mut g[0], &mut s, t + 2 * SEC);
    round(&mut g[1], &mut s, t + 3 * SEC);
    assert!(knows_removal(&g[1], &c));
    false_ack(&g[0], &mut s);
    assert_eq!(
        removals_in(&round(&mut g[0], &mut s, t + 4 * SEC).posted, &vkq, &c),
        0
    );
    let now = t + DAY + 10 * SEC;
    assert!(removals_in(&round(&mut g[0], &mut s, now).posted, &vkq, &c) > 0);
    assert!(!round(&mut g[1], &mut s, now + SEC).posted.is_empty());
    round(&mut g[0], &mut s, now + 2 * SEC);
    for day in 1..=40 {
        let up = round(&mut g[0], &mut s, now + day * DAY).posted;
        assert_eq!(removals_in(&up, &vkq, &c), 0, "day {day}");
    }
}

/// Whether one of `ups` carries a removal of device 3 written by device 1.
fn removes_3(ups: &[PlannedUpload], d: &Dev, vkq: &VaultKey, c: &ChainId) -> bool {
    let (olk, _, _) = q_mailbox_keys(vkq, &V, c, 0);
    let recs = d.q.cutover().chain(c).unwrap().records();
    ups.iter()
        .filter_map(|p| open_segment_v3(&olk, &V, c, (0, *c), &p.segment).ok())
        .flat_map(|o| o.segment.records)
        .any(|r| {
            let (op, _, _) = split_qop(&r).unwrap();
            op.device_id == id(1)
                && recs.get(&(id(1), op.seq)).is_some_and(
                    |r| matches!(r.body, QBody::Remove { target, .. } if target == id(3)),
                )
        })
}

/// The removed device removes the device that removed it, with a cutoff before that removal. The
/// removal still counts, so it is still sent again: by its writer and by a third device.
#[test]
fn removing_the_remover_does_not_stop_the_copies() {
    for sender in [0, 3] {
        let (mut g, mut s, c, t) = crossed(&[1, 2, 3]);
        rounds(&mut g, &mut s, 3, t);
        let (_, vkq, _) = g[2].q.chain_keys().unwrap();
        g[0].rw(&[3], false, t + SEC).unwrap();
        round(&mut g[0], &mut s, t + 2 * SEC);
        g[2].write(
            &c,
            &[QBody::Remove {
                target: id(1),
                cutoff: 0,
                origin: RemoveOrigin::Chain(c),
                lost: false,
            }],
            t + 2 * SEC,
        );
        round(&mut g[2], &mut s, t + 3 * SEC);
        // Both removals are known to the sender (an honest build doesn't tell device 1 about its
        // own, so the attacker does). Device 2 is kept from everything.
        let theirs: Vec<Vec<u8>> = genesis_records(&vkq, &c, &s)
            .into_iter()
            .filter(|(a, _, k, _)| *a == id(3) && *k == OpKind::DeviceRemove.code())
            .map(|(.., r)| r)
            .collect();
        let seg = genesis_segment(&g[2], &vkq, &c, theirs);
        g[sender].q.receive_q(
            &[Download {
                key: (0, c),
                held: vec![],
                segments: vec![(1000, seg)],
            }],
            t + 3 * SEC,
        );
        round(&mut g[sender], &mut s, t + 4 * SEC);
        round(&mut g[sender], &mut s, t + 5 * SEC);
        let reg = g[sender].q.cutover().reg(&c);
        assert!(reg.cut.contains_key(&id(3)) && reg.cut.get(&id(1)) == Some(&0));
        false_ack(&g[1], &mut s);
        round(&mut g[1], &mut s, t + 6 * SEC);
        assert!(!knows_removal(&g[1], &c), "sender {sender}");

        let now = t + 2 * DAY;
        let up = round(&mut g[sender], &mut s, now).posted;
        assert!(removes_3(&up, &g[sender], &vkq, &c), "sender {sender}");
        round(&mut g[1], &mut s, now + SEC);
        assert!(knows_removal(&g[1], &c), "sender {sender}");
    }
}

/// Device 3, still an admin, names key 9 for device `n`.
fn second_key(d: &mut Dev, c: &ChainId, n: u8, now: u64) {
    d.write(
        c,
        &[QBody::Add {
            device_id: id(n),
            dpk: keys(9).dpk(),
            keys: qkeys(9),
            meta: vec![],
        }],
        now,
    );
}

/// The months, one round in each, that carry `g[0]`'s removal of 3 while everyone answers honestly.
fn months_with_copies(
    g: &mut [Dev],
    s: &mut Server,
    vkq: &VaultKey,
    c: &ChainId,
    t: u64,
) -> Vec<u64> {
    (1..=4)
        .filter(|m| {
            let now = t + m * 30 * DAY;
            let up = round(&mut g[0], s, now).posted;
            rounds(g, s, 2, now + SEC);
            removals_in(&up, vkq, c) > 0
        })
        .collect()
}

/// The chain's genesis names one key for an invited device. A second one named for it (here by
/// the removed device, still an admin when it wrote it) counts for nothing: 2's own state,
/// sent as the answer to the first copy, still ends them.
#[test]
fn a_second_key_for_an_invited_device_counts_for_nothing() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    g.truncate(3);
    rounds(&mut g, &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    second_key(&mut g[2], &c, 2, t + SEC);
    rounds(&mut g, &mut s, 2, t + 2 * SEC);
    g[0].rw(&[3], false, t + 3 * SEC).unwrap();
    rounds(&mut g, &mut s, 3, t + 4 * SEC);
    assert!(knows_removal(&g[1], &c));
    assert_eq!(months_with_copies(&mut g, &mut s, &vkq, &c, t), [1]);
}

/// A device paired after the upgrade isn't in the genesis. With two keys named for it, no state
/// counts as its own, so the copies go on; nothing is lost.
#[test]
fn a_later_device_with_two_keys_never_ends_the_copies() {
    for two_keys in [false, true] {
        let (mut g, mut s, c, t) = crossed(&[1, 2]);
        g.truncate(3);
        rounds(&mut g, &mut s, 3, t);
        let sp = g[0].sponsor(6, t).unwrap();
        let q6 = QSync::join_sponsored(
            V,
            id(6),
            &c,
            VaultKey::from_bytes(*sp.vkq.expose()),
            AdminKeyQ::from_bytes(sp.ask.expose(), &V),
            &qkeys(6),
            &sp.export,
            t,
        )
        .unwrap();
        g.push(Dev::new(6, None, q6));
        rounds(&mut g, &mut s, 3, t + SEC);
        let (_, vkq, _) = g[2].q.chain_keys().unwrap();
        if two_keys {
            second_key(&mut g[2], &c, 6, t + 5 * SEC);
        }
        rounds(&mut g, &mut s, 2, t + 6 * SEC);
        g[0].rw(&[3], false, t + 9 * SEC).unwrap();
        rounds(&mut g, &mut s, 3, t + 10 * SEC);
        assert!(knows_removal(&g[1], &c) && knows_removal(&g[3], &c));
        let months = months_with_copies(&mut g, &mut s, &vkq, &c, t);
        assert_eq!(months, if two_keys { vec![1, 2, 3, 4] } else { vec![1] });
    }
}

/// The removed device names a second key for the remover and signs a record with it in the slot
/// of the removal. Both reach device 2 before the removal does. The key counts for nothing, so
/// the slot stays free and the removal lands, also after a save and load in between.
#[test]
fn a_second_key_for_the_remover_never_takes_its_slots() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    second_key(&mut g[2], &c, 1, t + SEC);
    round(&mut g[2], &mut s, t + 2 * SEC);
    let add = genesis_records(&vkq, &c, &s)
        .into_iter()
        .find(|(a, _, k, _)| *a == id(3) && *k == OpKind::DeviceAdd.code())
        .unwrap()
        .3;
    g[0].rw(&[3], false, t + 3 * SEC).unwrap();
    round(&mut g[0], &mut s, t + 4 * SEC);
    let (a, seq, _, real) = genesis_records(&vkq, &c, &s)
        .into_iter()
        .find(|(a, _, k, _)| *a == id(1) && *k == OpKind::DeviceRemove.code())
        .unwrap();
    let hlc = split_qop(&real).unwrap().0.hlc;
    let slot = QSlot {
        chain_id: c,
        epoch: 0,
        device_id: a,
        seq,
        hlc,
    };
    let squat = QBody::ItemPurge { item_id: [5; 16] }
        .sign(&slot, None, &keys(9), &pq(9))
        .unwrap();
    let feed = |q: &mut QSync, i: u64, seg: Vec<u8>| {
        q.receive_q(
            &[Download {
                key: (0, c),
                held: vec![],
                segments: vec![(i, seg)],
            }],
            t + 5 * SEC,
        );
    };
    let first = genesis_segment(&g[2], &vkq, &c, vec![add, squat]);
    feed(&mut g[1].q, 500, first);
    let ch = g[1].q.cutover().chain(&c).unwrap();
    assert!(
        ch.records()
            .values()
            .any(|r| matches!(r.body, QBody::Add { device_id, .. } if device_id == id(1))),
        "2 holds the second key"
    );
    assert!(!ch.records().contains_key(&(a, seq)));
    let state = g[1].q.encode();
    let (_, k, ask) = g[1].q.chain_keys().unwrap();
    let mut back = QSync::decode(V, id(2), &state).unwrap();
    back.set_chain_keys(&c, k, Some(ask));
    let good = genesis_segment(&g[0], &vkq, &c, vec![real]);
    for q in [&mut g[1].q, &mut back] {
        feed(q, 501, good.clone());
        assert!(q.cutover().reg(&c).cut.contains_key(&id(3)));
    }
}

/// A writer that keeps sending removals gets one answer in 12 hours, not one per segment.
#[test]
fn a_writer_gets_one_answer_in_twelve_hours() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    round(&mut g[0], &mut s, t + 2 * SEC);
    rounds(&mut g[1..2], &mut s, 2, t + 3 * SEC);
    let removal: Vec<Vec<u8>> = genesis_records(&vkq, &c, &s)
        .into_iter()
        .filter(|(a, _, k, _)| *a == id(1) && *k == OpKind::DeviceRemove.code())
        .map(|(.., r)| r)
        .take(1)
        .collect();
    let mut answers = vec![];
    for h in 1..=26 {
        let now = t + DAY + h * DAY / 24;
        let seg = genesis_segment(&g[0], &vkq, &c, removal.clone());
        g[1].q.receive_q(
            &[Download {
                key: (0, c),
                held: vec![],
                segments: vec![(1000 + h, seg)],
            }],
            now,
        );
        let d = &mut g[1];
        let signer = signer!(d);
        let ups = d.q.plan(d.e.as_mut().unwrap(), &signer).unwrap();
        for p in &ups {
            let i = s.post_upload(p);
            d.q.uploaded(p.ticket, i);
        }
        if !ups.is_empty() {
            answers.push(h);
        }
    }
    assert_eq!(answers, vec![1, 13, 25]);
}

/// Only 2's own signature shows what 2 has: a state signed by the removed device, or one that
/// names 2 as its writer but was signed by another, ends nothing. A clock that was years ahead
/// once doesn't put the next copy off.
#[test]
fn only_the_peers_own_state_ends_the_copies() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    round(&mut g[0], &mut s, t + 2 * SEC);
    false_ack(&g[1], &mut s);
    let (olk, _, _) = q_mailbox_keys(&vkq, &V, &c, 0);
    let mut vv = VersionVector::new();
    for (a, n, ..) in genesis_records(&vkq, &c, &s) {
        vv.set(a, vv.get(&a).max(n));
    }
    let forged: Vec<(u64, Vec<u8>)> = [2, 3]
        .into_iter()
        .map(|w| {
            let seg = QSegment {
                writer: id(w),
                vv: vv.clone(),
                records: vec![],
                controls: vec![],
            };
            // Always signed with 3's keys.
            let b = seal_segment_v3(&olk, &V, &c, (0, c), &seg, &g[2].keys, &g[2].pq).unwrap();
            (900 + u64::from(w), b)
        })
        .collect();
    g[0].q.receive_q(
        &[Download {
            key: (0, c),
            held: vec![],
            segments: forged,
        }],
        t + 3 * SEC,
    );
    let now = t + DAY + 10 * SEC;
    assert!(removals_in(&round(&mut g[0], &mut s, now).posted, &vkq, &c) > 0);
    // A round with the clock five years ahead sends one copy; back at the right time, the next
    // one is due within the normal wait (four days), not in five years.
    false_ack(&g[1], &mut s);
    let up = round(&mut g[0], &mut s, now + 5 * 365 * DAY).posted;
    assert!(removals_in(&up, &vkq, &c) > 0);
    false_ack(&g[1], &mut s);
    round(&mut g[0], &mut s, now + 3 * DAY);
    let up = round(&mut g[0], &mut s, now + 7 * DAY + SEC).posted;
    assert!(removals_in(&up, &vkq, &c) > 0);
}

/// A state saved by the build before 1.6i (version 3, no list of copies and waits) loads: the
/// peers' own states are unknown then, so a removal sent earlier is sent again after a day.
#[test]
fn a_state_from_the_build_before_loads_and_starts_the_waits() {
    let (mut g, mut s, c, t) = crossed(&[1, 2]);
    rounds(&mut g[..3], &mut s, 3, t);
    let (_, vkq, _) = g[2].q.chain_keys().unwrap();
    g[0].rw(&[3], false, t + SEC).unwrap();
    round(&mut g[0], &mut s, t + 2 * SEC);
    false_ack(&g[1], &mut s);
    let Value::Array(mut v) = keylet_cbor::decode(&g[0].q.encode()).unwrap() else {
        panic!("a list");
    };
    v[0] = Value::Int(3.into());
    let Value::Array(chains) = &mut v[4] else {
        panic!("chains");
    };
    for ch in chains {
        let Value::Array(items) = ch else {
            panic!("a chain");
        };
        assert_eq!(items.len(), 14);
        items.pop();
    }
    let old = keylet_cbor::encode(&Value::Array(v));
    let ring = g[0].q.chain_ring(&c);
    let (_, k, ask) = g[0].q.chain_keys().unwrap();
    let mut back = QSync::decode(V, id(1), &old).unwrap();
    back.set_chain_keys(&c, k, Some(ask));
    back.add_ring_keys(&c, ring.into_iter().map(|(k, v)| (k.0, v)).collect());
    back.set_unlocked_at(T0);
    g[0].q = back;
    let now = t + 10 * SEC;
    let up = round(&mut g[0], &mut s, now).posted;
    assert_eq!(removals_in(&up, &vkq, &c), 0);
    let up = round(&mut g[0], &mut s, now + DAY + SEC).posted;
    assert!(removals_in(&up, &vkq, &c) > 0);
    round(&mut g[1], &mut s, now + DAY + 2 * SEC);
    assert!(knows_removal(&g[1], &c));
}
