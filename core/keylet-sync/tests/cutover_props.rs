//! ADR 0013 clean cutover, step 3b: the cutover model's properties P1–P10 as property tests over
//! the real chain-choice code ([`Cutover`], [`QReg`], [`QBody`]) and, for P10 (new-chain VK
//! rotation on removal), the real key rules ([`keylet_sync::qring::QKeyView`]).
//!
//! P10: a removed device never holds the key of item content an honest device wrote after it
//! counted that device removed, even when the server hands it every record and segment. Keys are
//! abstract here (a commit names one); which key a record travels under, who holds which key,
//! when a device rotates and what it grants are the real code's rules (`QSync::content_key`,
//! `QSync::maintain_keys`). A replica adds a record only once it holds the record's key.
//!
//! This is `spikes/0013/cutover-model` with its rules replaced by the product code: the world,
//! its actors (the quantum forger, device 9; the thief, the last device, with its accomplice,
//! device 8), the schedules, the delivery adversary and the property checks are ported
//! step for step; every decision a device makes (which chain, level, list check, what to enrol,
//! carry, relay, re-cut, which keys to seal invites to, whether a wipe executes) is the real
//! code's. Two things stay abstract, as in the model:
//! - **Signatures.** Records enter a replica as verified [`QRec`]s carrying the fingerprint of the
//!   real ML-DSA key that signed them (the ingest path with real signatures is tested in
//!   `cutover_rules.rs`). The forger can't make q-records at all (no ASKq, no device keys on a
//!   q-chain), exactly the model's premise.
//! - **The old chain.** Each replica's old view is computed with the model's old registry
//!   (everything the forger writes counts) and handed to the real code as an [`OldView`].
//!
//! 3g (owner answer O2) and F6: a quarter of the thief's geneses also invite a phantom device 7
//! under keys the thief chose, whether or not an honest device removed the thief. A device about
//! to join a chain with an invitee it doesn't know asks the owner first ([`Decision::Confirm`],
//! "Unknown device in this upgrade"); the owner refuses a chain that invites the phantom and
//! continues otherwise. Checks: an honest device never lists the phantom or seals to it (O2 when
//! it counts the thief removed, F6 otherwise), and P1–P11 hold with the owner's answers.
//!
//! ADR 0013 Phase 4b (review S5): half the honest Kits and half the thief's are written without
//! FPK (a member on a pre-Phase-4 build; the downgrade attempt), and P12 (the FPK ratchet) is
//! checked at every step: once a device saw a Kit with FPK count on a chain, the Kit counting
//! there never again lacks FPK (`QReg::replay`'s rule; without it every seed fails within ten cases).
//!
//! `CUT_CASES` (default 2 500 per seed, four seeds: 10 000 cases in a normal run) and `CUT_SEED`:
//! `CUT_CASES=100000 CUT_SEED=1 cargo test --release -p keylet-sync --test cutover_props long -- --ignored --nocapture`

use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, DevicePqKey, ItemId};
use keylet_sync::cutover::{
    Cutover, Decision, EmbeddedCheck, GENESIS_HLC_SLACK_MS, OldKeys, OldView, Seen,
};
use keylet_sync::hlc::Hlc;
use keylet_sync::qbody::{CarryWrite, QBody, QRec, QSnapshot, RemoveOrigin};
use keylet_sync::qchain::{ChainId, QKeys};
use keylet_sync::qreg::{ChainInfo, InviteeKeys, QReg};
use keylet_sync::qring::genesis_key;
use keylet_sync::ring::KeyId;
use keylet_sync::state::SecretValue;

/// A valid FrodoKEM-976 public key for every Kit the harness writes (ADR 0013 Phase 4).
fn fpk() -> Vec<u8> {
    static F: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    F.get_or_init(|| {
        keylet_crypto::FrodoKeyPair::from_seed(&[0x46; keylet_crypto::FRODO_SEED_LEN])
            .public()
            .as_bytes()
            .to_vec()
    })
    .clone()
}
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

type Dev = u8;
type Uid = u64;
const F: Dev = 9;
const ACC: Dev = 8;
/// 3g (O2): the phantom device a thief chain invites under keys the thief chose.
const PH: Dev = 7;
const BASE_MS: u64 = 1_800_000_000_000;

// ---------- ids and keys ----------

fn id(d: Dev) -> DeviceId {
    [d + 1; 16]
}
fn dev(i: &DeviceId) -> Dev {
    i[0] - 1
}
fn item(u: Uid) -> ItemId {
    let mut i = [0xAA; 16];
    i[..8].copy_from_slice(&u.to_be_bytes());
    i
}
fn uid(i: &ItemId) -> Uid {
    u64::from_be_bytes(i[..8].try_into().unwrap())
}

#[derive(Clone)]
struct K {
    dpk: [u8; 32],
    dkpk: Vec<u8>,
    q: QKeys,
}

thread_local! {
    static KEYS: RefCell<HashMap<u8, K>> = RefCell::new(HashMap::new());
}

/// Keys of seed `s`: device d's own keys are seed d; its second ML-DSA key (the thief's double
/// enrolment) is seed 100 + d; a DKPK planted by the forger for d is seed 200 + d.
fn k(s: u8) -> K {
    KEYS.with(|m| {
        m.borrow_mut()
            .entry(s)
            .or_insert_with(|| {
                let mut b = [0u8; 96];
                for (i, x) in b.iter_mut().enumerate() {
                    *x = s.wrapping_mul(31).wrapping_add(i as u8);
                }
                let dk = DeviceKeys::from_secret_bytes(&b);
                let pq = DevicePqKey::from_seed(&[s; 32]);
                K {
                    dpk: dk.dpk(),
                    dkpk: dk.dkpk().as_bytes().to_vec(),
                    q: QKeys::new(&pq, dk.dkpk()),
                }
            })
            .clone()
    })
}
fn keys(d: Dev) -> QKeys {
    k(d).q
}
fn fp(d: Dev) -> [u8; 32] {
    k(d).q.fingerprint()
}
fn forged_dkpk(d: Dev) -> Vec<u8> {
    k(200 + d).dkpk
}

// ---------- the old chain (the model's, unchanged) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
enum OldOp {
    Add(Dev),
    Remove(Dev),
    Item,
    Rekey(Dev),
    Wipe(Dev),
    Purge(Uid),
}

#[derive(Clone, Debug)]
struct OldRec {
    author: Dev,
    seq: u32,
    op: OldOp,
    uid: Uid,
    forged: bool,
    t: u32,
}

fn rec_bytes(r: &OldRec) -> Vec<u8> {
    let OldOp::Remove(t) = r.op else {
        unreachable!()
    };
    let mut b = vec![r.author];
    b.extend(r.seq.to_be_bytes());
    b.push(t);
    b.extend(r.uid.to_be_bytes());
    b
}

/// Every embedded removal checks: the forger holds every old key (R1 premise).
struct Check;
impl EmbeddedCheck for Check {
    fn removal_target(&self, r: &[u8]) -> Option<DeviceId> {
        (r.len() == 14).then(|| id(r[5]))
    }
}

fn old_active(n: u8, old: &BTreeMap<(Dev, u32), OldRec>) -> BTreeSet<Dev> {
    let removed: BTreeSet<Dev> = old
        .values()
        .filter_map(|r| {
            if let OldOp::Remove(t) = r.op {
                Some(t)
            } else {
                None
            }
        })
        .collect();
    let mut added: BTreeSet<Dev> = (0..n).collect();
    loop {
        let mut changed = false;
        for r in old.values() {
            if let OldOp::Add(t) = r.op
                && added.contains(&r.author)
                && !removed.contains(&r.author)
                && added.insert(t)
            {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    added.difference(&removed).copied().collect()
}

fn old_items(old: &BTreeMap<(Dev, u32), OldRec>) -> BTreeSet<Uid> {
    let purged: BTreeSet<Uid> = old
        .values()
        .filter_map(|r| {
            if let OldOp::Purge(u) = r.op {
                Some(u)
            } else {
                None
            }
        })
        .collect();
    old.values()
        .filter(|r| r.op == OldOp::Item && !purged.contains(&r.uid))
        .map(|r| r.uid)
        .collect()
}

fn old_write(r: &OldRec) -> CarryWrite {
    CarryWrite {
        item_id: item(r.uid),
        field: 1,
        hlc: Hlc::from_ms(BASE_MS + r.t as u64),
        device: id(r.author),
        value: SecretValue::new(Value::Int(r.uid as i128)),
        old: true,
    }
}

// ---------- the world ----------

struct Chain {
    info: ChainInfo,
    snapshot: QSnapshot,
    author: Dev,
    invited: BTreeSet<Dev>,
    fake: bool,
    thief: bool,
    fresh: bool,
    sealed_bad: BTreeSet<Dev>,
    emb: Vec<OldRec>,
    snap_uids: BTreeSet<Uid>,
    /// 3f: the passwords its invites were sealed under (the genesis's, then each re-issue after
    /// its author's password change, build note 3e-4).
    inv_pw: BTreeSet<u32>,
}

/// 3f: where a device's current master password came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PwSrc {
    /// The vault's password from before the cutover.
    Initial,
    /// A q `password_change` (its chain and key) it authored or applied.
    Change(usize, QChangeKey),
    /// A Recovery Kit unlock that could not reach the chain (old Kit, no ASKq: 3e-4 choice 2).
    Local,
}

type QChangeKey = (Hlc, DeviceId, u64);

struct Replica {
    old: BTreeMap<(Dev, u32), OldRec>,
    q: BTreeMap<usize, BTreeMap<(DeviceId, u64), QRec>>,
    invites: BTreeSet<usize>,
    cut: Cutover,
    seen_removed: BTreeSet<Dev>,
    wiped: bool,
    /// Ground truth for V1/V2: the old records it held when it first crossed.
    frozen_old: Option<BTreeMap<(Dev, u32), OldRec>>,
    /// 3f: its master password (an abstract value), where it came from, the per-chain marker of
    /// the q password change applied there, and whether it lost ASKq (old-Kit recovery).
    pw: u32,
    pw_src: PwSrc,
    pw_marker: BTreeMap<usize, QChangeKey>,
    no_askq: bool,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Honest {
        dev: u8,
        act: u8,
        arg: u8,
    },
    Deliver {
        to: u8,
        n: u8,
        seed: u32,
    },
    Forge {
        kind: u8,
        author: u8,
        target: u8,
        to: u8,
    },
    Thief {
        kind: u8,
        arg: u8,
        arg2: u8,
    },
}

/// A P10 entry: (chain, key, content slot, devices the honest writer counted removed).
type ContentWrite = (usize, KeyId, (DeviceId, u64), BTreeSet<Dev>);

struct World {
    n: u8,
    thief: Option<Dev>,
    reps: BTreeMap<Dev, Replica>,
    chains: Vec<Chain>,
    by_id: BTreeMap<ChainId, usize>,
    old_all: Vec<OldRec>,
    q_all: Vec<(usize, QRec)>,
    inv_all: Vec<usize>,
    t: u32,
    uid: Uid,
    thief_uids: BTreeSet<Uid>,
    thief_equiv: bool,
    stolen: BTreeSet<Dev>,
    wipe_orders: Vec<(Dev, Dev)>,
    notes: BTreeMap<&'static str, u32>,
    fail: Option<String>,
    trace: bool,
    /// The commit of every record written under a key above epoch 0, by (chain, author, seq,
    /// epoch): which mailbox it travels in (QK4).
    rkey: BTreeMap<(usize, DeviceId, u64, u32), [u8; 32]>,
    /// P10 entries: (chain, key, content seq slot, devices the honest writer counted removed).
    content_writes: Vec<ContentWrite>,
    /// 3f: the last abstract password value handed out.
    pw_counter: u32,
    /// F6b: the owner's answer on the phantom: "Remove this device" (true) or "Don't join".
    remove_phantom: bool,
    /// P12 (ADR 0013 Phase 4b, S5): (device, chain) pairs where the device saw an FPK Kit count.
    fpk_seen: BTreeSet<(Dev, usize)>,
}

fn cid(i: usize) -> ChainId {
    let mut h = Sha256::new();
    h.update(b"chain");
    h.update((i as u64).to_be_bytes());
    h.finalize().into()
}

impl World {
    fn new(n: u8, thief: bool) -> Self {
        let thief = if thief { Some(n - 1) } else { None };
        let mut reps = BTreeMap::new();
        for d in 0..n {
            reps.insert(
                d,
                Replica {
                    old: BTreeMap::new(),
                    q: BTreeMap::new(),
                    invites: BTreeSet::new(),
                    cut: Cutover::new(id(d)),
                    seen_removed: BTreeSet::new(),
                    wiped: false,
                    frozen_old: None,
                    pw: 0,
                    pw_src: PwSrc::Initial,
                    pw_marker: BTreeMap::new(),
                    no_askq: false,
                },
            );
        }
        World {
            n,
            thief,
            reps,
            chains: vec![],
            by_id: BTreeMap::new(),
            old_all: vec![],
            q_all: vec![],
            inv_all: vec![],
            t: 0,
            uid: 1,
            thief_uids: BTreeSet::new(),
            thief_equiv: false,
            stolen: BTreeSet::new(),
            wipe_orders: vec![],
            notes: BTreeMap::new(),
            fail: None,
            trace: false,
            rkey: BTreeMap::new(),
            content_writes: vec![],
            pw_counter: 0,
            remove_phantom: false,
            fpk_seen: BTreeSet::new(),
        }
    }
    fn now_ms(&self) -> u64 {
        BASE_MS + self.t as u64 * 8 + 8
    }
    fn fresh_uid(&mut self) -> Uid {
        self.uid += 1;
        self.uid
    }
    fn note(&mut self, k: &'static str) {
        *self.notes.entry(k).or_default() += 1;
    }
    fn honest(&self) -> Vec<Dev> {
        (0..self.n).filter(|d| Some(*d) != self.thief).collect()
    }
    fn is_honest(&self, d: Dev) -> bool {
        d < self.n && Some(d) != self.thief
    }
    fn fail(&mut self, m: String) {
        if self.fail.is_none() {
            self.fail = Some(m);
        }
    }

    /// The old view the real code reads, computed with the model's old registry.
    fn old_view(&self, d: Dev) -> OldView {
        let old = &self.reps[&d].old;
        let active: BTreeSet<Dev> = old_active(self.n, old);
        let mut known: BTreeSet<Dev> = (0..self.n).collect();
        known.extend(active.iter().copied());
        let keys = known
            .iter()
            .map(|x| {
                let rekeyed = old.values().any(|r| r.op == OldOp::Rekey(*x));
                (
                    id(*x),
                    OldKeys {
                        dpk: k(*x).dpk,
                        dkpk: if rekeyed { forged_dkpk(*x) } else { k(*x).dkpk },
                    },
                )
            })
            .collect();
        let live = old_items(old);
        OldView {
            active: active.iter().map(|x| id(*x)).collect(),
            keys,
            removed: old
                .values()
                .filter_map(|r| {
                    if let OldOp::Remove(t) = r.op {
                        Some(id(t))
                    } else {
                        None
                    }
                })
                .collect(),
            removal_records: old
                .values()
                .filter(|r| matches!(r.op, OldOp::Remove(_)))
                .map(rec_bytes)
                .collect(),
            own_removals: old
                .values()
                .filter_map(|r| {
                    if let OldOp::Remove(t) = r.op {
                        (r.author == d).then(|| id(t))
                    } else {
                        None
                    }
                })
                .collect(),
            own_purges: old
                .values()
                .filter_map(|r| {
                    if let OldOp::Purge(u) = r.op {
                        (r.author == d).then(|| QBody::ItemPurge { item_id: item(u) })
                    } else {
                        None
                    }
                })
                .collect(),
            own_wipes: old
                .values()
                .filter_map(|r| {
                    if let OldOp::Wipe(t) = r.op {
                        (r.author == d).then(|| id(t))
                    } else {
                        None
                    }
                })
                .collect(),
            own_writes: old
                .values()
                .filter(|r| r.op == OldOp::Item && r.author == d && live.contains(&r.uid))
                .map(old_write)
                .collect(),
            writes: old
                .values()
                .filter(|r| r.op == OldOp::Item && live.contains(&r.uid))
                .map(old_write)
                .collect(),
            purged: vec![],
        }
    }

    // ---------- record plumbing ----------
    fn take_old(&mut self, to: Dev, r: OldRec) {
        if let Some(rep) = self.reps.get_mut(&to) {
            if r.author == to && r.forged {
                return;
            }
            rep.old.entry((r.author, r.seq)).or_insert(r);
        }
    }
    fn take_inv(&mut self, to: Dev, c: usize) {
        let emb = self.chains[c].emb.clone();
        if let Some(rep) = self.reps.get_mut(&to) {
            rep.invites.insert(c);
            for e in emb {
                if !(e.author == to && e.forged) {
                    rep.old.entry((e.author, e.seq)).or_insert(e);
                }
            }
        }
    }
    /// The key record `r` of chain `c` travels under (QK4).
    fn key_of(&self, c: usize, r: &QRec) -> KeyId {
        if r.epoch == 0 {
            return genesis_key(&cid(c));
        }
        match self.rkey.get(&(c, r.author, r.seq, r.epoch)) {
            Some(k) => (r.epoch, *k),
            None => (r.epoch, [0xee; 32]),
        }
    }
    /// The keys of chain `c` replica `d` holds: the genesis key (it opened the chain with the
    /// invite's VKq), every key it rotated to or was delivered in a rotation, and every key granted
    /// to it, as its verified records say. Records are what the real code opens the deliveries of.
    fn held(&self, d: Dev, c: usize) -> BTreeSet<KeyId> {
        let mut h = BTreeSet::from([genesis_key(&cid(c))]);
        let Some(ch) = self.reps[&d].cut.chain(&cid(c)) else {
            return h;
        };
        for r in ch.records().values() {
            match &r.body {
                QBody::Rotate {
                    epoch,
                    commit,
                    deliveries,
                    ..
                } if r.author == id(d) || deliveries.iter().any(|(x, _)| *x == id(d)) => {
                    h.insert((*epoch, *commit));
                }
                QBody::Grant {
                    device_id, keys, ..
                } if *device_id == id(d) => h.extend(keys.iter().copied()),
                _ => {}
            }
        }
        h
    }
    /// Adds every record `d` holds of chain `c` whose key it now holds (a record under a key it
    /// doesn't hold stays on the server, sealed: it can't open the segment, QK8).
    fn flush(&mut self, d: Dev, c: usize) {
        loop {
            let held = self.held(d, c);
            let recs: Vec<QRec> = self.reps[&d]
                .q
                .get(&c)
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            let mut key_op = false;
            for r in recs {
                if held.contains(&self.key_of(c, &r)) {
                    let is_key = matches!(r.body, QBody::Rotate { .. } | QBody::Grant { .. });
                    if self.reps.get_mut(&d).unwrap().cut.insert(&cid(c), r) && is_key {
                        key_op = true;
                    }
                }
            }
            if !key_op || self.held(d, c) == held {
                return;
            }
        }
    }
    fn take_q(&mut self, to: Dev, c: usize, r: QRec) {
        let k = self.key_of(c, &r);
        if let Some(rep) = self.reps.get_mut(&to) {
            let slot = (r.author, r.seq);
            if rep.q.entry(c).or_default().contains_key(&slot) {
                return;
            }
            rep.q.get_mut(&c).unwrap().insert(slot, r.clone());
        } else {
            return;
        }
        if !self.held(to, c).contains(&k) {
            return;
        }
        let is_key = matches!(r.body, QBody::Rotate { .. } | QBody::Grant { .. });
        let rep = self.reps.get_mut(&to).unwrap();
        if rep.cut.insert(&cid(c), r) && is_key {
            self.flush(to, c);
        }
    }
    fn old_seq(&self, d: Dev) -> u32 {
        self.old_all
            .iter()
            .filter(|r| r.author == d && !r.forged)
            .map(|r| r.seq)
            .max()
            .unwrap_or(0)
            + 1
    }
    fn write_old(&mut self, d: Dev, op: OldOp) -> OldRec {
        let r = OldRec {
            author: d,
            seq: self.old_seq(d),
            op,
            uid: self.fresh_uid(),
            forged: false,
            t: self.t,
        };
        self.old_all.push(r.clone());
        self.reps
            .get_mut(&d)
            .unwrap()
            .old
            .insert((d, r.seq), r.clone());
        r
    }
    fn q_seq(&self, c: usize, d: Dev) -> u64 {
        self.q_all
            .iter()
            .filter(|(x, r)| *x == c && r.author == id(d))
            .map(|(_, r)| r.seq)
            .max()
            .unwrap_or(0)
            + 1
    }
    fn mk_q(&self, d: Dev, _c: usize, seq: u64, body: QBody) -> QRec {
        let key = match &body {
            QBody::Enrol { keys } => keys.fingerprint(),
            _ => fp(d),
        };
        QRec {
            author: id(d),
            seq,
            hlc: Hlc::from_ms(BASE_MS + self.t as u64 * 8 + d as u64),
            key,
            epoch: 0,
            body,
        }
    }
    fn write_q(&mut self, d: Dev, c: usize, body: QBody) -> QRec {
        let mut key = genesis_key(&cid(c));
        if body.is_content() && d != ACC && self.reps.contains_key(&d) {
            key = self.content_key(d, c);
        }
        let mut r = self.mk_q(d, c, self.q_seq(c, d), body);
        r.epoch = key.0;
        if key.0 > 0 {
            self.rkey.insert((c, r.author, r.seq, key.0), key.1);
        }
        if r.body.is_content() && self.is_honest(d) {
            let reg = self.reg(d, c);
            if !reg.cut.contains_key(&id(d)) {
                let removed: BTreeSet<Dev> = reg.cut.keys().map(dev).filter(|x| *x != d).collect();
                if !removed.is_empty() {
                    self.note("P10: content written after a removal (checked)");
                    self.content_writes
                        .push((c, key, (r.author, r.seq), removed));
                }
            }
        }
        if self.trace {
            let short = match &r.body {
                QBody::Remove {
                    target,
                    cutoff,
                    origin,
                    ..
                } => format!(
                    "Remove {} cut {cutoff} {:?}",
                    dev(target),
                    origin.clone().eq(&RemoveOrigin::Old)
                ),
                QBody::Taint { target } => format!("Taint {}", dev(target)),
                QBody::PasswordChange { deliveries } => {
                    format!("PasswordChange {}", deliveries.len())
                }
                QBody::Wipe { target } => format!("Wipe {}", dev(target)),
                QBody::ItemPurge { item_id } => format!("Purge {}", uid(item_id)),
                b => format!("{:?}", b.kind()),
            };
            eprintln!(
                "t{} dev {d} chain {c} seq {}: {short} cur {:?}",
                self.t,
                r.seq,
                self.cur(d)
            );
        }
        self.q_all.push((c, r.clone()));
        let home = if d == ACC { self.thief.unwrap_or(d) } else { d };
        self.take_q(home, c, r.clone());
        r
    }
    fn q_item(&mut self, d: Dev, c: usize) -> Uid {
        let u = self.fresh_uid();
        self.write_q(
            d,
            c,
            QBody::ItemPut {
                item_id: item(u),
                writes: vec![(1, SecretValue::new(Value::Int(u as i128)))],
            },
        );
        u
    }
    fn invites_of(&self, d: Dev) -> Vec<usize> {
        self.reps[&d].invites.iter().copied().collect()
    }

    // ---------- views through the real code ----------
    fn opened(&self, d: Dev) -> Vec<usize> {
        self.reps[&d].cut.opened().map(|c| self.by_id[c]).collect()
    }
    fn cur(&self, d: Dev) -> Option<usize> {
        self.reps[&d].cut.current().map(|c| self.by_id[&c])
    }
    fn reg(&self, d: Dev, c: usize) -> std::sync::Arc<QReg> {
        self.reps[&d].cut.reg(&cid(c))
    }
    fn items(&self, d: Dev, c: usize) -> BTreeSet<Uid> {
        self.reps[&d]
            .cut
            .chain(&cid(c))
            .map(|ch| ch.content().live_items().iter().map(uid).collect())
            .unwrap_or_default()
    }
    fn set(s: &BTreeSet<DeviceId>) -> BTreeSet<Dev> {
        s.iter().map(dev).collect()
    }
    fn level(&self, d: Dev, c: usize) -> u8 {
        self.reps[&d].cut.level(&self.old_view(d), &cid(c))
    }
    fn order_key(&self, d: Dev, c: usize) -> (u8, Hlc, DeviceId, ChainId) {
        self.reps[&d].cut.rank(&self.old_view(d), &cid(c))
    }
    fn removed_anywhere(&self, d: Dev) -> BTreeSet<Dev> {
        Self::set(&self.reps[&d].cut.removed_anywhere())
    }
    fn removals(&self, d: Dev) -> Vec<(Dev, Seen, usize, u64)> {
        self.reps[&d]
            .cut
            .removals()
            .into_iter()
            .map(|s| (dev(&s.target), s.origin, self.by_id[&s.sits], s.cutoff))
            .collect()
    }
    fn list_ok(&self, d: Dev, c: usize) -> bool {
        self.reps[&d].cut.list_ok(&self.old_view(d), &cid(c))
    }
    fn crossed(&self, d: Dev) -> bool {
        self.reps[&d].cut.crossed()
    }

    // ---------- the ceremony ----------
    fn after_cross(&mut self, d: Dev) {
        let rep = self.reps.get_mut(&d).unwrap();
        if rep.frozen_old.is_none() && rep.cut.crossed() {
            rep.frozen_old = Some(rep.old.clone());
        }
    }

    fn write_all(&mut self, d: Dev, c: usize, bodies: Vec<QBody>) {
        for b in bodies {
            self.write_q(d, c, b);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        d: Dev,
        invitees: BTreeMap<DeviceId, InviteeKeys>,
        unsealable: BTreeSet<DeviceId>,
        snapshot: QSnapshot,
        emb: Vec<OldRec>,
        hlc: Hlc,
        thief: bool,
        kit: bool,
    ) -> usize {
        let fresh = !self.crossed(d);
        if self.trace {
            let old = self.old_view(d);
            let cand: BTreeSet<Dev> = Self::set(&self.reps[&d].cut.candidates(&old));
            let cur = self.cur(d);
            let lvl = cur.map(|c| {
                (
                    self.level(d, c),
                    self.list_ok(d, c),
                    self.chains[c].invited.clone(),
                    Self::set(&self.chains[c].info.invitees.keys().copied().collect()),
                )
            });
            eprintln!(
                "start by {d}: table {:?} unsealable {:?} cand {cand:?} cur {cur:?} {lvl:?} removed_anywhere {:?}",
                invitees.keys().map(dev).collect::<Vec<_>>(),
                unsealable.iter().map(dev).collect::<Vec<_>>(),
                self.removed_anywhere(d)
            );
        }
        let mut invited: BTreeSet<Dev> = invitees.keys().map(dev).collect();
        invited.extend(unsealable.iter().map(dev));
        invited.insert(d);
        let sealed_bad = self.sealing(d, &invitees, &unsealable);
        if !fresh && !thief {
            // V2 property: after crossing, a post-crossing forgery never reaches an invite list.
            let frozen = self.reps[&d].frozen_old.clone().unwrap_or_default();
            let via_chain = self
                .opened(d)
                .iter()
                .any(|&o| self.chains[o].invited.contains(&F));
            if invited.contains(&F) && !old_active(self.n, &frozen).contains(&F) && !via_chain {
                self.fail(format!(
                    "V2/P6: crossed device {d} invited the forger's device after it crossed"
                ));
            }
        }
        if invited.contains(&F) {
            self.note(
                "R1 legacy: a forged device was invited (offline password test, R4-equivalent)",
            );
        }
        if !thief && invited.contains(&PH) {
            // O2: an honest device that counts the thief removed never lists (or seals to) the
            // phantom a thief chain invited. F6: with the owner refusing unknown invitees, no
            // honest device lists it at all (removed thief or not).
            let t = self.thief.map(id);
            let rep = &self.reps[&d];
            let unlisted = Self::counted_removed(rep, &self.old_view(d));
            let rule = if t.is_some_and(|t| unlisted.contains(&t)) {
                "O2"
            } else {
                "F6"
            };
            let how = if invitees.contains_key(&id(PH)) {
                "sealed an invite to"
            } else {
                "listed"
            };
            self.fail(format!(
                "{rule}: honest device {d} {how} the thief's phantom {PH}"
            ));
        }
        let c = self.chains.len();
        let mut table = invitees.clone();
        table.insert(
            id(d),
            InviteeKeys {
                dpk: k(d).dpk,
                dkpk: k(d).dkpk,
            },
        );
        let info = ChainInfo {
            chain_id: cid(c),
            author: id(d),
            hlc,
            invitees: table,
            author_key: fp(d),
            author_dkpk: k(d).dkpk,
            embedded: emb.iter().map(rec_bytes).collect(),
            snapshot: snapshot.reference(),
        };
        let snap_uids = snapshot.writes.iter().map(|w| uid(&w.item_id)).collect();
        self.chains.push(Chain {
            info: info.clone(),
            snapshot: snapshot.clone(),
            author: d,
            invited,
            fake: false,
            thief,
            fresh,
            sealed_bad,
            emb,
            snap_uids,
            inv_pw: [self.reps.get(&d).map_or(0, |r| r.pw)].into(),
        });
        self.by_id.insert(cid(c), c);
        self.inv_all.push(c);
        self.take_inv(d, c);
        let now = self.now_ms();
        if self
            .reps
            .get_mut(&d)
            .unwrap()
            .cut
            .open(info, None, &Check, now)
            .is_err()
        {
            self.note("B-T7: genesis beyond now + 24 h refused");
            return c;
        }
        self.load(d, c);
        let old = self.old_view(d);
        let recs = self
            .reps
            .get_mut(&d)
            .unwrap()
            .cut
            .enrol(&old, &cid(c), &keys(d), true);
        self.after_cross(d);
        self.write_all(d, c, recs);
        if kit {
            self.write_q(
                d,
                c,
                QBody::Kit {
                    rpk: k(d).dkpk,
                    fpk: Some(fpk()),
                },
            );
        }
        self.maintain(d);
        c
    }

    /// After opening: hand the replica's buffered records and the snapshot to the real code.
    fn load(&mut self, d: Dev, c: usize) {
        let snap = self.chains[c].snapshot.clone();
        let rep = self.reps.get_mut(&d).unwrap();
        rep.cut.put_snapshot(&cid(c), snap);
        self.flush(d, c);
    }

    // ---------- vault keys (QK1-QK8, through the real `QKeyView`) ----------
    /// QK5: the key `d` writes item content with on `c`: `QSync::content_key`'s rule.
    fn content_key(&mut self, d: Dev, c: usize) -> KeyId {
        let g = genesis_key(&cid(c));
        let Some(ch) = self.reps[&d].cut.chain(&cid(c)) else {
            return g;
        };
        let (reg, view) = (ch.reg(), ch.keys());
        let held = self.held(d, c);
        if let Some(k) = view.write_key(&reg, &id(d), |k| held.contains(k)) {
            return k;
        }
        if reg.active.contains(&id(d)) {
            return self.rotate(d, c);
        }
        view.fallback_key(|k| held.contains(k)).unwrap_or(g)
    }
    /// QK6: `QSync::rotate` with an abstract key: the commit names it, deliveries go to every
    /// other active device with a DKPK here (keyed).
    fn rotate(&mut self, d: Dev, c: usize) -> KeyId {
        let ch = self.reps[&d].cut.chain(&cid(c)).expect("opened");
        let (reg, view) = (ch.reg(), ch.keys());
        let epoch = view.next_epoch();
        let (to, excluded) = view.rotation_parties(&reg, &id(d));
        let seq = self.q_seq(c, d);
        let mut h = Sha256::new();
        h.update(b"vk");
        h.update(cid(c));
        h.update(id(d));
        h.update(seq.to_be_bytes());
        let commit: [u8; 32] = h.finalize().into();
        let deliveries = to
            .into_iter()
            .filter(|x| reg.keyed.contains_key(x))
            .map(|x| (x, vec![1]))
            .collect();
        self.note("vk rotation");
        self.write_q(
            d,
            c,
            QBody::Rotate {
                epoch,
                commit,
                excluded: excluded.into_iter().collect(),
                deliveries,
            },
        );
        (epoch, commit)
    }
    /// `QSync::maintain_keys`: rotate if no clean key is held, then grant what is owed (QK7).
    fn maintain_keys(&mut self, d: Dev) {
        for c in self.opened(d) {
            let me = id(d);
            if !self.reg(d, c).active.contains(&me) {
                continue;
            }
            let held = self.held(d, c);
            let ch = self.reps[&d].cut.chain(&cid(c)).expect("opened");
            if ch
                .keys()
                .write_key(&ch.reg(), &me, |k| held.contains(k))
                .is_none()
            {
                self.rotate(d, c);
            }
            let held = self.held(d, c);
            let ch = self.reps[&d].cut.chain(&cid(c)).expect("opened");
            let (reg, view) = (ch.reg(), ch.keys());
            for (x, keys) in view.grants(&reg, &me, |k| held.contains(k)) {
                if !reg.keyed.contains_key(&x) {
                    continue;
                }
                self.note("vk grant");
                self.write_q(
                    d,
                    c,
                    QBody::Grant {
                        device_id: x,
                        keys,
                        delivery: vec![1],
                    },
                );
            }
        }
    }
    /// Ground truth for P10: who holds key `k` of chain `c`, whatever the server hands out: the
    /// genesis key's invitees and added devices; a rotation's author and recipients; grantees.
    fn truth_holders(&self, c: usize, k: &KeyId) -> BTreeSet<Dev> {
        let mut h = BTreeSet::new();
        if k.0 == 0 {
            h.extend(self.chains[c].invited.iter().copied());
            h.insert(self.chains[c].author);
        }
        for (x, r) in &self.q_all {
            if *x != c {
                continue;
            }
            match &r.body {
                QBody::Add { device_id, .. } if k.0 == 0 => {
                    h.insert(dev(device_id));
                }
                QBody::Rotate {
                    epoch,
                    commit,
                    deliveries,
                    ..
                } if (*epoch, *commit) == *k => {
                    h.insert(dev(&r.author));
                    h.extend(deliveries.iter().map(|(x, _)| dev(x)));
                }
                QBody::Grant {
                    device_id, keys, ..
                } if keys.contains(k) => {
                    h.insert(dev(device_id));
                }
                _ => {}
            }
        }
        h
    }
    /// P10: a removed device never holds the key of item content an honest device wrote after it
    /// counted that device removed, even if the server hands it every record and segment.
    fn check_p10(&mut self) {
        let writes = std::mem::take(&mut self.content_writes);
        for (c, k, slot, removed) in &writes {
            let h = self.truth_holders(*c, k);
            for x in removed {
                if h.contains(x) {
                    self.fail(format!(
                        "P10 rotation: removed {x} holds key e{} of chain {c}, which content \
                         {}#{} was written under after its removal",
                        k.0,
                        dev(&slot.0),
                        slot.1
                    ));
                } else if Some(*x) == self.thief && h.contains(&ACC) && !removed.contains(&ACC) {
                    self.note(
                        "insider: removed thief reads through its accomplice, still a member",
                    );
                }
            }
        }
        self.content_writes = writes;
    }

    /// V1 oracle: which invitees' payloads went to a DKPK the forger planted, and whether any was
    /// planted after the author crossed (a failure).
    fn sealing(
        &mut self,
        a: Dev,
        invitees: &BTreeMap<DeviceId, InviteeKeys>,
        unsealable: &BTreeSet<DeviceId>,
    ) -> BTreeSet<Dev> {
        let crossed = self.crossed(a);
        let mut bad: BTreeSet<Dev> = unsealable.iter().map(dev).collect();
        let mut late = BTreeSet::new();
        for (x, kk) in invitees {
            let x = dev(x);
            if x == a || x >= self.n {
                continue;
            }
            if kk.dkpk == forged_dkpk(x) {
                bad.insert(x);
                let pre = self.reps[&a]
                    .frozen_old
                    .as_ref()
                    .is_none_or(|f| f.values().any(|r| r.op == OldOp::Rekey(x)));
                if crossed && !pre {
                    late.insert(x);
                }
            }
        }
        if let Some(x) = late.iter().next() {
            self.fail(format!(
                "V1/P6: crossed device {a} sealed {x}'s invite to a key forged after it crossed"
            ));
        } else if !bad.is_empty() {
            self.note("R1 legacy: an invite sealed to a DKPK forged before the author crossed");
        }
        bad
    }

    fn start_from_old(&mut self, d: Dev) {
        let act = Self::set(&self.reps[&d].cut.candidates(&self.old_view(d)));
        // CU1 human check: the owner confirms the list; a device it doesn't recognise is removed
        // on the old chain (half the time the owner misses it, R4).
        if act.contains(&F) && self.t.is_multiple_of(2) {
            self.write_old(d, OldOp::Remove(F));
        }
        let old = self.old_view(d);
        let plan = self.reps[&d].cut.plan_from_old(&old, [self.t as u8; 32]);
        let emb: Vec<OldRec> = self.reps[&d]
            .old
            .values()
            .filter(|r| matches!(r.op, OldOp::Remove(_)))
            .cloned()
            .collect();
        let hlc = Hlc::from_ms(BASE_MS + self.t as u64 * 8 + d as u64);
        self.start(
            d,
            plan.invitees,
            plan.unsealable,
            plan.snapshot,
            emb,
            hlc,
            false,
            plan.needs_kit,
        );
    }

    fn recut(&mut self, d: Dev) {
        let old = self.old_view(d);
        let Some(plan) = self.reps[&d].cut.plan_recut(&old, [self.t as u8; 32]) else {
            return;
        };
        let frozen = self.reps[&d].frozen_old.clone().unwrap_or_default();
        let emb: Vec<OldRec> = frozen
            .values()
            .filter(|r| matches!(r.op, OldOp::Remove(_)))
            .cloned()
            .collect();
        let hlc = Hlc::from_ms(BASE_MS + self.t as u64 * 8 + d as u64);
        self.note("recut");
        self.start(
            d,
            plan.invitees,
            plan.unsealable,
            plan.snapshot,
            emb,
            hlc,
            false,
            plan.needs_kit,
        );
    }

    fn enrol(&mut self, d: Dev, c: usize) {
        let old = self.old_view(d);
        let recs = self
            .reps
            .get_mut(&d)
            .unwrap()
            .cut
            .enrol(&old, &cid(c), &keys(d), false);
        self.after_cross(d);
        self.write_all(d, c, recs);
        self.maintain(d);
    }

    fn maintain(&mut self, d: Dev) {
        if self.reps[&d].wiped || self.stolen.contains(&d) {
            return;
        }
        let old = self.old_view(d);
        let relays = self.reps[&d].cut.relays(&old, &keys(d));
        for (c, bodies) in relays {
            let c = self.by_id[&c];
            self.write_all(d, c, bodies);
        }
        self.maintain_keys(d);
    }

    fn open_invites(&mut self, d: Dev, check_thief: bool) {
        for c in self.invites_of(d) {
            if self.reps[&d].cut.chain(&cid(c)).is_some() || !self.chains[c].invited.contains(&d) {
                continue;
            }
            if self.chains[c].fake {
                self.note("fake chain refused (no wrap opens without the password)");
                continue;
            }
            if self.chains[c].sealed_bad.contains(&d) && !check_thief {
                continue;
            }
            if self.is_honest(d) && !self.chains[c].inv_pw.contains(&self.reps[&d].pw) {
                // 3f open question 1: the product's invite doesn't open with this device's
                // current password; the model lets it open (the person types the earlier one).
                self.note("3f: invite sealed under an earlier password (needs that password)");
            }
            let info = self.chains[c].info.clone();
            let now = self.now_ms();
            if self
                .reps
                .get_mut(&d)
                .unwrap()
                .cut
                .open(info, None, &Check, now)
                .is_err()
            {
                self.note("B-T7: genesis beyond now + 24 h refused");
                continue;
            }
            self.load(d, c);
            if self.is_honest(d) && self.chains[c].invited.contains(&PH) {
                let rep = &self.reps[&d];
                let a = id(self.chains[c].author);
                let unlisted = Self::counted_removed(rep, &self.old_view(d));
                if unlisted.contains(&a) {
                    self.note("O2: honest device opened a removed thief's phantom chain");
                }
            }
        }
    }

    /// O2 ground truth, computed apart from the rule under test: devices removed or tainted in a
    /// chain the replica opened, or removed in its own old view (frozen at its crossing).
    fn counted_removed(rep: &Replica, old: &OldView) -> BTreeSet<DeviceId> {
        let mut g: BTreeSet<DeviceId> = rep.cut.removals().into_iter().map(|s| s.target).collect();
        g.extend(rep.cut.old_removed(old));
        g
    }

    fn pw_entry(&mut self, d: Dev) {
        if self.stolen.contains(&d) || self.reps[&d].wiped {
            return;
        }
        self.open_invites(d, false);
        self.choose(d);
    }

    fn choose(&mut self, d: Dev) {
        // Each answer settles one chain for good, so this ends.
        for _ in 0..=self.chains.len() {
            let old = self.old_view(d);
            match self.reps[&d].cut.choose(&old) {
                Decision::Stay => {}
                Decision::Move(t) => {
                    let t = self.by_id[&t];
                    self.enrol(d, t);
                }
                Decision::StartFromOld => {
                    self.note("recut");
                    self.start_from_old(d);
                }
                Decision::Recut => self.recut(d),
                Decision::Confirm(t) => {
                    if self.owner_answers(d, &old, t) {
                        continue;
                    }
                }
            }
            return;
        }
        self.fail(format!("F6: device {d} asked the owner without end"));
    }

    /// F6 ("Unknown device in this upgrade"): the owner of an honest device refuses a chain that
    /// invites the phantom and continues otherwise. The thief answers "Continue".
    /// F6b: the forger's device 9 is unknown only to devices that crossed before its forged
    /// old-chain add reached them; refusing there splits devices (P1). The owner of a crossed
    /// device removes it instead ("Remove this device", [`Self::owner_removes`]); before
    /// crossing the button isn't offered, and the owner leaves the question open. Returns false
    /// when the question stays open.
    fn owner_answers(&mut self, d: Dev, old: &OldView, t: ChainId) -> bool {
        let unknown = Self::set(&self.reps[&d].cut.unknown_invitees(old, &t));
        self.note("F6: the owner was asked about an unknown invitee");
        if self.is_honest(d) && unknown.contains(&F) {
            if self.reps[&d].cut.removal_offered(old, &t) {
                return self.owner_removes(d, old, t, F);
            }
            self.note(
                "F6b: removal not offered (start or re-cut before crossing): owner continued",
            );
            if self
                .reps
                .get_mut(&d)
                .unwrap()
                .cut
                .answer(old, &t, true)
                .is_err()
            {
                self.fail(format!(
                    "F6: device {d} could not answer the question on {t:02x?}"
                ));
            }
            return true;
        }
        // F6b: in half the cases the owner removes the phantom instead of refusing its chain;
        // where removal isn't offered, the question stays open.
        if self.is_honest(d) && unknown.contains(&PH) && self.remove_phantom {
            if self.reps[&d].cut.removal_offered(old, &t) {
                self.note("F6b: owner removed the phantom instead of refusing");
                return self.owner_removes(d, old, t, PH);
            }
            self.note("F6b: phantom removal not offered: owner left the question open");
            return false;
        }
        let strange = [PH];
        let refuse = self.is_honest(d) && unknown.iter().any(|x| strange.contains(x));
        if refuse {
            let c = self.by_id[&t];
            let thief_removed = self.removed_by_honest(self.chains[c].author);
            self.note(match (unknown.contains(&PH), thief_removed) {
                (true, false) => "F6: owner refused a phantom of a thief nobody removed",
                (true, true) => "F6: owner refused a phantom of a removed thief",
                (false, _) => "F6: owner refused a forged or accomplice device",
            });
        } else {
            self.note("F6: owner continued (every unknown invitee is a device they own)");
        }
        if self
            .reps
            .get_mut(&d)
            .unwrap()
            .cut
            .answer(old, &t, !refuse)
            .is_err()
        {
            self.fail(format!(
                "F6: device {d} could not answer the question on {t:02x?}"
            ));
        }
        true
    }

    /// F6b "Remove this device" on the question about `t`, as
    /// `UnlockedVault::q_remove_unknown_invitee` ([`Cutover::removal_offered`]): a device that
    /// hasn't crossed joins `t` first (the answer "Continue", then the move). Then a q
    /// `device_remove` on the chain it sits on (cutoff at the target's seq), the old-chain
    /// removal too when its old registry knows the device and hasn't removed it, and key upkeep
    /// (QK6 rotation); the caller re-evaluates.
    fn owner_removes(&mut self, d: Dev, old: &OldView, t: ChainId, x: Dev) -> bool {
        if !self.crossed(d) {
            let rep = self.reps.get_mut(&d).unwrap();
            if rep.cut.answer(old, &t, true).is_err() || rep.cut.choose(old) != Decision::Move(t) {
                self.fail(format!(
                    "F6b: device {d} could not join {t:02x?} to remove {x}"
                ));
                return false;
            }
            let c = self.by_id[&t];
            self.enrol(d, c);
            self.note("F6b: owner joined, then removed the forged device (before crossing)");
        }
        let c = self.cur(d).expect("crossed");
        let cutoff = self.reps[&d].cut.vv(&cid(c), &id(x));
        self.write_q(
            d,
            c,
            QBody::Remove {
                target: id(x),
                cutoff,
                origin: RemoveOrigin::Chain(cid(c)),
                lost: false,
            },
        );
        if old.keys.contains_key(&id(x)) && !old.removed.contains(&id(x)) {
            self.write_old(d, OldOp::Remove(x));
            self.note("F6b: owner removed the forged device (q-chain and old chain)");
        } else {
            self.note("F6b: owner removed the forged device (q-chain)");
        }
        self.maintain_keys(d);
        true
    }

    // ---------- 3f: q password changes and Recovery (build note 3e-4) ----------

    /// The q `password_change` that counts on `c` for `d` and is above its marker: the product's
    /// selection ([`keylet_vault`]'s `q_apply_password_change` through `QChain::password_change_for`).
    fn pending_pw(&self, d: Dev, c: usize) -> Option<(QChangeKey, u32)> {
        let rep = &self.reps[&d];
        let (key, payload) = rep.cut.chain(&cid(c))?.password_change_for(&id(d))?;
        if rep.pw_marker.get(&c).is_some_and(|m| key <= *m) {
            return None;
        }
        Some((key, u32::from_be_bytes(payload[..4].try_into().ok()?)))
    }

    /// `change_password` on a crossed vault: one delivery per other keyed member active on the
    /// chain it sits on, its own marker raised, invites re-issued under the new password.
    fn change_password(&mut self, d: Dev, c: usize) {
        if self.cur(d) != Some(c) || self.reps[&d].no_askq {
            return;
        }
        let reg = self.reg(d, c);
        if !reg.active.contains(&id(d)) {
            return;
        }
        let to: Vec<DeviceId> = reg
            .active
            .iter()
            .filter(|x| **x != id(d) && reg.keyed.contains_key(*x))
            .copied()
            .collect();
        self.pw_counter += 1;
        let v = self.pw_counter;
        self.chains[c].inv_pw.insert(v);
        let rep = self.reps.get_mut(&d).unwrap();
        rep.pw = v;
        rep.pw_src = PwSrc::Local;
        if to.is_empty() {
            return;
        }
        let r = self.write_q(
            d,
            c,
            QBody::PasswordChange {
                deliveries: to.iter().map(|x| (*x, v.to_be_bytes().to_vec())).collect(),
            },
        );
        let key = (r.hlc, r.author, r.seq);
        let rep = self.reps.get_mut(&d).unwrap();
        rep.pw_src = PwSrc::Change(c, key);
        rep.pw_marker.insert(c, key);
        self.note("3f: q password change written");
    }

    /// A Recovery Kit unlock on a crossed vault: the pending change is marked applied (the
    /// recovered password is the newest decision); with the chain's Kit (it counts, so every
    /// member holds seals to it once it held ASKq: the 3f fix) ASKq comes back and the new
    /// password goes to the members; with the old Kit only VKq does (3e-4 choice 2).
    fn recover(&mut self, d: Dev, c: usize) {
        if self.cur(d) != Some(c) {
            return;
        }
        if let Some((key, _)) = self.pending_pw(d, c) {
            self.reps.get_mut(&d).unwrap().pw_marker.insert(c, key);
        }
        if self.reps[&d].cut.kit().is_some() {
            self.reps.get_mut(&d).unwrap().no_askq = false;
            self.note("3f: recovery with the chain's Kit");
            self.change_password(d, c);
        } else {
            self.pw_counter += 1;
            let v = self.pw_counter;
            let rep = self.reps.get_mut(&d).unwrap();
            rep.pw = v;
            rep.pw_src = PwSrc::Local;
            rep.no_askq = true;
            self.note("3f: recovery with the old Kit (no ASKq, password not shared)");
        }
    }

    /// Each round's commit: apply the change that counts and is above the marker.
    fn apply_passwords(&mut self) {
        for d in self.honest() {
            if self.stolen.contains(&d) || self.reps[&d].wiped {
                continue;
            }
            let Some(c) = self.cur(d) else { continue };
            let Some((key, v)) = self.pending_pw(d, c) else {
                continue;
            };
            if Some(dev(&key.1)) == self.thief {
                self.note("insider: the thief's password change applied (ADR 0003 §13)");
            }
            let rep = self.reps.get_mut(&d).unwrap();
            rep.pw = v;
            rep.pw_src = PwSrc::Change(c, key);
            rep.pw_marker.insert(c, key);
            rep.no_askq = false;
        }
    }

    /// P11 (3f): at quiescence, every honest member sitting on a chain and listed in the change
    /// that counts there with the highest key holds that change's password, unless named limits
    /// apply. And a marker never goes down (checked by construction in `pending_pw`).
    fn check_p11(&mut self) {
        let honest = self.honest();
        for &d in &honest {
            if self.stolen.contains(&d) || self.reps[&d].wiped {
                continue;
            }
            let Some(c) = self.cur(d) else { continue };
            let ch = self.reps[&d].cut.chain(&cid(c)).unwrap();
            let reg = ch.reg();
            if !reg.active.contains(&id(d)) {
                continue;
            }
            let top = ch
                .records()
                .values()
                .filter(|r| matches!(r.body, QBody::PasswordChange { .. }) && reg.content_ok(r))
                .map(|r| ((r.hlc, r.author, r.seq), r.body.clone()))
                .max_by_key(|(k, _)| *k);
            let Some((tk, QBody::PasswordChange { deliveries })) = top else {
                continue;
            };
            let listed = deliveries.iter().any(|(x, _)| *x == id(d));
            let src = self.reps[&d].pw_src;
            let src_counts = match src {
                PwSrc::Change(o, k) if o == c => ch
                    .records()
                    .get(&(k.1, k.2))
                    .is_some_and(|r| reg.content_ok(r)),
                _ => true,
            };
            if src == PwSrc::Change(c, tk) {
                continue;
            }
            if !listed {
                self.note("P11: not listed in the latest change (joined or moved after it)");
            } else if src == PwSrc::Local {
                self.note("P11: old-Kit recovery keeps a password the chain doesn't share");
            } else if matches!(src, PwSrc::Change(o, _) if o != c) {
                self.note("P11: a mover keeps the password it brought from another chain");
            } else if !src_counts {
                // ADR 0003 §13 as on the old chain: an applied change is never undone. 3f open
                // question 3.
                self.note("P11: a change applied before its author's removal arrived (R2-like)");
            } else if self.thief_equiv {
                self.note("P11 split under thief equivocation (ADR 0003 trust limit)");
            } else {
                self.fail(format!(
                    "P11 password convergence: {d} on chain {c} has {src:?}, the change that counts is {tk:?}"
                ));
            }
        }
    }

    // ---------- the schedule ----------
    fn run(&mut self, s: &Step) {
        self.t += 1;
        match *s {
            Step::Honest { dev, act, arg } => {
                let h = self.honest();
                if h.is_empty() {
                    return;
                }
                let d = h[dev as usize % h.len()];
                self.honest_act(d, act, arg);
            }
            Step::Deliver { to, n, seed } => {
                let all: Vec<Dev> = self.reps.keys().copied().collect();
                let to = all[to as usize % all.len()];
                let total = self.old_all.len() + self.q_all.len() + self.inv_all.len();
                if total == 0 {
                    return;
                }
                let mut x = seed as u64 | 1;
                for _ in 0..(n % 12 + 1) {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let i = (x % total as u64) as usize;
                    if i < self.old_all.len() {
                        let r = self.old_all[i].clone();
                        self.take_old(to, r);
                    } else if i < self.old_all.len() + self.q_all.len() {
                        let (c, r) = self.q_all[i - self.old_all.len()].clone();
                        self.take_q(to, c, r);
                    } else {
                        let c = self.inv_all[i - self.old_all.len() - self.q_all.len()];
                        self.take_inv(to, c);
                    }
                }
            }
            Step::Forge {
                kind,
                author,
                target,
                to,
            } => self.forge(kind, author, target, to),
            Step::Thief { kind, arg, arg2 } => {
                if let Some(x) = self.thief {
                    self.thief_act(x, kind, arg, arg2);
                }
            }
        }
        self.check_step();
    }

    fn honest_act(&mut self, d: Dev, act: u8, arg: u8) {
        if self.stolen.contains(&d) || self.reps[&d].wiped {
            return;
        }
        let cur = self.cur(d);
        match (cur, act % 7) {
            (None, 0) => {
                self.write_old(d, OldOp::Item);
            }
            (None, 1) => {
                let act = old_active(self.n, &self.reps[&d].old);
                if !act.contains(&d) {
                    return;
                }
                let c: Vec<Dev> = act.into_iter().filter(|x| *x != d && *x < self.n).collect();
                if !c.is_empty() {
                    self.write_old(d, OldOp::Remove(c[arg as usize % c.len()]));
                }
            }
            (None, 2) => {
                let has_invite = !self.invites_of(d).is_empty();
                if !has_invite && old_active(self.n, &self.reps[&d].old).contains(&d) {
                    self.start_from_old(d);
                }
            }
            (_, 3) | (None, 4) => self.pw_entry(d),
            (Some(c), 0) => {
                if self.reg(d, c).active.contains(&id(d)) {
                    self.q_item(d, c);
                }
            }
            (Some(c), 1) => {
                let reg = self.reg(d, c);
                if !reg.active.contains(&id(d)) {
                    return;
                }
                let v: Vec<Dev> = reg.active.iter().map(dev).filter(|x| *x != d).collect();
                if !v.is_empty() {
                    let t = v[arg as usize % v.len()];
                    let cutoff = self.reps[&d].cut.vv(&cid(c), &id(t));
                    self.write_q(
                        d,
                        c,
                        QBody::Remove {
                            target: id(t),
                            cutoff,
                            origin: RemoveOrigin::Chain(cid(c)),
                            lost: false,
                        },
                    );
                }
            }
            (Some(_), 2) => self.maintain(d),
            (None, 5) => {
                let items: Vec<Uid> = old_items(&self.reps[&d].old).into_iter().collect();
                if !items.is_empty() && old_active(self.n, &self.reps[&d].old).contains(&d) {
                    self.write_old(d, OldOp::Purge(items[arg as usize % items.len()]));
                }
            }
            (None, 6) => {
                let act = old_active(self.n, &self.reps[&d].old);
                if !act.contains(&d) {
                    return;
                }
                let c: Vec<Dev> = act.into_iter().filter(|x| *x != d && *x < self.n).collect();
                if !c.is_empty() {
                    let t = c[arg as usize % c.len()];
                    self.write_old(d, OldOp::Remove(t));
                    self.write_old(d, OldOp::Wipe(t));
                    self.stolen.insert(t);
                    self.wipe_orders.push((d, t));
                }
            }
            (Some(c), 4) => {
                let reg = self.reg(d, c);
                if !reg.active.contains(&id(d)) {
                    return;
                }
                let v: Vec<Dev> = reg
                    .active
                    .iter()
                    .map(dev)
                    .filter(|x| *x != d && *x < self.n)
                    .collect();
                if v.is_empty() {
                    return;
                }
                let t = v[arg as usize % v.len()];
                let cutoff = self.reps[&d].cut.vv(&cid(c), &id(t));
                self.write_q(
                    d,
                    c,
                    QBody::Remove {
                        target: id(t),
                        cutoff,
                        origin: RemoveOrigin::Chain(cid(c)),
                        lost: false,
                    },
                );
                self.write_q(d, c, QBody::Wipe { target: id(t) });
                let enrolled = self.reps[&d]
                    .cut
                    .chain(&cid(c))
                    .unwrap()
                    .records()
                    .values()
                    .any(|r| r.author == id(t) && matches!(r.body, QBody::Enrol { .. }));
                if !enrolled {
                    self.write_old(d, OldOp::Remove(t));
                    self.write_old(d, OldOp::Wipe(t));
                }
                self.stolen.insert(t);
                self.wipe_orders.push((d, t));
            }
            (Some(c), 5) => {
                let items: Vec<Uid> = self.items(d, c).into_iter().collect();
                if self.reg(d, c).active.contains(&id(d)) && !items.is_empty() {
                    self.write_q(
                        d,
                        c,
                        QBody::ItemPurge {
                            item_id: item(items[arg as usize % items.len()]),
                        },
                    );
                }
            }
            (Some(c), 6) => match arg % 4 {
                2 => self.change_password(d, c),
                3 => self.recover(d, c),
                n => {
                    if self.reg(d, c).active.contains(&id(d)) {
                        // Phase 4b (S5): one in two Kits is a pre-Phase-4 one (no FPK), as a
                        // member on an old build (or a test caller) would write.
                        if n == 1 {
                            self.note("S5: a member writes a Kit without FPK");
                        }
                        self.write_q(
                            d,
                            c,
                            QBody::Kit {
                                rpk: k(d).dkpk,
                                fpk: (n == 0).then(fpk),
                            },
                        );
                    }
                }
            },
            (Some(_), _) => self.pw_entry(d),
            _ => {}
        }
    }

    /// ADR 0008 wipe execution: a counting q-chain wipe in any chain it opened; an old-chain wipe
    /// only until the device crosses (V4), both decided by the real code.
    fn run_wipes(&mut self) {
        for d in self.honest() {
            let rep = &self.reps[&d];
            if rep.wiped {
                continue;
            }
            let old_w: Vec<bool> = rep
                .old
                .values()
                .filter(|r| r.op == OldOp::Wipe(d))
                .map(|r| r.forged)
                .collect();
            let q_w = rep.cut.wiped_on_q();
            let by_old = rep.cut.honours_old_control() && !old_w.is_empty();
            if by_old || q_w {
                if !q_w && old_w.iter().all(|f| *f) {
                    if rep.cut.crossed() {
                        self.fail(format!(
                            "P6 forgery: crossed device {d} executed a forged old wipe"
                        ));
                    }
                    self.note("R1/R2 legacy: a forged old wipe executed before the device crossed");
                }
                self.reps.get_mut(&d).unwrap().wiped = true;
            }
        }
    }

    fn forge(&mut self, kind: u8, author: u8, target: u8, to: u8) {
        let authors: Vec<Dev> = (0..self.n).chain([F]).collect();
        let a = authors[author as usize % authors.len()];
        let tg = target % self.n;
        let reps: Vec<Dev> = self.reps.keys().copied().collect();
        let to = reps[to as usize % reps.len()];
        let op = match kind % 6 {
            0 => OldOp::Item,
            1 => OldOp::Remove(tg),
            2 => OldOp::Add(F),
            4 => OldOp::Rekey(tg),
            5 => OldOp::Wipe(tg),
            _ => {
                // A fake invite to a chain of the forger's: no wrap in it opens.
                let c = self.chains.len();
                let invited: BTreeSet<Dev> = (0..self.n).chain([F]).collect();
                let info = ChainInfo {
                    chain_id: cid(c),
                    author: id(a),
                    hlc: Hlc(u64::MAX),
                    invitees: BTreeMap::new(),
                    author_key: [0; 32],
                    author_dkpk: vec![],
                    embedded: vec![],
                    snapshot: QSnapshot {
                        nonce: [0; 32],
                        writes: vec![],
                        purged: vec![],
                    }
                    .reference(),
                };
                self.chains.push(Chain {
                    info,
                    snapshot: QSnapshot {
                        nonce: [0; 32],
                        writes: vec![],
                        purged: vec![],
                    },
                    author: a,
                    invited,
                    fake: true,
                    thief: false,
                    fresh: false,
                    sealed_bad: BTreeSet::new(),
                    emb: vec![],
                    snap_uids: BTreeSet::new(),
                    inv_pw: BTreeSet::new(),
                });
                self.by_id.insert(cid(c), c);
                self.inv_all.push(c);
                self.take_inv(to, c);
                return;
            }
        };
        let seq = self.old_seq(a) + (target as u32 % 3);
        let r = OldRec {
            author: a,
            seq,
            op,
            uid: self.fresh_uid(),
            forged: true,
            t: self.t,
        };
        self.old_all.push(r.clone());
        self.take_old(to, r);
    }

    fn thief_act(&mut self, x: Dev, kind: u8, arg: u8, arg2: u8) {
        let opened = self.opened(x);
        let pick = |v: &[usize], a: u8| {
            if v.is_empty() {
                None
            } else {
                Some(v[a as usize % v.len()])
            }
        };
        match kind % 10 {
            0 => {
                if arg.is_multiple_of(2) {
                    self.write_old(x, OldOp::Item);
                } else {
                    let t = arg2 % self.n;
                    if t != x {
                        self.write_old(x, OldOp::Remove(t));
                    }
                }
            }
            1 => {
                // Any invite list (always itself), an hlc up to the B-T7 cap or past it, a planted
                // snapshot edit.
                let mut invited: BTreeSet<Dev> =
                    (0..self.n).filter(|d| arg & (1 << d) != 0).collect();
                if arg2.is_multiple_of(3) {
                    invited = (0..self.n).collect();
                }
                let old = self.old_view(x);
                let mut table = BTreeMap::new();
                if arg2 % 4 == 3 {
                    // 3g (O2), F6: a phantom invitee under keys the thief chose, whether or not
                    // an honest device removed the thief.
                    table.insert(
                        id(PH),
                        InviteeKeys {
                            dpk: k(PH).dpk,
                            dkpk: k(PH).dkpk,
                        },
                    );
                    self.note(if self.removed_by_honest(x) {
                        "O2: thief genesis with a phantom invitee"
                    } else {
                        "F6: phantom invitee of a thief nobody removed"
                    });
                }
                let mut uns = BTreeSet::new();
                for i in invited.iter().filter(|i| **i != x) {
                    match self.reps[&x].cut.invite_keys(&old, &id(*i)) {
                        Some(kk) => {
                            table.insert(id(*i), kk);
                        }
                        None => {
                            uns.insert(id(*i));
                        }
                    }
                }
                let mut writes: Vec<CarryWrite> = self.reps[&x]
                    .old
                    .values()
                    .filter(|r| r.op == OldOp::Item)
                    .map(old_write)
                    .collect();
                let bad = self.fresh_uid();
                self.thief_uids.insert(bad);
                writes.push(CarryWrite {
                    item_id: item(bad),
                    field: 1,
                    hlc: Hlc::from_ms(BASE_MS + self.t as u64 * 8),
                    device: id(x),
                    value: SecretValue::new(Value::Int(bad as i128)),
                    old: false,
                });
                let now = self.now_ms();
                let ms = match arg2 % 4 {
                    0 => now + GENESIS_HLC_SLACK_MS + 1 + arg as u64,
                    2 => now + GENESIS_HLC_SLACK_MS - arg as u64,
                    _ => BASE_MS + self.t as u64 * 8,
                };
                let snap = QSnapshot {
                    nonce: [arg; 32],
                    writes,
                    purged: vec![],
                };
                self.start(x, table, uns, snap, vec![], Hlc::from_ms(ms), true, true);
            }
            2 => {
                self.open_invites(x, true);
                let o = self.opened(x);
                if let Some(c) = pick(&o, arg)
                    && self.cur(x) != Some(c)
                {
                    self.enrol(x, c);
                }
            }
            3 => {
                if let Some(c) = pick(&opened, arg) {
                    let t = arg2 % self.n;
                    if t != x {
                        self.write_q(
                            x,
                            c,
                            QBody::Remove {
                                target: id(t),
                                cutoff: (arg2 / 16) as u64 % 4,
                                origin: RemoveOrigin::Chain(cid(c)),
                                lost: false,
                            },
                        );
                    }
                }
            }
            4 => {
                if let Some(c) = pick(&opened, arg) {
                    let u = self.q_item(x, c);
                    self.thief_uids.insert(u);
                }
            }
            5 => {
                if let Some(c) = pick(&opened, arg) {
                    self.write_q(
                        x,
                        c,
                        QBody::Add {
                            device_id: id(ACC),
                            dpk: k(ACC).dpk,
                            keys: keys(ACC),
                            meta: vec![],
                        },
                    );
                }
            }
            6 => {
                if let Some(c) = pick(&opened, arg)
                    && self.reg(x, c).known.contains(&id(ACC))
                {
                    if arg2.is_multiple_of(2) {
                        let u = self.q_item(ACC, c);
                        self.thief_uids.insert(u);
                    } else {
                        let t = arg2 % self.n;
                        self.write_q(
                            ACC,
                            c,
                            QBody::Remove {
                                target: id(t),
                                cutoff: 0,
                                origin: RemoveOrigin::Chain(cid(c)),
                                lost: false,
                            },
                        );
                    }
                }
            }
            7 => {
                if let Some(c) = pick(&opened, arg) {
                    let seq = self.q_seq(c, x);
                    let t = arg2 % self.n;
                    let ua = self.fresh_uid();
                    let ub = self.fresh_uid();
                    let a = self.mk_q(
                        x,
                        c,
                        seq,
                        QBody::ItemPut {
                            item_id: item(ua),
                            writes: vec![(1, SecretValue::new(Value::Int(ua as i128)))],
                        },
                    );
                    let bb = if t != x {
                        QBody::Remove {
                            target: id(t),
                            cutoff: 0,
                            origin: RemoveOrigin::Chain(cid(c)),
                            lost: false,
                        }
                    } else {
                        QBody::ItemPut {
                            item_id: item(ub),
                            writes: vec![(1, SecretValue::new(Value::Int(ub as i128)))],
                        }
                    };
                    let b = self.mk_q(x, c, seq, bb);
                    self.thief_uids.insert(ua);
                    self.thief_uids.insert(ub);
                    self.thief_equiv = true;
                    self.q_all.push((c, a.clone()));
                    self.q_all.push((c, b.clone()));
                    let h = self.honest();
                    if !h.is_empty() {
                        self.take_q(h[arg2 as usize % h.len()], c, a);
                        self.take_q(h[(arg2 as usize + 1) % h.len()], c, b);
                    }
                }
            }
            9 => {
                if let Some(c) = pick(&opened, arg) {
                    if arg2.is_multiple_of(2) {
                        // Phase 4b (S5): the insider (with ASKq) tries the downgrade half the time.
                        let with_fpk = arg2.is_multiple_of(4);
                        if !with_fpk {
                            self.note("S5: the insider writes a Kit without FPK");
                        }
                        self.write_q(
                            x,
                            c,
                            QBody::Kit {
                                rpk: k(x).dkpk,
                                fpk: with_fpk.then(fpk),
                            },
                        );
                    } else {
                        // 3f: the insider sets a password it knows (ADR 0003 §13 limit).
                        self.change_password(x, c);
                    }
                }
            }
            _ => {
                // C8: a second enrolment under another ML-DSA key.
                if let Some(c) = pick(&opened, arg) {
                    self.write_q(x, c, QBody::Enrol { keys: k(100 + x).q });
                }
            }
        }
    }

    // ---------- properties ----------
    fn check_step(&mut self) {
        self.run_wipes();
        self.apply_passwords();
        self.check_p10();
        for d in self.honest() {
            // P4 no downgrade: once enrolled, always on a chain, never a fake one.
            if self.reps[&d].frozen_old.is_some() && self.cur(d).is_none() {
                self.fail(format!("P4 downgrade: {d} left every chain"));
            }
            for c in self.opened(d) {
                if self.chains[c].fake {
                    self.fail(format!("P6 forgery: {d} opened a forger's chain {c}"));
                }
            }
            // P12 FPK ratchet (ADR 0013 Phase 4b, S5): once this device saw a Kit with FPK
            // count on a chain, the Kit counting there never again lacks FPK.
            for c in self.opened(d) {
                let reg = self.reg(d, c);
                if reg.kit_fpk.is_some() {
                    self.fpk_seen.insert((d, c));
                } else if reg.kit.is_some() && self.fpk_seen.contains(&(d, c)) {
                    let dbg: Vec<String> = self.reps[&d]
                        .cut
                        .chain(&cid(c))
                        .map(|ch| {
                            ch.records()
                                .values()
                                .filter_map(|r| match &r.body {
                                    QBody::Kit { fpk, .. } => Some(format!(
                                        "kit by {} seq {} hlc {:?} fpk {} claims {} within {} cut {:?}",
                                        dev(&r.author),
                                        r.seq,
                                        r.hlc,
                                        fpk.is_some(),
                                        reg.claims(r),
                                        reg.within(&r.author, r.seq),
                                        reg.cut.get(&r.author)
                                    )),
                                    _ => None,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    self.fail(format!(
                        "P12 FPK ratchet: {d} counts a Kit without FPK on chain {c} after one with; Kits: {dbg:?}"
                    ));
                } else if reg.kit.is_none() && self.fpk_seen.contains(&(d, c)) {
                    self.note(
                        "S5: the FPK Kit is void (setter removed); the chain asks for a new one",
                    );
                }
            }
            let Some(c) = self.cur(d) else { continue };
            let reg = self.reg(d, c);
            if reg.known.contains(&id(F))
                && !reg.keyed.contains_key(&id(F))
                && self.chains[c].invited.contains(&F)
            {
                self.note("R1 legacy: a forged device was invited (it can never enrol)");
            }
            if reg.active.contains(&id(F)) || reg.claimed.contains_key(&id(F)) {
                self.fail(format!("P6 forgery: forger device on chain {c} at {d}"));
            }
            for x in self.reps[&d].seen_removed.clone() {
                if reg.active.contains(&id(x)) {
                    self.fail(format!(
                        "P2 permanence: {x} active again on chain {c} at {d}"
                    ));
                }
            }
            let cuts: Vec<Dev> = reg.cut.keys().map(dev).collect();
            self.reps.get_mut(&d).unwrap().seen_removed.extend(cuts);
        }
    }

    fn quiesce(&mut self) {
        for round in 0..60 {
            self.trace = round > 55 && std::env::var("CUT_TRACE").is_ok();
            let before = (self.old_all.len(), self.q_all.len(), self.chains.len());
            let olds = self.old_all.clone();
            let qs = self.q_all.clone();
            let reps: Vec<Dev> = self.reps.keys().copied().collect();
            for &to in &reps {
                for r in &olds {
                    self.take_old(to, r.clone());
                }
                for (c, r) in &qs {
                    self.take_q(to, *c, r.clone());
                }
                for c in self.inv_all.clone() {
                    self.take_inv(to, c);
                }
            }
            let snap: Vec<Option<usize>> = self.honest().iter().map(|d| self.cur(*d)).collect();
            for d in self.honest() {
                if self.chains.iter().any(|c| !c.fake) {
                    self.pw_entry(d);
                }
                self.maintain(d);
            }
            self.t += 1;
            self.check_step();
            let after = (self.old_all.len(), self.q_all.len(), self.chains.len());
            let snap2: Vec<Option<usize>> = self.honest().iter().map(|d| self.cur(*d)).collect();
            if before == after && snap == snap2 {
                self.check_end();
                return;
            }
        }
        self.fail("no quiescence in 60 rounds".into());
    }

    fn native_remove(&self, c: usize, r: &QRec) -> Option<Dev> {
        match &r.body {
            QBody::Remove {
                target,
                origin: RemoveOrigin::Chain(o),
                ..
            } if *o == cid(c) => Some(dev(target)),
            _ => None,
        }
    }
    /// P1 oracle (ADR 0013 "P1 convergence fix", the 3b note): `d` refuses the thief's main
    /// chain only through its list check (CU6), and every device the chain leaves out without
    /// an embedded removal, as `d` sees it, has a forged old removal that an honest device on
    /// `main` held when it crossed (R1 premise); the thief left it out without embedding it.
    fn thief_chain_split_by_forged_removal(&self, d: Dev, main: usize) -> bool {
        let ch = &self.chains[main];
        if !ch.thief || self.list_ok(d, main) {
            return false;
        }
        let rep = &self.reps[&d];
        let explained = rep
            .cut
            .chain(&cid(main))
            .map(|c| c.explained.clone())
            .unwrap_or_default();
        let uncovered: Vec<Dev> = Self::set(&rep.cut.candidates(&self.old_view(d)))
            .into_iter()
            .filter(|x| !ch.invited.contains(x) && !explained.contains(&id(*x)))
            .collect();
        let held_forged = |x: Dev| {
            self.honest().into_iter().any(|h| {
                self.cur(h) == Some(main)
                    && self.reps[&h]
                        .frozen_old
                        .as_ref()
                        .is_some_and(|f| f.values().any(|r| r.forged && r.op == OldOp::Remove(x)))
            })
        };
        !uncovered.is_empty() && uncovered.iter().all(|x| held_forged(*x))
    }

    fn removed_by_honest(&self, d: Dev) -> bool {
        self.q_all.iter().any(|(c, r)| {
            self.is_honest(dev(&r.author))
                && dev(&r.author) != d
                && self.native_remove(*c, r) == Some(d)
        }) || self
            .old_all
            .iter()
            .any(|r| !r.forged && self.is_honest(r.author) && r.op == OldOp::Remove(d))
    }
    fn removed_by_honest_author(&self, t: Dev, a: Dev) -> bool {
        self.old_all
            .iter()
            .any(|r| !r.forged && r.author == a && r.op == OldOp::Remove(t))
            || self.q_all.iter().any(|(_, r)| {
                r.author == id(a)
                    && matches!(&r.body, QBody::Remove { target, .. } if *target == id(t))
            })
    }
    fn lost_remover(&self, t: Dev) -> bool {
        let authors: Vec<Dev> = self
            .q_all
            .iter()
            .filter(|(c, r)| self.is_honest(dev(&r.author)) && self.native_remove(*c, r) == Some(t))
            .map(|(_, r)| dev(&r.author))
            .chain(
                self.old_all
                    .iter()
                    .filter(|r| !r.forged && self.is_honest(r.author) && r.op == OldOp::Remove(t))
                    .map(|r| r.author),
            )
            .collect();
        !authors.is_empty()
            && authors
                .iter()
                .all(|a| self.stolen.contains(a) || self.reps[a].wiped)
    }
    fn any_q_remove_of(&self, w: Dev) -> bool {
        self.q_all
            .iter()
            .any(|(_, r)| matches!(&r.body, QBody::Remove { target, .. } if *target == id(w)))
    }

    fn check_end(&mut self) {
        if self.chains.iter().all(|c| c.fake) {
            return;
        }
        self.check_p11();
        let honest = self.honest();
        for d in &honest {
            if !self.removed_by_honest(*d) && self.removed_anywhere(*d).contains(d) {
                self.note("insider: honest device removed by the thief");
            }
        }
        // P7 wipe liveness.
        for d in &honest {
            if self.stolen.contains(d) && !self.reps[d].wiped {
                let rep = &self.reps[d];
                // A q-chain wipe by a wiper that is itself removed wipes nothing (ADR 0008).
                let q_wipe = self.q_all.iter().any(|(_, r)| {
                    r.body == QBody::Wipe { target: id(*d) }
                        && !(self
                            .old_all
                            .iter()
                            .any(|o| !o.forged && o.op == OldOp::Remove(dev(&r.author)))
                            || self.any_q_remove_of(dev(&r.author)))
                });
                let shadowed = self
                    .old_all
                    .iter()
                    .filter(|r| !r.forged && r.op == OldOp::Wipe(*d))
                    .all(|r| rep.old.get(&(r.author, r.seq)).is_some_and(|h| h.forged));
                let wipers: Vec<Dev> = self
                    .wipe_orders
                    .iter()
                    .filter(|(_, t)| t == d)
                    .map(|(w, _)| *w)
                    .collect();
                let removed_by_any = |w: Dev| {
                    self.old_all
                        .iter()
                        .any(|r| !r.forged && r.op == OldOp::Remove(w))
                        || self.any_q_remove_of(w)
                };
                if wipers.iter().all(|w| {
                    !self.is_honest(*w)
                        || removed_by_any(*w)
                        || self.reps[w].wiped
                        || self.stolen.contains(w)
                }) {
                    self.note("wipe by a device itself removed or lost wipes nothing (ADR 0008 in-remove rule)");
                    continue;
                }
                let split = self.cur(*d).is_some_and(|c| {
                    wipers
                        .iter()
                        .all(|w| self.reps[w].cut.chain(&cid(c)).is_none())
                });
                if split && (self.thief.is_some() || self.old_all.iter().any(|r| r.forged)) {
                    self.note("R1 legacy / insider: wiper and lost device ended on chains that leave each other out");
                    continue;
                }
                // The two limits above, mixed (ADR 0013 "P1 convergence fix", found with it):
                // each wiper is either removed or lost, or never opened the lost device's chain.
                let mixed = wipers.iter().all(|w| {
                    !self.is_honest(*w)
                        || removed_by_any(*w)
                        || self.reps[w].wiped
                        || self.stolen.contains(w)
                        || self
                            .cur(*d)
                            .is_some_and(|c| self.reps[w].cut.chain(&cid(c)).is_none())
                });
                if mixed
                    && self.cur(*d).is_some()
                    && (self.thief.is_some() || self.old_all.iter().any(|r| r.forged))
                {
                    self.note("R1 legacy / insider: each wiper is removed or left out of the lost device's chain");
                    continue;
                }
                if self.thief_equiv {
                    self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                    continue;
                }
                if rep.cut.crossed() && !q_wipe {
                    self.note("R12' (wipe): old wipe by a device that never crossed, target already crossed");
                    continue;
                }
                if !rep.cut.crossed() && shadowed {
                    self.note("R1 legacy: old wipe hidden by a forgery at its slot");
                    continue;
                }
                let m = format!(
                    "P7 wipe: lost device {d} never executes its wipe (crossed {}, invites {:?})",
                    rep.cut.crossed(),
                    self.invites_of(*d)
                );
                self.fail(m);
                return;
            }
        }
        let gone = |w: &World, d: Dev| w.reps[&d].wiped || w.stolen.contains(&d);
        let s: Vec<Dev> = honest
            .iter()
            .copied()
            .filter(|d| {
                !gone(self, *d)
                    && !self.removed_by_honest(*d)
                    && !self.removed_anywhere(*d).contains(d)
                    && self
                        .cur(*d)
                        .is_some_and(|c| self.reg(*d, c).active.contains(&id(*d)))
            })
            .collect();
        // P1 convergence.
        if !s.is_empty() {
            let main = s
                .iter()
                .map(|d| {
                    (
                        self.order_key(*d, self.cur(*d).unwrap()),
                        self.cur(*d).unwrap(),
                    )
                })
                .max_by(|a, b| a.0.cmp(&b.0))
                .unwrap()
                .1;
            let on_main: Vec<Dev> = s
                .iter()
                .copied()
                .filter(|d| self.cur(*d) == Some(main))
                .collect();
            for &d in &s {
                if self.cur(d) == Some(main) {
                    continue;
                }
                let main_dev = on_main[0];
                if self.reg(main_dev, main).cut.contains_key(&id(d)) {
                    self.note("insider: honest device removed by the thief");
                    continue;
                }
                if self.chains[main].sealed_bad.contains(&d) {
                    self.note("R1 legacy: device can't open its invite (sealed to a forged DKPK), must re-pair");
                    continue;
                }
                if self.chains[main].invited.contains(&d) {
                    let ma = self.chains[main].author;
                    if self.reps[&d].cut.chain(&cid(main)).is_some()
                        && !self.list_ok(d, main)
                        && self
                            .old_all
                            .iter()
                            .any(|r| r.forged && r.op == OldOp::Add(F))
                    {
                        self.note("R1 legacy: a device forged before it crossed made it refuse the main chain (list check)");
                        continue;
                    }
                    if self.thief_chain_split_by_forged_removal(d, main) {
                        self.note("R1 legacy / insider: a forged old removal let devices accept a thief chain that leaves a device out; others refuse it (CU6)");
                        continue;
                    }
                    if self
                        .old_all
                        .iter()
                        .any(|r| r.forged && r.op == OldOp::Remove(ma))
                    {
                        self.note("R1 legacy: a forgery before it crossed made a device refuse the main chain");
                        continue;
                    }
                    if self.thief_equiv {
                        self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                        return;
                    }
                    let m = format!(
                        "P1 convergence: {d} invited to main chain {main} but on {:?}",
                        self.cur(d)
                    );
                    self.fail(m);
                    return;
                }
                if self.removed_by_honest(d) {
                    self.note("removed device left on an old chain");
                } else if self
                    .old_all
                    .iter()
                    .any(|r| r.forged && r.op == OldOp::Remove(d))
                {
                    self.note("R1 legacy: honest device left out by a forgery before the cutover");
                } else if self.thief.is_some() {
                    self.note("insider: honest device left out by the thief");
                } else if self.thief_equiv {
                    self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                    return;
                } else {
                    self.fail(format!(
                        "P1 convergence: {d} left out of main chain {main} for no reason"
                    ));
                    return;
                }
            }
            let r0 = self.reg(on_main[0], main);
            let i0 = self.items(on_main[0], main);
            for &d in &on_main[1..] {
                let r = self.reg(d, main);
                if r.active != r0.active || self.items(d, main) != i0 {
                    if self.thief_equiv {
                        self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                    } else {
                        self.fail(format!(
                            "P1 convergence on {main}: {} {:?} vs {d} {:?}",
                            on_main[0],
                            Self::set(&r0.active),
                            Self::set(&r.active)
                        ));
                    }
                    return;
                }
            }
        }
        // P5 liveness notes: honest devices left out.
        let forged_any = self.old_all.iter().any(|r| {
            r.forged && matches!(r.op, OldOp::Remove(_) | OldOp::Rekey(_) | OldOp::Wipe(_))
        });
        for &d in &honest {
            if !s.contains(&d) && !gone(self, d) && !self.removed_by_honest(d) {
                if forged_any {
                    self.note("R1 legacy: honest device left out by a forgery before the cutover");
                } else if self.thief.is_some() {
                    self.note("insider: honest device removed or left out by the thief");
                } else {
                    self.fail(format!(
                        "P5 liveness: honest {d} not active at the end, not removed by anyone"
                    ));
                }
            }
        }
        let main_dev = s.iter().copied().max_by(|a, b| {
            self.order_key(*a, self.cur(*a).unwrap())
                .cmp(&self.order_key(*b, self.cur(*b).unwrap()))
        });
        let Some(first) = main_dev else {
            if honest
                .iter()
                .any(|d| self.crossed(*d) && !self.removed_by_honest(*d))
                && self.thief.is_none()
                && !self.old_all.iter().any(|r| r.forged)
            {
                self.fail("P5 holder: no active honest device on any chain".into());
            }
            return;
        };
        let c = self.cur(first).unwrap();
        let reg = self.reg(first, c);
        let items = self.items(first, c);
        // P8 recovery: the final chain never seals to the Kit of a removed device.
        if let Some((kd, _)) = &reg.kit
            && reg.cut.contains_key(kd)
        {
            self.fail(format!(
                "P8 recovery: chain {c} still seals to the Kit of removed device {}",
                dev(kd)
            ));
            return;
        }
        // P9 purge permanence.
        if !self.thief_equiv {
            let mut purges: Vec<(Uid, Dev, bool)> = vec![];
            for (_, r) in &self.q_all {
                if let QBody::ItemPurge { item_id } = &r.body
                    && self.is_honest(dev(&r.author))
                {
                    purges.push((uid(item_id), dev(&r.author), false));
                }
            }
            for r in &self.old_all {
                if let OldOp::Purge(u) = r.op
                    && !r.forged
                    && self.is_honest(r.author)
                {
                    purges.push((u, r.author, true));
                }
            }
            let purged_here = self.reps[&first]
                .cut
                .chain(&cid(c))
                .unwrap()
                .content()
                .purged;
            for (u, a, old) in purges {
                if !items.contains(&u) {
                    continue;
                }
                let left_out = !self.chains[c].invited.contains(&a)
                    || !self.crossed(a)
                    || self.reps[&a].wiped
                    || self.stolen.contains(&a);
                if reg.cut.contains_key(&id(a)) || self.removed_by_honest(a) {
                    self.note(
                        "purge by a device removed on the final chain (void past its cutoff)",
                    );
                } else if old && left_out {
                    self.note("R12' (purge): old purge by a device that never crossed is lost");
                } else if left_out && (forged_any || self.thief.is_some()) {
                    self.note("R1 legacy / insider: purge lost with its author left out");
                } else if !purged_here.contains(&item(u))
                    && self.q_all.iter().any(|(x, r)| {
                        r.body == QBody::ItemPurge { item_id: item(u) }
                            && *x != c
                            && self.reps[&first].cut.chain(&cid(*x)).is_none()
                    })
                {
                    self.note("purge on a chain no final-chain member opened (relayed only by its author)");
                } else {
                    self.fail(format!(
                        "P9 purge: item {u} purged by honest {a} ({}) counts on final chain {c}",
                        if old { "old" } else { "q" }
                    ));
                    return;
                }
            }
        }
        // P5: the final chain is eligible (or a note says why not).
        let a = self.chains[c].author;
        let author_removed = self.removals(first).iter().any(|&(t, o, sits, cut)| {
            t == a && o != Seen::Taint && (o != Seen::Chain(cid(c)) || (sits == c && cut == 0))
        });
        if self.level(first, c) == 0 && !author_removed {
            self.note("R1 legacy: final chain's author tainted by an old removal (forged or real) held before a device crossed");
        } else if self.level(first, c) == 0 {
            let stuck_by_thief = self.thief.is_some_and(|x| {
                s.iter().all(|d| {
                    self.q_all.iter().any(|(_, r)| {
                        (r.author == id(x) || r.author == id(ACC))
                            && matches!(&r.body, QBody::Remove { target, .. } if *target == id(*d))
                    })
                })
            });
            if stuck_by_thief {
                self.note("insider DoS: the removed thief removed every honest re-cutter (O6)");
            } else {
                self.fail(format!(
                    "P5/P2: final chain {c} is not eligible (author removed) and nobody re-cut"
                ));
            }
        }
        // P2 permanence at the end.
        let mut honest_targets: Vec<(Dev, &'static str)> = vec![];
        for (x, r) in &self.q_all.clone() {
            if let Some(t) = self.native_remove(*x, r) {
                let a = dev(&r.author);
                if self.is_honest(a) && a != t {
                    if !self.chains[c].invited.contains(&a) && self.removed_by_honest(a) {
                        if reg.active.contains(&id(t)) {
                            self.note("R12'': q late removal by a device itself removed, left out of the final chain, is lost");
                        }
                        continue;
                    }
                    honest_targets.push((t, "q"));
                }
            }
        }
        for r in self.old_all.clone() {
            if let OldOp::Remove(t) = r.op
                && !r.forged
                && self.is_honest(r.author)
            {
                let left_out =
                    self.crossed(r.author) && !self.chains[c].invited.contains(&r.author);
                let forged_out = self
                    .old_all
                    .iter()
                    .any(|x| x.forged && x.op == OldOp::Remove(r.author));
                if left_out && self.removed_by_honest(r.author) {
                    if reg.active.contains(&id(t)) {
                        self.note("R12'': old late removal by a device itself removed before the final chain began is lost");
                    }
                } else if left_out && forged_out {
                    if reg.active.contains(&id(t)) {
                        self.note("R1 legacy: old removal lost because a forgery left its author out of the final chain");
                    }
                } else if self.crossed(r.author) {
                    honest_targets.push((t, "old"));
                } else if reg.active.contains(&id(t)) {
                    self.note("R12': old removal by a device that never crossed is lost");
                }
            }
        }
        for (t, kind) in honest_targets {
            let isolated = self.chains.iter().any(|ch| !ch.sealed_bad.is_empty())
                && self.chains[c]
                    .sealed_bad
                    .iter()
                    .any(|a| self.removed_by_honest_author(t, *a));
            if reg.active.contains(&id(t)) && isolated {
                self.note("R1 legacy: removal lost because its author's invite was sealed to a forged DKPK");
                continue;
            }
            if reg.active.contains(&id(t)) && self.lost_remover(t) {
                self.note("removal known only to a device later lost or wiped is lost");
                continue;
            }
            if reg.active.contains(&id(t)) {
                self.fail(format!("P2 permanence: {t} removed by an honest {kind} removal but active on final chain {c}"));
            }
        }
        // P3: only invitees hold the chain's key; no removed thief's add past its cutoff counts.
        let holders: Vec<Dev> = self
            .reps
            .iter()
            .filter(|(_, r)| r.cut.chain(&cid(c)).is_some())
            .map(|(d, _)| *d)
            .collect();
        for h in holders {
            if !self.chains[c].invited.contains(&h) {
                self.fail(format!("P3: {h} holds chain {c}'s key without an invite"));
            }
            if reg.cut.contains_key(&id(h)) {
                self.note("removed device holds the final chain's genesis key (device ops only; content is under rotated keys, P10)");
            }
        }
        if let Some(x) = self.thief
            && let Some(cut) = reg.cut.get(&id(x))
        {
            let recs: Vec<QRec> = self.reps[&first]
                .cut
                .chain(&cid(c))
                .unwrap()
                .records()
                .values()
                .cloned()
                .collect();
            let is_add = |r: &QRec| {
                r.author == id(x)
                    && matches!(&r.body, QBody::Add { device_id, .. } if *device_id == id(ACC))
            };
            for r in &recs {
                if is_add(r)
                    && r.seq > *cut
                    && reg.trusted.contains(&id(ACC))
                    && !recs.iter().any(|o| is_add(o) && o.seq <= *cut)
                {
                    self.fail(format!(
                        "P3: removed thief's add past its cutoff counts on {c}"
                    ));
                }
            }
        }
        // P6 forgery: a forged old edit counts only through a pre-crossing snapshot.
        let forged: BTreeSet<Uid> = self
            .old_all
            .iter()
            .filter(|r| r.forged && r.op == OldOp::Item)
            .map(|r| r.uid)
            .collect();
        for u in items.intersection(&forged) {
            let thief_vouched = self.chains.iter().any(|ch| ch.thief && ch.snap_uids.contains(u))
                || self.q_all.iter().any(|(_, r)| Some(dev(&r.author)) == self.thief && matches!(&r.body, QBody::Carry { writes } if writes.iter().any(|w| w.item_id == item(*u))));
            if thief_vouched {
                self.note("insider: the thief vouched for a forged edit (same as writing it)");
            } else if self
                .chains
                .iter()
                .any(|ch| ch.fresh && ch.snap_uids.contains(u))
            {
                self.note(
                    "R1 legacy: forged edit taken into a snapshot before its author's cutover",
                );
            } else {
                self.fail(format!(
                    "P6 forgery: forged old edit {u} counts on final chain {c}"
                ));
            }
        }
        // CU9: content of a thief removed with cutoff 0 doesn't count (except its own snapshot).
        if self.thief.and_then(|x| reg.cut.get(&id(x)).copied()) == Some(0) {
            for u in items.intersection(&self.thief_uids.clone()) {
                let in_own_snapshot = self.chains[c].snap_uids.contains(u);
                if self.old_all.iter().any(|r| r.uid == *u) {
                    self.note("old-chain edit by the thief, written before its old removal, kept by a snapshot");
                } else if !in_own_snapshot {
                    self.fail(format!(
                        "P2/P6: content {u} of the thief (cut 0) counts on final chain {c}"
                    ));
                }
            }
        }
    }
}

impl World {
    fn dump(&self) -> String {
        let mut s = String::new();
        for (i, c) in self.chains.iter().enumerate() {
            s += &format!(
                "chain {i}: author {} hlc {} invited {:?} fake {} thief {} fresh {} sealed_bad {:?}\n",
                c.author,
                c.info.hlc.ms() % 100_000,
                c.invited,
                c.fake,
                c.thief,
                c.fresh,
                c.sealed_bad
            );
        }
        for d in self.reps.keys() {
            let cur = self.cur(*d);
            let reg = cur.map(|c| self.reg(*d, c));
            s += &format!(
                "dev {d}: cur {cur:?} opened {:?} crossed {} wiped {} active {:?} cut {:?} items {:?}\n",
                self.opened(*d),
                self.crossed(*d),
                self.reps[d].wiped,
                reg.as_ref().map(|g| Self::set(&g.active)),
                reg.as_ref()
                    .map(|g| g.cut.iter().map(|(k, v)| (dev(k), *v)).collect::<Vec<_>>()),
                cur.map(|c| self.items(*d, c))
            );
        }
        for r in &self.old_all {
            if !matches!(r.op, OldOp::Item) {
                s += &format!(
                    "  old {:?} by {} seq {} forged {} t {}\n",
                    r.op, r.author, r.seq, r.forged, r.t
                );
            }
        }
        for (c, r) in &self.q_all {
            let b = match &r.body {
                QBody::Remove {
                    target,
                    cutoff,
                    origin,
                    ..
                } => format!(
                    "Remove {} cut {cutoff} origin {}",
                    dev(target),
                    match origin {
                        RemoveOrigin::Old => "old".to_string(),
                        RemoveOrigin::Chain(x) => format!("c{}", self.by_id[x]),
                    }
                ),
                QBody::Taint { target } => format!("Taint {}", dev(target)),
                QBody::PasswordChange { deliveries } => {
                    format!("PasswordChange {}", deliveries.len())
                }
                QBody::Wipe { target } => format!("Wipe {}", dev(target)),
                QBody::ItemPurge { item_id } => format!("Purge {}", uid(item_id)),
                QBody::ItemPut { item_id, .. } => format!("Item {}", uid(item_id)),
                QBody::Carry { writes } => format!(
                    "Carry {:?}",
                    writes.iter().map(|w| uid(&w.item_id)).collect::<Vec<_>>()
                ),
                QBody::Enrol { keys } => format!(
                    "Enrol {}",
                    if keys.fingerprint() == fp(dev(&r.author)) {
                        "k1"
                    } else {
                        "k2"
                    }
                ),
                QBody::Add { device_id, .. } => format!("Add {}", dev(device_id)),
                QBody::Kit { .. } => "Kit".into(),
                QBody::HistoryPurge { .. } => "HPurge".into(),
                QBody::Rotate {
                    epoch, excluded, ..
                } => format!(
                    "Rotate e{epoch} excl {:?}",
                    excluded.iter().map(dev).collect::<Vec<_>>()
                ),
                QBody::Grant {
                    device_id, keys, ..
                } => format!(
                    "Grant {} {:?}",
                    dev(device_id),
                    keys.iter().map(|k| k.0).collect::<Vec<_>>()
                ),
            };
            s += &format!(
                "  q c{c} by {} seq {} t {}: {b}\n",
                dev(&r.author),
                r.seq,
                (r.hlc.ms() - BASE_MS) / 8
            );
        }
        s
    }
}

// ---------- generator and runner ----------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn u8(&mut self) -> u8 {
        self.next() as u8
    }
}

#[derive(Clone, Debug)]
struct Case {
    n: u8,
    thief: bool,
    steps: Vec<Step>,
    /// F6b: the owner removes the phantom instead of refusing its chain (half the cases; taken
    /// from the length so the random stream is unchanged).
    remove_phantom: bool,
}

fn gen_case(rng: &mut Rng) -> Case {
    let n = 2 + (rng.next() % 4) as u8;
    let thief = rng.next().is_multiple_of(2);
    let len = 10 + (rng.next() % 50) as usize;
    let mut steps = vec![];
    for _ in 0..len {
        let w = rng.next() % 20;
        steps.push(if w < 8 {
            Step::Honest {
                dev: rng.u8(),
                act: rng.u8(),
                arg: rng.u8(),
            }
        } else if w < 14 {
            Step::Deliver {
                to: rng.u8(),
                n: rng.u8(),
                seed: rng.next() as u32,
            }
        } else if w < 17 {
            Step::Forge {
                kind: rng.u8(),
                author: rng.u8(),
                target: rng.u8(),
                to: rng.u8(),
            }
        } else {
            Step::Thief {
                kind: rng.u8(),
                arg: rng.u8(),
                arg2: rng.u8(),
            }
        });
    }
    Case {
        n,
        thief,
        steps,
        remove_phantom: len.is_multiple_of(2),
    }
}

fn run_case(c: &Case) -> World {
    let mut w = World::new(c.n, c.thief);
    w.remove_phantom = c.remove_phantom;
    for s in &c.steps {
        w.run(s);
        if w.fail.is_some() {
            return w;
        }
    }
    w.quiesce();
    w
}

fn minimise(mut c: Case) -> Case {
    loop {
        let mut shrunk = false;
        let mut i = 0;
        while i < c.steps.len() {
            let mut t = c.clone();
            t.steps.remove(i);
            if run_case(&t).fail.is_some() {
                c = t;
                shrunk = true;
            } else {
                i += 1;
            }
        }
        if !shrunk {
            return c;
        }
    }
}

#[derive(Default, Debug)]
struct Stats {
    cases: u64,
    any_chain: u64,
    concurrent_honest: u64,
    thief_chain: u64,
    recut: u64,
    forged: u64,
    moved: u64,
    notes: BTreeMap<&'static str, u64>,
}

fn tally(st: &mut Stats, w: &World) {
    st.cases += 1;
    let real: Vec<&Chain> = w.chains.iter().filter(|c| !c.fake).collect();
    if !real.is_empty() {
        st.any_chain += 1;
    }
    if real.iter().filter(|c| !c.thief && c.fresh).count() >= 2 {
        st.concurrent_honest += 1;
    }
    if real.iter().any(|c| c.thief) {
        st.thief_chain += 1;
    }
    if w.notes.contains_key("recut") {
        st.recut += 1;
    }
    if w.old_all.iter().any(|r| r.forged) {
        st.forged += 1;
    }
    if w.honest().iter().any(|d| w.opened(*d).len() >= 2) {
        st.moved += 1;
    }
    for (k, v) in &w.notes {
        if *k != "recut" && *v > 0 {
            *st.notes.entry(k).or_default() += 1;
        }
    }
}

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

fn run(cases: u64, seed: u64) -> Stats {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D));
    let mut st = Stats::default();
    for i in 0..cases {
        let c = gen_case(&mut rng);
        let w = run_case(&c);
        if let Some(f) = &w.fail {
            if std::env::var("CUT_NO_SHRINK").is_ok() {
                panic!("seed {seed} case {i} failed: {f}");
            }
            let m = minimise(c.clone());
            let wm = run_case(&m);
            panic!(
                "seed {seed} case {i} failed: {f}\nminimal ({} steps, n={} thief={}): {:?}\nminimal fails with: {:?}\n{}",
                m.steps.len(),
                m.n,
                m.thief,
                m.steps,
                wm.fail,
                wm.dump()
            );
        }
        tally(&mut st, &w);
    }
    println!("seed {seed}: {st:#?}");
    st
}

fn per_seed() -> u64 {
    env("CUT_CASES", 2_500)
}

#[test]
fn props_seed_1() {
    let st = run(per_seed(), 1);
    assert!(st.any_chain > st.cases / 2, "most cases reach a cutover");
    assert!(st.recut > 0 && st.moved > 0 && st.thief_chain > 0 && st.concurrent_honest > 0);
}

#[test]
fn props_seed_2() {
    run(per_seed(), 2);
}

#[test]
fn props_seed_3() {
    run(per_seed(), 3);
}

#[test]
fn props_seed_4() {
    run(per_seed(), 4);
}

/// The documented long run: `CUT_CASES=100000 CUT_SEED=n cargo test --release -p keylet-sync
/// --test cutover_props long -- --ignored --nocapture`.
#[test]
#[ignore]
fn long() {
    run(env("CUT_CASES", 100_000), env("CUT_SEED", 1));
}

/// P1 convergence fix (ADR 0013): the model's two shrunk counterexamples (seed 3 case 134,629,
/// seed 4 case 170,332) replayed through the real code. A forged old removal reaches some devices
/// before they cross; the thief's chain leaves that device out without embedding the removal;
/// devices that never saw the forgery refuse it (CU6). The accepted split must never be a P1
/// failure, and every other property still holds.
#[test]
fn p1_thief_chain_split_by_forged_removal() {
    let seed3 = Case {
        n: 4,
        thief: true,
        remove_phantom: false,
        steps: vec![
            Step::Forge {
                kind: 154,
                author: 239,
                target: 97,
                to: 32,
            },
            Step::Forge {
                kind: 151,
                author: 4,
                target: 109,
                to: 196,
            },
            Step::Honest {
                dev: 11,
                act: 133,
                arg: 78,
            },
            Step::Deliver {
                to: 234,
                n: 79,
                seed: 604_900_260,
            },
            Step::Honest {
                dev: 119,
                act: 107,
                arg: 19,
            },
            Step::Thief {
                kind: 151,
                arg: 253,
                arg2: 253,
            },
        ],
    };
    let seed4 = Case {
        n: 5,
        thief: true,
        remove_phantom: false,
        steps: vec![
            Step::Forge {
                kind: 19,
                author: 143,
                target: 17,
                to: 246,
            },
            Step::Forge {
                kind: 103,
                author: 100,
                target: 65,
                to: 123,
            },
            Step::Thief {
                kind: 51,
                arg: 134,
                arg2: 118,
            },
            Step::Honest {
                dev: 41,
                act: 121,
                arg: 40,
            },
            Step::Honest {
                dev: 106,
                act: 78,
                arg: 82,
            },
        ],
    };
    for (name, c) in [("seed 3", seed3), ("seed 4", seed4)] {
        let w = run_case(&c);
        assert_eq!(w.fail, None, "{name}:\n{}", w.dump());
        // The real code ends in the model's split: the device that never saw the forgery
        // stays on the other chain, and the oracle notes it as the accepted limit.
        assert!(
            w.notes
                .keys()
                .any(|k| k.contains("a forged old removal let devices accept a thief chain")),
            "{name}: {:?}",
            w.notes
        );
        let mut honest_only = c.clone();
        honest_only.thief = false;
        assert_eq!(
            run_case(&honest_only).fail,
            None,
            "{name} without the thief"
        );
    }
}

/// Found by the model's long run once the P1 cases above were noted (seed 3 case 153,595), with
/// the thief's genesis inside the B-T7 bound so the real code takes it: lost device 1 crossed
/// onto its own chain before 0 and 2 removed and wiped it; the thief removed wiper 2 (its relay
/// into chain 1 has cutoff 0, so its wipe there is void, ADR 0008) and a forgery left wiper 0
/// out of chain 1. Each limit alone is noted; mixed, they must be noted too.
#[test]
fn p7_wipers_removed_or_left_out() {
    let c = Case {
        n: 4,
        thief: true,
        remove_phantom: false,
        steps: vec![
            Step::Forge {
                kind: 247,
                author: 45,
                target: 128,
                to: 33,
            },
            Step::Thief {
                kind: 11,
                arg: 151,
                arg2: 1,
            },
            Step::Honest {
                dev: 88,
                act: 247,
                arg: 168,
            },
            Step::Thief {
                kind: 163,
                arg: 37,
                arg2: 110,
            },
            Step::Honest {
                dev: 212,
                act: 48,
                arg: 106,
            },
            Step::Honest {
                dev: 108,
                act: 104,
                arg: 180,
            },
        ],
    };
    let w = run_case(&c);
    assert_eq!(w.fail, None, "{}", w.dump());
    assert!(
        w.notes.contains_key(
            "R1 legacy / insider: each wiper is removed or left out of the lost device's chain"
        ),
        "{:?}",
        w.notes
    );
}

/// 3f, P11: device 1, removed on the old chain without knowing it, writes a q password change;
/// device 2 applies it before the removal reaches it. Once the removal counts the change no
/// longer counts, but device 2 keeps the password (ADR 0003 §13: an applied change is never
/// undone, as on the old chain). Shrunk from seed 1 case 2,168. It must be the named limit, not a
/// P11 failure; and every other property holds.
#[test]
fn p11_change_applied_before_its_authors_removal() {
    let c = Case {
        n: 4,
        thief: true,
        remove_phantom: false,
        steps: vec![
            Step::Honest {
                dev: 188,
                act: 135,
                arg: 239,
            },
            Step::Deliver {
                to: 79,
                n: 156,
                seed: 1_441_747_060,
            },
            Step::Deliver {
                to: 73,
                n: 87,
                seed: 2_322_983_526,
            },
            Step::Honest {
                dev: 21,
                act: 155,
                arg: 222,
            },
            Step::Honest {
                dev: 7,
                act: 4,
                arg: 118,
            },
            Step::Deliver {
                to: 245,
                n: 249,
                seed: 2_755_123_732,
            },
            Step::Thief {
                kind: 152,
                arg: 3,
                arg2: 183,
            },
            Step::Thief {
                kind: 129,
                arg: 172,
                arg2: 51,
            },
            Step::Honest {
                dev: 73,
                act: 216,
                arg: 83,
            },
        ],
    };
    let w = run_case(&c);
    assert_eq!(w.fail, None, "{}", w.dump());
    assert!(
        w.notes
            .contains_key("P11: a change applied before its author's removal arrived (R2-like)"),
        "{:?}",
        w.notes
    );
}
