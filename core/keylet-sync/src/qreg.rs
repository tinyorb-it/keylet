//! The q-registry (ADR 0013 clean cutover CU3, build step 3b): ADR 0003 §5 on a q-chain.
//!
//! An order-free function of the chain's genesis and every verified record of the chain:
//! - the genesis is the anchor and every invitee is an anchor member (CU3);
//! - an invitee's key comes from its own enrolment (the genesis author's from the genesis);
//!   two different enrolled keys mean no key (C8);
//! - knownness has no cutoffs (M15): adds by any device holding a key make their target known;
//! - removes count whoever wrote them and whenever (any device that claimed a key on the chain);
//!   everything else (adds for trust, content, purges, wipes) takes the strict cutoff;
//! - only 0x02/0x03 signatures exist on a q-chain (checked when records are verified);
//! - a `kit_set` counts only under its own setter and is void once the setter is removed, at any
//!   cutoff (V6);
//! - content keeps each write's original author: a q-chain write whose author is removed with
//!   cutoff 0 here is void, wherever it came from (CU9); a purge voids the item whatever record
//!   brought it in (V7).

use crate::SETTINGS_ITEM_ID;
use crate::hlc::Hlc;
use crate::qbody::{CarryWrite, KeyFp, QBody, QRec, QSnapshot};
use crate::qchain::{ChainId, QGenesis, SnapshotRef};
use crate::state::{Floors, HistoryPolicy, ItemState, Write};
use keylet_crypto::{DeviceId, ED25519_PK_LEN, ItemId};
use std::collections::{BTreeMap, BTreeSet};

/// A device's public keys as a chain's invitee table lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteeKeys {
    /// Ed25519 DPK.
    pub dpk: [u8; ED25519_PK_LEN],
    /// X-Wing DKPK.
    pub dkpk: Vec<u8>,
}

/// What the q-registry and chain choice read from a verified genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainInfo {
    /// `SHA-256(genesis body)`.
    pub chain_id: ChainId,
    /// The author.
    pub author: DeviceId,
    /// The genesis HLC (B-T7: at most now + 24 h when a device opens the chain).
    pub hlc: Hlc,
    /// The invitee table (V1).
    pub invitees: BTreeMap<DeviceId, InviteeKeys>,
    /// The author's ML-DSA key fingerprint (its enrolment is the genesis).
    pub author_key: KeyFp,
    /// The author's fresh DKPK.
    pub author_dkpk: Vec<u8>,
    /// Old-chain removal records the genesis embeds (CU6).
    pub embedded: Vec<Vec<u8>>,
    /// The author's snapshot.
    pub snapshot: SnapshotRef,
}

impl ChainInfo {
    /// From a verified genesis.
    pub fn from_genesis(g: &QGenesis) -> Self {
        let b = g.body();
        Self {
            chain_id: g.chain_id(),
            author: b.author,
            hlc: b.hlc,
            invitees: b
                .invitees
                .iter()
                .map(|i| {
                    (
                        i.device_id,
                        InviteeKeys {
                            dpk: i.dpk,
                            dkpk: i.dkpk.clone(),
                        },
                    )
                })
                .collect(),
            author_key: b.author_keys.fingerprint(),
            author_dkpk: b.author_keys.dkpk().to_vec(),
            embedded: b.removals.clone(),
            snapshot: b.snapshot,
        }
    }

    /// CU7 order: `(hlc, author, chain_id)`.
    pub fn order(&self) -> (Hlc, DeviceId, ChainId) {
        (self.hlc, self.author, self.chain_id)
    }

    /// True if `d` is in the invitee table.
    pub fn invited(&self, d: &DeviceId) -> bool {
        self.invitees.contains_key(d)
    }
}

/// Records of one chain, keep-first per `(author, seq)` slot.
pub type QRecords = BTreeMap<(DeviceId, u64), QRec>;

/// The replayed q-registry of one chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QReg {
    /// Invitees and every device added by a key holder (no cutoffs, M15).
    pub known: BTreeSet<DeviceId>,
    /// Devices whose records can count as removals: every key each claimed (enrolled or added).
    pub claimed: BTreeMap<DeviceId, BTreeSet<KeyFp>>,
    /// The one key each device signs content with (invitees: exactly one enrolled key, C8).
    pub keyed: BTreeMap<DeviceId, KeyFp>,
    /// Minimum cutoff over every counting remove.
    pub cut: BTreeMap<DeviceId, u64>,
    /// Invitees and devices added under the strict rule.
    pub trusted: BTreeSet<DeviceId>,
    /// Trusted, keyed, not removed.
    pub active: BTreeSet<DeviceId>,
    /// The chain's current Recovery Kit `(setter, RPK)` (V6).
    pub kit: Option<(DeviceId, Vec<u8>)>,
    /// The counting Kit's `FPK` (ADR 0013 Phase 4), `None` for a Kit made before Phase 4.
    pub kit_fpk: Option<Vec<u8>>,
}

impl QReg {
    /// Replays `recs` from the genesis `info`. Order-free.
    pub fn replay(info: &ChainInfo, recs: &QRecords) -> Self {
        let mut claimed: BTreeMap<DeviceId, BTreeSet<KeyFp>> = BTreeMap::new();
        let mut enr: BTreeMap<DeviceId, BTreeSet<KeyFp>> = BTreeMap::new();
        enr.entry(info.author).or_default().insert(info.author_key);
        for r in recs.values() {
            if let QBody::Enrol { keys } = &r.body
                && info.invited(&r.author)
                && keys.fingerprint() == r.key
            {
                enr.entry(r.author).or_default().insert(r.key);
            }
        }
        for (d, k) in &enr {
            claimed.insert(*d, k.clone());
        }
        let claims = |c: &BTreeMap<DeviceId, BTreeSet<KeyFp>>, r: &QRec| {
            c.get(&r.author).is_some_and(|k| k.contains(&r.key))
        };
        // Knownness: adds by any key holder, no cutoffs (M15). Each added device's key is the
        // one from its first add in canonical order (hlc, author, seq).
        let mut known: BTreeSet<DeviceId> = info.invitees.keys().copied().collect();
        let mut add_key: BTreeMap<DeviceId, ((Hlc, DeviceId, u64), KeyFp)> = BTreeMap::new();
        loop {
            let mut changed = false;
            for r in recs.values() {
                if let QBody::Add {
                    device_id, keys, ..
                } = &r.body
                    && claims(&claimed, r)
                    && !info.invited(device_id)
                {
                    let fp = keys.fingerprint();
                    let o = (r.hlc, r.author, r.seq);
                    let e = add_key.entry(*device_id).or_insert((o, fp));
                    if o < e.0 {
                        *e = (o, fp);
                    }
                    if known.insert(*device_id) {
                        changed = true;
                    }
                    claimed.entry(*device_id).or_default().insert(fp);
                }
            }
            if !changed {
                break;
            }
        }
        let mut cut: BTreeMap<DeviceId, u64> = BTreeMap::new();
        for r in recs.values() {
            if let QBody::Remove { target, cutoff, .. } = &r.body
                && claims(&claimed, r)
            {
                let e = cut.entry(*target).or_insert(*cutoff);
                *e = (*e).min(*cutoff);
            }
        }
        let mut keyed: BTreeMap<DeviceId, KeyFp> = BTreeMap::new();
        for d in &known {
            if info.invited(d) {
                if let Some(s) = enr.get(d)
                    && s.len() == 1
                {
                    keyed.insert(*d, *s.iter().next().expect("one"));
                }
            } else if let Some((_, k)) = add_key.get(d) {
                keyed.insert(*d, *k);
            }
        }
        let mut reg = Self {
            known,
            claimed,
            keyed,
            cut,
            trusted: info.invitees.keys().copied().collect(),
            active: BTreeSet::new(),
            kit: None,
            kit_fpk: None,
        };
        loop {
            let mut changed = false;
            for r in recs.values() {
                if let QBody::Add { device_id, .. } = &r.body
                    && reg.content_ok(r)
                    && reg.trusted.insert(*device_id)
                {
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        reg.active = reg
            .trusted
            .iter()
            .copied()
            .filter(|d| reg.keyed.contains_key(d) && !reg.cut.contains_key(d))
            .collect();
        // ADR 0013 Phase 4b (review S5), the FPK ratchet: once the chain holds a `kit_set` with
        // FPK under a claimed key (so it counted, or could have, somewhere), no `kit_set` without
        // FPK counts on it any more, later or earlier, so nobody turns the members back to suite
        // 0x01. A removal (any cutoff) doesn't undo it: the FPK Kit is void then and the chain
        // asks for a new Kit, it never falls back to one without FPK. Order-free; `claimed` only
        // grows. The cost is liveness only: a removed device's claimed key can void FPK-less
        // Kits, and every product build writes Kits with FPK anyway.
        let fpk_seen = recs
            .values()
            .any(|r| matches!(&r.body, QBody::Kit { fpk: Some(_), .. }) && reg.claims(r));
        let kit = recs
            .values()
            .filter_map(|r| match &r.body {
                QBody::Kit { rpk, fpk } if reg.claims(r) && !reg.cut.contains_key(&r.author) => {
                    if fpk.is_none() && fpk_seen {
                        return None;
                    }
                    Some((
                        (r.hlc, r.author, r.seq),
                        (r.author, rpk.clone(), fpk.clone()),
                    ))
                }
                _ => None,
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, k)| k);
        reg.kit_fpk = kit.as_ref().and_then(|k| k.2.clone());
        reg.kit = kit.map(|(d, rpk, _)| (d, rpk));
        reg
    }

    /// True if `seq` of `d` is within `d`'s cutoff (or `d` is not removed).
    pub fn within(&self, d: &DeviceId, seq: u64) -> bool {
        self.cut.get(d).is_none_or(|c| seq <= *c)
    }

    /// The record was signed under a key its author claimed on this chain (removals count from
    /// any such author, whenever: CU3).
    pub fn claims(&self, r: &QRec) -> bool {
        self.claimed
            .get(&r.author)
            .is_some_and(|k| k.contains(&r.key))
    }

    /// The strict rule: the author is trusted, signed under its one key, within its cutoff.
    pub fn content_ok(&self, r: &QRec) -> bool {
        self.trusted.contains(&r.author)
            && self.keyed.get(&r.author) == Some(&r.key)
            && self.within(&r.author, r.seq)
    }

    /// True if this record *counts* here (V7's relay dedupe reads this): removals and taints
    /// under [`Self::claims`]; everything else under [`Self::content_ok`].
    pub fn counts(&self, r: &QRec) -> bool {
        match r.body {
            QBody::Remove { .. } | QBody::Taint { .. } => self.claims(r),
            QBody::Enrol { .. } => self.claims(r),
            _ => self.content_ok(r),
        }
    }

    /// Devices a counting `device_wipe` targets.
    pub fn wipes(&self, recs: &QRecords) -> BTreeSet<DeviceId> {
        recs.values()
            .filter_map(|r| match r.body {
                QBody::Wipe { target } if self.content_ok(r) => Some(target),
                _ => None,
            })
            .collect()
    }

    /// The chain's content: the snapshot plus every counting item record, CU9 provenance and
    /// V7 purges applied.
    pub fn content(&self, snapshot: Option<&QSnapshot>, recs: &QRecords) -> QContent {
        let mut c = QContent::default();
        let add = |w: CarryWrite, c: &mut QContent| {
            c.writes.entry(w.key()).or_insert(w);
        };
        if let Some(s) = snapshot {
            for w in &s.writes {
                add(w.clone(), &mut c);
            }
            c.purged.extend(s.purged.iter().copied());
        }
        for r in recs.values() {
            if !self.content_ok(r) {
                continue;
            }
            match &r.body {
                QBody::ItemPut { item_id, writes } => {
                    for (f, v) in writes {
                        add(
                            CarryWrite {
                                item_id: *item_id,
                                field: *f,
                                hlc: r.hlc,
                                device: r.author,
                                value: v.clone(),
                                old: false,
                            },
                            &mut c,
                        );
                    }
                }
                QBody::Carry { writes } => {
                    for w in writes {
                        add(w.clone(), &mut c);
                    }
                }
                QBody::ItemPurge { item_id } => {
                    c.purged.insert(*item_id);
                }
                QBody::HistoryPurge { scope } => match scope {
                    crate::op::PurgeScope::All { floor } => c.floors.raise_all(*floor),
                    crate::op::PurgeScope::Items { floor, ids } => {
                        for i in ids {
                            c.floors.raise_item(*i, *floor);
                        }
                    }
                    crate::op::PurgeScope::Field { floor, item, field } => {
                        c.floors.raise_field(*item, *field, *floor);
                    }
                },
                _ => {}
            }
        }
        // CU9: a q-chain write by a device removed here with cutoff 0 is void, whatever carried
        // it (a re-cut snapshot or a carry can't launder it). Old-chain writes keep old cuts.
        c.writes
            .retain(|_, w| w.old || self.cut.get(&w.device) != Some(&0));
        c
    }
}

/// A chain's content as write sets (what a snapshot or a re-cut copies).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QContent {
    /// Every counting write, by `(item, field, hlc, device)`.
    pub writes: BTreeMap<(ItemId, u64, Hlc, DeviceId), CarryWrite>,
    /// Purged items (tombstones).
    pub purged: BTreeSet<ItemId>,
    /// History floors (ADR 0010).
    pub floors: Floors,
}

impl QContent {
    /// Items with at least one write and not purged.
    pub fn live_items(&self) -> BTreeSet<ItemId> {
        self.writes
            .keys()
            .map(|k| k.0)
            .filter(|i| !self.purged.contains(i))
            .collect()
    }

    /// The chain's history policy (ADR 0010 B and C): the "Save account history" timeline of
    /// the settings item, as the old engine reads it, plus the purge floors.
    pub fn history_policy(&self) -> HistoryPolicy {
        let mut settings = ItemState::new(SETTINGS_ITEM_ID);
        for w in self
            .writes
            .values()
            .filter(|w| w.item_id == SETTINGS_ITEM_ID)
        {
            settings.put(w.field, Write::new(w.hlc, w.device, w.value.get().clone()));
        }
        let settings = (!self.purged.contains(&SETTINGS_ITEM_ID)).then_some(&settings);
        HistoryPolicy::from_settings(settings).with_floors(self.floors.clone())
    }

    /// The item states (registers with history, the history policy and floors applied, as the
    /// old engine's rebuild: ADR 0013 build note 3e-4).
    pub fn items(&self) -> BTreeMap<ItemId, ItemState> {
        let policy = self.history_policy();
        let mut out: BTreeMap<ItemId, ItemState> = BTreeMap::new();
        for w in self.writes.values() {
            out.entry(w.item_id)
                .or_insert_with(|| ItemState::new(w.item_id))
                .put_with(
                    w.field,
                    Write::new(w.hlc, w.device, w.value.get().clone()),
                    &policy,
                );
        }
        for i in &self.purged {
            out.entry(*i).or_insert_with(|| ItemState::new(*i)).purge();
        }
        for s in out.values_mut() {
            s.normalize(&policy);
        }
        out
    }

    /// As a snapshot object with `nonce` (a re-cut's, CU7).
    pub fn to_snapshot(&self, nonce: [u8; 32]) -> QSnapshot {
        QSnapshot {
            nonce,
            writes: self.writes.values().cloned().collect(),
            purged: self.purged.iter().copied().collect(),
        }
    }
}
