//! The sync engine (ADR 0003 §2-§6): local ops, gossip receipt, registry rebuilds and
//! compaction. A removed device is outside causal stability, so after compaction it may stop
//! converging; that is intended: peers refuse it and VK rotation cuts it off (ADR 0003 §6).
//! All time is passed in as `now_ms`; nothing reads the system clock.

use crate::{
    Error,
    hlc::{Clock, Hlc},
    op::{DeviceRecord, Op, OpBody, OpenedRecord, open_record, seal_record, split_record},
    persist::{Delta, Restore, SyncState},
    registry::Registry,
    state::{ItemState, SecretValue, Write},
    vv::VersionVector,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tuck_cbor::Value;
use tuck_crypto::{DeviceId, DeviceKeys, ED25519_PK_LEN, ItemId, Olk, VaultId};
use zeroize::Zeroize;

/// Most unverified records kept waiting for a gap or an unknown device.
pub const MAX_PENDING: usize = 16_384;

/// Why a device is flagged for the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceFlags {
    /// It signed two different records for one `(device, seq)`.
    pub equivocation: bool,
    /// It sent an HLC more than 24 h ahead of local time.
    pub clock_drift: bool,
}

/// Outcome of one [`Engine::receive`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveReport {
    /// Records verified and added to the log.
    pub accepted: usize,
    /// Records we already had (or that compaction already folded).
    pub duplicates: usize,
    /// Garbage, bad signatures, wrong keys, overflow of the pending queue.
    pub invalid: usize,
    /// Records now waiting for a gap or an unknown device.
    pub pending: usize,
    /// Devices newly flagged for equivocation.
    pub equivocations: Vec<DeviceId>,
    /// Devices newly flagged for clock drift.
    pub clock_drift: Vec<DeviceId>,
    /// A device op changed the registry.
    pub registry_changed: bool,
    /// Item state was rebuilt from base and valid ops (a retraction or reinstatement).
    pub items_rebuilt: bool,
}

/// What a sponsor hands a joining device.
#[derive(Clone, Debug)]
pub struct Export {
    /// The sponsor's version vector (covers the base and every record).
    pub base_vv: VersionVector,
    /// The compacted base items.
    pub base_items: Vec<ItemState>,
    /// Every record the sponsor holds, pending ones included.
    pub records: Vec<Vec<u8>>,
}

struct Held {
    record: Vec<u8>,
    /// `None` for a verified record whose op does not decode: counted, forwarded, no effect.
    op: Option<Op>,
    dpk: [u8; ED25519_PK_LEN],
    /// Item ops only: counts under the current registry.
    effective: bool,
}

#[allow(clippy::large_enum_variant)] // transient, never stored
impl Held {
    fn is_item_op(&self) -> bool {
        self.op.as_ref().is_some_and(|o| o.body.is_item_op())
    }
}

enum Step {
    Accepted,
    Done,
    Wait(OpenedRecord),
}

/// One device's view of one vault.
pub struct Engine {
    vault_id: VaultId,
    epoch: u32,
    id: DeviceId,
    keys: DeviceKeys,
    olk: Olk,
    genesis_id: DeviceId,
    genesis_dpk: [u8; ED25519_PK_LEN],
    clock: Clock,
    vv: VersionVector,
    registry: Registry,
    log: BTreeMap<(DeviceId, u64), Held>,
    pending: Vec<OpenedRecord>,
    base: BTreeMap<ItemId, ItemState>,
    items: BTreeMap<ItemId, ItemState>,
    acks: BTreeMap<DeviceId, VersionVector>,
    flags: BTreeMap<DeviceId, DeviceFlags>,
    /// Log keys the store already holds.
    saved_log: BTreeSet<(DeviceId, u64)>,
    /// SHA-256 of every pending record the store already holds.
    saved_pending: BTreeSet<[u8; 32]>,
    /// Base items changed since they were last persisted.
    dirty_base: BTreeSet<ItemId>,
}

fn record_hash(record: &[u8]) -> [u8; 32] {
    Sha256::digest(record).into()
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("id", &self.id)
            .field("vv", &self.vv)
            .finish_non_exhaustive()
    }
}

fn apply_op(items: &mut BTreeMap<ItemId, ItemState>, op: &Op) {
    match &op.body {
        OpBody::ItemPut { item_id, writes } => {
            let st = items
                .entry(*item_id)
                .or_insert_with(|| ItemState::new(*item_id));
            for (f, v) in writes {
                st.put(*f, Write::new(op.hlc, op.device_id, v.get().clone()));
            }
        }
        OpBody::ItemPurge { item_id } => items
            .entry(*item_id)
            .or_insert_with(|| ItemState::new(*item_id))
            .purge(),
        _ => {}
    }
}

impl Engine {
    fn blank(
        vault_id: VaultId,
        id: DeviceId,
        genesis: (DeviceId, [u8; ED25519_PK_LEN]),
        keys: DeviceKeys,
        olk: Olk,
        epoch: u32,
    ) -> Self {
        Self {
            vault_id,
            epoch,
            id,
            keys,
            olk,
            genesis_id: genesis.0,
            genesis_dpk: genesis.1,
            clock: Clock::new(),
            vv: VersionVector::new(),
            registry: Registry::replay(genesis.0, genesis.1, &[]),
            log: BTreeMap::new(),
            pending: Vec::new(),
            base: BTreeMap::new(),
            items: BTreeMap::new(),
            acks: BTreeMap::new(),
            flags: BTreeMap::new(),
            saved_log: BTreeSet::new(),
            saved_pending: BTreeSet::new(),
            dirty_base: BTreeSet::new(),
        }
    }

    /// Creates a vault with a random device id. This device is the genesis; `device_add(self)`
    /// is seq 1.
    pub fn create_vault(
        vault_id: VaultId,
        keys: DeviceKeys,
        olk: Olk,
        epoch: u32,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let id = tuck_crypto::random_bytes::<16>()?;
        Self::create_vault_with_id(vault_id, id, keys, olk, epoch, now_ms)
    }

    /// Like [`Engine::create_vault`] with a caller-chosen device id (tests need determinism).
    pub fn create_vault_with_id(
        vault_id: VaultId,
        device_id: DeviceId,
        keys: DeviceKeys,
        olk: Olk,
        epoch: u32,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let dpk = keys.dpk();
        let mut e = Self::blank(vault_id, device_id, (device_id, dpk), keys, olk, epoch);
        let record = DeviceRecord {
            device_id,
            dpk,
            dkpk: e.keys.dkpk().as_bytes().to_vec(),
            npk: e.keys.npk(),
            kdf: Value::Map(vec![]),
            meta: Vec::new(),
        };
        e.author(OpBody::DeviceAdd(record), now_ms)?;
        Ok(e)
    }

    /// Joins from a sponsor's export. The joiner's own `device_add` (made by the sponsor with
    /// [`Engine::add_device`]) must be in it; the device id is found by matching our DPK.
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        vault_id: VaultId,
        genesis_id: DeviceId,
        genesis_dpk: [u8; ED25519_PK_LEN],
        keys: DeviceKeys,
        olk: Olk,
        epoch: u32,
        export: &Export,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let mut e = Self::blank(
            vault_id,
            [0; 16],
            (genesis_id, genesis_dpk),
            keys,
            olk,
            epoch,
        );
        e.vv = export.base_vv.clone();
        for it in &export.base_items {
            for (_, reg) in it.fields() {
                for w in reg.writes() {
                    e.clock.observe(w.hlc, now_ms);
                }
            }
            e.base.insert(*it.item_id(), it.clone());
        }
        e.items = e.base.clone();
        e.dirty_base = e.base.keys().copied().collect();
        e.receive_inner(&export.records, now_ms, true);
        let mine = e.keys.dpk();
        let id = e
            .registry
            .known()
            .find(|(_, en)| en.dpk == Some(mine) && en.cutoff.is_none() && en.record.is_some())
            .map(|(id, _)| *id)
            .ok_or(Error::NotAdded)?;
        e.id = id;
        Ok(e)
    }

    /// Rebuilds an engine from what a store persisted (ADR 0003 §10). Every stored record is
    /// re-opened and its signature re-verified as in [`Engine::join`]. Fails with
    /// [`Error::Malformed`] if the stored data is inconsistent: a duplicate base item, a
    /// record that fails verification, a log record that does not end up in the log byte for
    /// byte, or a pending record at or below the version vector.
    pub fn restore(r: Restore, keys: DeviceKeys, olk: Olk, now_ms: u64) -> Result<Self, Error> {
        let mut e = Self::blank(
            r.vault_id,
            r.device_id,
            (r.genesis_id, r.genesis_dpk),
            keys,
            olk,
            r.epoch,
        );
        e.vv = r.state.vv;
        e.clock = Clock::resume(r.state.clock);
        e.acks = r.state.acks;
        e.flags = r.state.flags;
        for it in r.base {
            if e.base.insert(*it.item_id(), it).is_some() {
                return Err(Error::Malformed("base"));
            }
        }
        e.items = e.base.clone();
        let mut stored_log = BTreeSet::new();
        let mut expected = Vec::with_capacity(r.log.len());
        for rec in &r.log {
            let (d, s, _) = split_record(rec).map_err(|_| Error::Malformed("stored record"))?;
            stored_log.insert((d, s));
            expected.push(((d, s), rec));
        }
        let mut all = r.log.clone();
        all.extend(r.pending.iter().cloned());
        let rep = e.receive_inner(&all, now_ms, true);
        // Re-absorbing remote HLCs above used a different `now` than when they first arrived;
        // the stored clock is the truth.
        e.clock = Clock::resume(r.state.clock);
        if rep.invalid > 0 {
            return Err(Error::Malformed("stored record"));
        }
        for (k, rec) in expected {
            if e.log.get(&k).is_none_or(|h| h.record != *rec) {
                return Err(Error::Malformed("stored record"));
            }
        }
        if e.pending.iter().any(|p| p.seq <= e.vv.get(&p.device_id)) {
            return Err(Error::Malformed("stored record"));
        }
        e.saved_log = stored_log;
        e.saved_pending = r.pending.iter().map(|p| record_hash(p)).collect();
        Ok(e)
    }

    /// This device's id.
    pub fn device_id(&self) -> &DeviceId {
        &self.id
    }

    /// The vault id.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// Our public device record (what a sponsor would pass to [`Engine::add_device`]).
    pub fn own_record(&self, kdf: Value, meta: Vec<u8>) -> DeviceRecord {
        DeviceRecord {
            device_id: self.id,
            dpk: self.keys.dpk(),
            dkpk: self.keys.dkpk().as_bytes().to_vec(),
            npk: self.keys.npk(),
            kdf,
            meta,
        }
    }

    // ---- local ops -------------------------------------------------------------------

    pub(crate) fn require_active(&self) -> Result<(), Error> {
        if !self.registry.is_active(&self.id) {
            Err(Error::NotActive)
        } else if self.registry.dpk(&self.id) != Some(self.keys.dpk()) {
            Err(Error::KeyMismatch)
        } else {
            Ok(())
        }
    }

    /// The log key, for sealing exports.
    pub(crate) fn olk(&self) -> &Olk {
        &self.olk
    }

    /// Signs with this device's DSK.
    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.keys.sign(msg)
    }

    /// True if this device is active and its keys match its registered key, so local edits
    /// can be authored.
    pub fn can_author(&self) -> bool {
        self.require_active().is_ok()
    }

    /// Signs, seals, logs and applies a local op; returns its record.
    fn author(&mut self, body: OpBody, now_ms: u64) -> Result<Vec<u8>, Error> {
        let seq = self
            .vv
            .get(&self.id)
            .checked_add(1)
            .ok_or(Error::SeqOverflow)?;
        let mut hlc = self.clock.tick(now_ms);
        if body.is_device_op() {
            // Registry replay orders device ops by HLC, but absorption of remote clocks is
            // capped, so a device op must sort after every device op we hold. Only device ops
            // get the bump; the clock (and so item HLCs) is untouched.
            let top = self
                .log
                .values()
                .filter_map(|h| h.op.as_ref())
                .filter(|o| o.body.is_device_op())
                .map(|o| o.hlc)
                .max();
            if let Some(top) = top {
                hlc = hlc.max(Hlc(top.0.saturating_add(1)));
            }
        }
        let op = Op {
            vault_id: self.vault_id,
            epoch: self.epoch,
            device_id: self.id,
            seq,
            hlc,
            body,
        };
        let record = seal_record(&self.olk, &self.keys, &op)?;
        let opened = OpenedRecord {
            record: record.clone(),
            device_id: self.id,
            seq,
            op_bytes: op.encode(),
            sig: [0; 64],
        };
        let mut rep = ReceiveReport::default();
        self.accept(opened, Some(op), self.keys.dpk(), 0, false, &mut rep);
        Ok(record)
    }

    /// Writes fields of an item (`Null` clears). Returns the new record.
    pub fn put(
        &mut self,
        item_id: ItemId,
        writes: Vec<(u64, Value)>,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        if writes.is_empty() {
            return Err(Error::Malformed("empty item_put"));
        }
        let mut writes = writes;
        writes.sort_by_key(|(f, _)| *f);
        if writes.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Malformed("duplicate field"));
        }
        for (_, v) in &writes {
            // Peers must be able to decode what we send.
            if tuck_cbor::decode(&tuck_cbor::encode(v)).as_ref() != Ok(v) {
                return Err(Error::Malformed("value"));
            }
        }
        let writes = writes
            .into_iter()
            .map(|(f, v)| (f, SecretValue::new(v)))
            .collect();
        self.author(OpBody::ItemPut { item_id, writes }, now_ms)
    }

    /// Purges an item everywhere.
    pub fn purge(&mut self, item_id: ItemId, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.author(OpBody::ItemPurge { item_id }, now_ms)
    }

    /// Adds a device (the sponsor side of pairing).
    pub fn add_device(&mut self, record: DeviceRecord, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        record.validate()?;
        if self.registry.get(&record.device_id).is_some() {
            return Err(Error::AlreadyKnown);
        }
        self.author(OpBody::DeviceAdd(record), now_ms)
    }

    /// Removes (or marks lost) an active device, accepting its ops up to our version-vector
    /// entry for it.
    pub fn remove_device(
        &mut self,
        id: DeviceId,
        lost: bool,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        if !self.registry.is_active(&id) {
            return Err(Error::UnknownDevice);
        }
        let cutoff = self.vv.get(&id);
        self.author(
            OpBody::DeviceRemove {
                device_id: id,
                cutoff,
                lost,
            },
            now_ms,
        )
    }

    // ---- receipt ---------------------------------------------------------------------

    /// Processes records from a peer. Never panics on bad input; bad records are counted.
    pub fn receive(&mut self, records: &[Vec<u8>], now_ms: u64) -> ReceiveReport {
        self.receive_inner(records, now_ms, false)
    }

    fn receive_inner(
        &mut self,
        records: &[Vec<u8>],
        now_ms: u64,
        bootstrap: bool,
    ) -> ReceiveReport {
        let mut rep = ReceiveReport::default();
        let mut work = std::mem::take(&mut self.pending);
        for r in records {
            match open_record(&self.olk, &self.vault_id, self.epoch, r) {
                Ok(o) => work.push(o),
                Err(_) => rep.invalid += 1,
            }
        }
        loop {
            work.sort_by_key(|c| (c.device_id, c.seq));
            let mut next = Vec::new();
            let mut progress = false;
            for c in work {
                match self.step(c, now_ms, bootstrap, &mut rep) {
                    Step::Accepted => progress = true,
                    Step::Done => {}
                    Step::Wait(c) => next.push(c),
                }
            }
            work = next;
            if !progress {
                break;
            }
        }
        work.sort_by(|a, b| a.record.cmp(&b.record));
        let before = work.len();
        work.dedup_by(|a, b| a.record == b.record);
        rep.duplicates += before - work.len();
        if work.len() > MAX_PENDING {
            rep.invalid += work.len() - MAX_PENDING;
            work.truncate(MAX_PENDING);
        }
        rep.pending = work.len();
        self.pending = work;
        rep
    }

    fn step(
        &mut self,
        c: OpenedRecord,
        now_ms: u64,
        bootstrap: bool,
        rep: &mut ReceiveReport,
    ) -> Step {
        let (d, s) = (c.device_id, c.seq);
        let cur = self.vv.get(&d);
        if s <= cur {
            if let Some(h) = self.log.get(&(d, s)) {
                if h.record == c.record {
                    rep.duplicates += 1;
                } else if c.verify(&h.dpk) {
                    let f = self.flags.entry(d).or_default();
                    if !f.equivocation {
                        f.equivocation = true;
                        rep.equivocations.push(d);
                    }
                } else {
                    rep.invalid += 1;
                }
                return Step::Done;
            }
            if !bootstrap {
                rep.duplicates += 1; // folded into the base by compaction
                return Step::Done;
            }
            // A sponsor's retained record below its VV: verify against the registry.
            let Some(dpk) = self.registry.dpk(&d) else {
                return Step::Wait(c);
            };
            if !c.verify(&dpk) {
                rep.invalid += 1;
                return Step::Done;
            }
            let op = c.decode_op(&self.vault_id, self.epoch).ok();
            self.accept(c, op, dpk, now_ms, true, rep);
            return Step::Accepted;
        }
        let Some(dpk) = self.registry.dpk(&d) else {
            return Step::Wait(c);
        };
        if s != cur.saturating_add(1) {
            return Step::Wait(c);
        }
        if !c.verify(&dpk) {
            rep.invalid += 1;
            return Step::Done;
        }
        let op = c.decode_op(&self.vault_id, self.epoch).ok();
        self.accept(c, op, dpk, now_ms, false, rep);
        Step::Accepted
    }

    /// Adds a verified record. `late` = below our VV (bootstrap), so the VV is untouched.
    fn accept(
        &mut self,
        c: OpenedRecord,
        op: Option<Op>,
        dpk: [u8; ED25519_PK_LEN],
        now_ms: u64,
        late: bool,
        rep: &mut ReceiveReport,
    ) {
        let (d, s) = (c.device_id, c.seq);
        let record = c.record;
        if let Some(op) = &op
            && d != self.id
        {
            self.clock.observe(op.hlc, now_ms);
            if op.hlc.is_too_far_ahead(now_ms) {
                let f = self.flags.entry(d).or_default();
                if !f.clock_drift {
                    f.clock_drift = true;
                    rep.clock_drift.push(d);
                }
            }
        }
        rep.accepted += 1;
        let is_device = op.as_ref().is_some_and(|o| o.body.is_device_op());
        let is_item = op.as_ref().is_some_and(|o| o.body.is_item_op());
        let effective = is_item && self.registry.accepts(&d, &dpk, s);
        if effective && let Some(op) = &op {
            apply_op(&mut self.items, op);
        }
        self.log.insert(
            (d, s),
            Held {
                record,
                op,
                dpk,
                effective,
            },
        );
        if !late {
            self.vv.set(d, s);
        }
        if is_device {
            self.refresh_registry(rep);
        }
    }

    fn refresh_registry(&mut self, rep: &mut ReceiveReport) {
        let ops: Vec<(&Op, &[u8; ED25519_PK_LEN])> = self
            .log
            .values()
            .filter_map(|h| h.op.as_ref().map(|o| (o, &h.dpk)))
            .filter(|(o, _)| o.body.is_device_op())
            .collect();
        let new = Registry::replay(self.genesis_id, self.genesis_dpk, &ops);
        if new == self.registry {
            return;
        }
        self.registry = new;
        rep.registry_changed = true;
        let stale = self.log.iter().any(|(k, h)| {
            h.is_item_op() && self.registry.accepts(&k.0, &h.dpk, k.1) != h.effective
        });
        if stale {
            self.rebuild_items();
            rep.items_rebuilt = true;
        }
    }

    /// Items = base ⊔ every valid op still in the log.
    fn rebuild_items(&mut self) {
        let mut items = self.base.clone();
        for (k, h) in &mut self.log {
            if let Some(op) = h.op.as_ref().filter(|o| o.body.is_item_op()) {
                h.effective = self.registry.accepts(&k.0, &h.dpk, k.1);
                if h.effective {
                    apply_op(&mut items, op);
                }
            }
        }
        self.items = items;
    }

    // ---- sync ------------------------------------------------------------------------

    /// What we have verified (and so will forward).
    pub fn version_vector(&self) -> &VersionVector {
        &self.vv
    }

    /// Verified records the peer lacks, per device in ascending seq.
    pub fn records_missing_from(&self, peer: &VersionVector) -> Vec<Vec<u8>> {
        self.log
            .iter()
            .filter(|((d, s), _)| *s > peer.get(d))
            .map(|(_, h)| h.record.clone())
            .collect()
    }

    /// Records that `device` acknowledged holding `vv` (merged; acks only grow).
    pub fn record_ack(&mut self, device: DeviceId, vv: &VersionVector) {
        self.acks.entry(device).or_default().merge(vv);
    }

    /// Folds stable, valid item ops into the base and drops their records (ADR §6). Device ops
    /// and unknown kinds are never dropped. Returns how many records were folded.
    pub fn compact(&mut self) -> usize {
        if !self.registry.is_active(&self.id) {
            return 0;
        }
        let mut views: Vec<&VersionVector> = Vec::new();
        for e in self.registry.active() {
            let v = if e == self.id {
                &self.vv
            } else if let Some(v) = self.acks.get(&e) {
                v
            } else {
                return 0;
            };
            if self.vv.get(&e) < v.get(&e) {
                return 0; // we are missing some of E's own ops
            }
            views.push(v);
        }
        let stable: Vec<(DeviceId, u64)> = self
            .log
            .iter()
            .filter(|((d, s), h)| {
                h.effective && h.is_item_op() && views.iter().all(|v| v.get(d) >= *s)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in &stable {
            if let Some(h) = self.log.remove(k)
                && let Some(op) = &h.op
            {
                apply_op(&mut self.base, op);
                if let OpBody::ItemPut { item_id, .. } | OpBody::ItemPurge { item_id } = &op.body {
                    self.dirty_base.insert(*item_id);
                }
            }
        }
        stable.len()
    }

    // ---- persistence -----------------------------------------------------------------

    /// What changed since the last [`Engine::mark_persisted`] (or since restore). Does not
    /// drain: an unsaved delta is simply carried by the next call.
    pub fn delta(&self) -> Delta {
        let log_added = self
            .log
            .iter()
            .filter(|(k, _)| !self.saved_log.contains(*k))
            .map(|(k, h)| (k.0, k.1, h.record.clone()))
            .collect();
        let log_removed = self
            .saved_log
            .iter()
            .filter(|k| !self.log.contains_key(*k))
            .copied()
            .collect();
        let hashes: BTreeSet<[u8; 32]> = self
            .pending
            .iter()
            .map(|p| record_hash(&p.record))
            .collect();
        let pending = (hashes != self.saved_pending).then(|| {
            self.pending
                .iter()
                .map(|p| (p.device_id, p.seq, p.record.clone()))
                .collect()
        });
        let base_changed = self
            .dirty_base
            .iter()
            .filter_map(|id| self.base.get(id).cloned())
            .collect();
        Delta {
            log_added,
            log_removed,
            pending,
            base_changed,
            state: self.sync_state(),
        }
    }

    /// Records that `d` was durably written. Call it right after the write committed, before
    /// any other engine call.
    pub fn mark_persisted(&mut self, d: &Delta) {
        for (dev, seq, _) in &d.log_added {
            self.saved_log.insert((*dev, *seq));
        }
        for k in &d.log_removed {
            self.saved_log.remove(k);
        }
        if let Some(p) = &d.pending {
            self.saved_pending = p.iter().map(|(_, _, r)| record_hash(r)).collect();
        }
        for it in &d.base_changed {
            self.dirty_base.remove(it.item_id());
        }
    }

    /// The part of the engine state that is not derived from records: version vector, clock,
    /// acknowledgements and device flags.
    pub fn sync_state(&self) -> SyncState {
        SyncState {
            vv: self.vv.clone(),
            clock: self.clock.last(),
            acks: self.acks.clone(),
            flags: self.flags.clone(),
        }
    }

    /// The compacted base items.
    pub fn base_items(&self) -> impl Iterator<Item = &ItemState> {
        self.base.values()
    }

    /// The vault's genesis device id and DPK.
    pub fn genesis(&self) -> (DeviceId, [u8; ED25519_PK_LEN]) {
        (self.genesis_id, self.genesis_dpk)
    }

    /// The key epoch this engine works in.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Everything a joining device needs.
    pub fn export(&self) -> Export {
        let mut records: Vec<Vec<u8>> = self.log.values().map(|h| h.record.clone()).collect();
        records.extend(self.pending.iter().map(|p| p.record.clone()));
        Export {
            base_vv: self.vv.clone(),
            base_items: self.base.values().cloned().collect(),
            records,
        }
    }

    // ---- views -----------------------------------------------------------------------

    /// One item (including a purge tombstone).
    pub fn item(&self, id: &ItemId) -> Option<&ItemState> {
        self.items.get(id)
    }

    /// Every item including tombstones and partial items, by id.
    pub fn items(&self) -> impl Iterator<Item = &ItemState> {
        self.items.values()
    }

    /// Items to show: type set, not purged.
    pub fn visible_items(&self) -> Vec<&ItemState> {
        self.items.values().filter(|i| i.visible()).collect()
    }

    /// Canonical encoding of the whole item state (an array of items by id), for comparing
    /// devices byte for byte. Contains secrets.
    pub fn state_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut v = Value::Array(self.items.values().map(ItemState::to_value).collect());
        let out = tuck_cbor::encode(&v);
        v.zeroize();
        zeroize::Zeroizing::new(out)
    }

    /// The device registry as currently replayed.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Devices flagged for equivocation or clock drift.
    pub fn flagged_devices(&self) -> &BTreeMap<DeviceId, DeviceFlags> {
        &self.flags
    }

    /// Number of records waiting for a gap or an unknown device.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of records held in the log (not folded into the base).
    pub fn log_len(&self) -> usize {
        self.log.len()
    }

    /// The highest HLC this device has issued or seen.
    pub fn last_hlc(&self) -> Hlc {
        self.clock.last()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::test_util::{keys, olk, record_for};
    use crate::op::{OpKind, seal_record};

    const V: VaultId = [7; 16];
    const T0: u64 = 1_700_000_000_000;
    const IDS: [DeviceId; 3] = [[1; 16], [2; 16], [3; 16]];

    fn item(n: u8) -> ItemId {
        [n; 16]
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    /// G (index 0) creates the vault and adds B (1) and C (2), who join from its export.
    fn trio() -> [Engine; 3] {
        let mut g = Engine::create_vault_with_id(V, IDS[0], keys(1), olk(9), 1, T0).unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), T0 + 1).unwrap();
        g.add_device(record_for(&keys(3), IDS[2]), T0 + 2).unwrap();
        let ex = g.export();
        let dpk = keys(1).dpk();
        let b = Engine::join(V, IDS[0], dpk, keys(2), olk(9), 1, &ex, T0 + 3).unwrap();
        let c = Engine::join(V, IDS[0], dpk, keys(3), olk(9), 1, &ex, T0 + 3).unwrap();
        [g, b, c]
    }

    fn sync(a: &mut Engine, b: &mut Engine, now: u64) {
        let ra = a.records_missing_from(b.version_vector());
        let rb = b.records_missing_from(a.version_vector());
        b.receive(&ra, now);
        a.receive(&rb, now);
        let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
        a.record_ack(*b.device_id(), &vb);
        b.record_ack(*a.device_id(), &va);
    }

    fn sync_all(e: &mut [Engine; 3], now: u64) {
        for _ in 0..3 {
            for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                let (x, y) = e.split_at_mut(j);
                sync(&mut x[i], &mut y[0], now);
            }
        }
    }

    fn login(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
        e.put(item(id), vec![(0, Value::Int(0)), (16, text(title))], now)
            .unwrap()
    }

    #[test]
    fn create_vault_emits_device_add_at_seq_1() {
        let g = Engine::create_vault_with_id(V, IDS[0], keys(1), olk(9), 1, T0).unwrap();
        assert_eq!(g.version_vector().get(&IDS[0]), 1);
        assert!(g.registry().is_active(&IDS[0]));
        assert_eq!(g.log_len(), 1);
        let r = Engine::create_vault(V, keys(1), olk(9), 1, T0).unwrap();
        assert!(r.registry().is_active(r.device_id()));
    }

    #[test]
    fn join_requires_own_add_and_syncs_items() {
        let mut g = Engine::create_vault_with_id(V, IDS[0], keys(1), olk(9), 1, T0).unwrap();
        login(&mut g, 1, "pre", T0 + 1);
        assert_eq!(
            Engine::join(
                V,
                IDS[0],
                keys(1).dpk(),
                keys(2),
                olk(9),
                1,
                &g.export(),
                T0
            )
            .unwrap_err(),
            Error::NotAdded
        );
        g.add_device(record_for(&keys(2), IDS[1]), T0 + 2).unwrap();
        let b = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(2),
            olk(9),
            1,
            &g.export(),
            T0 + 3,
        )
        .unwrap();
        assert_eq!(b.device_id(), &IDS[1]);
        assert_eq!(b.visible_items().len(), 1);
        assert_eq!(b.state_bytes(), g.state_bytes());
        assert_eq!(b.version_vector(), g.version_vector());
        // A wrong genesis anchor cannot be joined under.
        assert!(
            Engine::join(
                V,
                IDS[0],
                keys(5).dpk(),
                keys(2),
                olk(9),
                1,
                &g.export(),
                T0
            )
            .is_err()
        );
    }

    #[test]
    fn local_ops_are_gapless_and_clock_is_monotonic() {
        let [mut g, ..] = trio();
        let mut last = g.last_hlc();
        for i in 0..5u8 {
            login(&mut g, i, "x", T0); // time standing still
            assert!(g.last_hlc() > last);
            last = g.last_hlc();
        }
        assert_eq!(g.version_vector().get(&IDS[0]), 3 + 5);
    }

    #[test]
    fn duplicates_and_out_of_order_receipt() {
        let [mut g, mut b, _] = trio();
        let r1 = login(&mut g, 1, "a", T0 + 10);
        let r2 = g.put(item(1), vec![(16, text("b"))], T0 + 11).unwrap();
        let r3 = g.put(item(1), vec![(16, text("c"))], T0 + 12).unwrap();
        // 3 then 1 then 2 then 2 again then 1 again.
        let rep = b.receive(std::slice::from_ref(&r3), T0 + 20);
        assert_eq!((rep.accepted, rep.pending), (0, 1));
        assert_eq!(b.version_vector().get(&IDS[0]), 3, "gap: not counted");
        let rep = b.receive(&[r1.clone(), r2.clone(), r2.clone(), r1.clone()], T0 + 20);
        assert_eq!(rep.accepted, 3);
        assert_eq!(rep.duplicates, 2);
        assert_eq!(rep.pending, 0);
        assert_eq!(b.version_vector().get(&IDS[0]), 6);
        let again = b.receive(&[r1, r2, r3], T0 + 21);
        assert_eq!((again.accepted, again.duplicates), (0, 3));
        assert_eq!(b.state_bytes(), g.state_bytes());
        // pending is deduplicated too
        let [mut g2, mut b2, _] = trio();
        login(&mut g2, 1, "a", T0 + 10);
        let r2 = g2.put(item(1), vec![(16, text("b"))], T0 + 11).unwrap();
        b2.receive(&[r2.clone(), r2.clone()], T0);
        assert_eq!(b2.pending_len(), 1);
    }

    #[test]
    fn unknown_device_waits_then_resolves() {
        let mut g = Engine::create_vault_with_id(V, IDS[0], keys(1), olk(9), 1, T0).unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), T0 + 1).unwrap();
        let mut b = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(2),
            olk(9),
            1,
            &g.export(),
            T0 + 2,
        )
        .unwrap();
        let add_c = g.add_device(record_for(&keys(3), IDS[2]), T0 + 3).unwrap();
        let mut c = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(3),
            olk(9),
            1,
            &g.export(),
            T0 + 4,
        )
        .unwrap();
        let rc = login(&mut c, 1, "from c", T0 + 5);
        let rep = b.receive(&[rc], T0 + 6);
        assert_eq!((rep.accepted, rep.pending), (0, 1));
        assert_eq!(b.version_vector().get(&IDS[2]), 0);
        assert!(b.visible_items().is_empty());
        let rep = b.receive(&[add_c], T0 + 7);
        assert_eq!(rep.accepted, 2);
        assert_eq!(rep.pending, 0);
        assert!(rep.registry_changed);
        assert_eq!(b.version_vector().get(&IDS[2]), 1);
        assert_eq!(b.visible_items().len(), 1);
    }

    #[test]
    fn forged_signature_is_dropped_and_not_counted() {
        let [mut g, b, _] = trio();
        let op = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq: b.version_vector().get(&IDS[1]) + 1,
            hlc: Hlc::from_ms(T0 + 50),
            body: OpBody::ItemPurge { item_id: item(1) },
        };
        let forged = seal_record(&olk(9), &keys(77), &op).unwrap();
        let rep = g.receive(&[forged], T0 + 60);
        assert_eq!((rep.accepted, rep.invalid), (0, 1));
        assert_eq!(g.version_vector().get(&IDS[1]), 0);
        assert!(g.item(&item(1)).is_none());
        assert!(g.flagged_devices().is_empty());
    }

    #[test]
    fn garbage_and_wrong_key_records_never_panic() {
        let [mut g, ..] = trio();
        let good = login(&mut g, 1, "a", T0 + 5);
        let mut recs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0; 5],
            vec![0xff; 100],
            good[..good.len() - 1].to_vec(),
        ];
        for i in (0..good.len()).step_by(7) {
            let mut t = good.clone();
            t[i] ^= 0x40;
            recs.push(t);
        }
        let mut other = Engine::create_vault_with_id(V, IDS[0], keys(1), olk(10), 1, T0).unwrap();
        recs.push(login(&mut other, 1, "other olk", T0 + 5));
        let [_, mut b, _] = trio();
        let n = recs.len();
        let rep = b.receive(&recs, T0 + 9);
        assert_eq!(rep.invalid, n);
        assert_eq!(rep.accepted, 0);
    }

    #[test]
    fn equivocation_keeps_first_and_flags() {
        let [mut g, mut b, _] = trio();
        let r = login(&mut b, 1, "first", T0 + 5);
        g.receive(std::slice::from_ref(&r), T0 + 6);
        let seq = b.version_vector().get(&IDS[1]);
        let evil = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq,
            hlc: Hlc::from_ms(T0 + 9),
            body: OpBody::ItemPut {
                item_id: item(1),
                writes: vec![(16, SecretValue::new(text("second")))],
            },
        };
        let second = seal_record(&olk(9), &keys(2), &evil).unwrap();
        let rep = g.receive(&[second], T0 + 10);
        assert_eq!(rep.equivocations, vec![IDS[1]]);
        assert!(g.flagged_devices()[&IDS[1]].equivocation);
        assert_eq!(g.item(&item(1)).unwrap().value(16), Some(&text("first")));
        // Re-sending the same equivocation does not re-report; the first record is still served.
        assert!(
            g.receive(std::slice::from_ref(&r), T0 + 11)
                .equivocations
                .is_empty()
        );
        assert!(g.records_missing_from(&VersionVector::new()).contains(&r));
    }

    #[test]
    fn clock_drift_flags_the_sender_but_state_uses_signed_hlc() {
        let [mut g, mut b, _] = trio();
        let two_days = 2 * 24 * 3600 * 1000;
        let r = login(&mut b, 1, "future", T0 + two_days);
        let rep = g.receive(&[r], T0);
        assert_eq!(rep.clock_drift, vec![IDS[1]]);
        assert!(g.flagged_devices()[&IDS[1]].clock_drift);
        let w = g
            .item(&item(1))
            .unwrap()
            .field(16)
            .unwrap()
            .winner()
            .unwrap()
            .hlc;
        assert_eq!(w.ms(), T0 + two_days);
        // Absorption is capped at 24 h ahead, so G's edit does not beat the 2-days-ahead write
        // yet, but it is kept in history and the clock is not poisoned.
        g.put(item(1), vec![(16, text("later"))], T0 + 10).unwrap();
        let reg = g.item(&item(1)).unwrap().field(16).unwrap();
        assert_eq!(reg.winner().unwrap().value.get(), &text("future"));
        assert_eq!(reg.history()[0].value.get(), &text("later"));
        assert!(g.last_hlc().ms() <= T0 + 10 + crate::DRIFT_LIMIT_MS + 1);
    }

    #[test]
    fn unknown_kinds_are_kept_and_forwarded() {
        let [mut g, b, mut c] = trio();
        let op = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq: b.version_vector().get(&IDS[1]) + 1,
            hlc: Hlc::from_ms(T0 + 5),
            body: OpBody::Other {
                kind: 0x14,
                raw: vec![1, 2, 3],
            },
        };
        assert_eq!(op.kind(), OpKind::Other(0x14));
        let r = seal_record(&olk(9), &keys(2), &op).unwrap();
        let rep = g.receive(std::slice::from_ref(&r), T0 + 6);
        assert_eq!(rep.accepted, 1);
        assert_eq!(g.version_vector().get(&IDS[1]), 1);
        assert!(g.items().next().is_none());
        c.receive(&g.records_missing_from(c.version_vector()), T0 + 7);
        assert_eq!(c.version_vector().get(&IDS[1]), 1);
    }

    #[test]
    fn purge_wins_against_concurrent_edit() {
        let mut e = trio();
        login(&mut e[0], 1, "a", T0 + 10);
        sync_all(&mut e, T0 + 11);
        e[1].put(item(1), vec![(16, text("edit"))], T0 + 20)
            .unwrap();
        e[2].purge(item(1), T0 + 15).unwrap();
        sync_all(&mut e, T0 + 30);
        for x in &e {
            assert!(x.item(&item(1)).unwrap().is_purged());
            assert!(x.visible_items().is_empty());
            assert_eq!(x.state_bytes(), e[0].state_bytes());
        }
    }

    #[test]
    fn removal_cutoff_retracts_ops_past_it_and_rebuilds() {
        let mut e = trio();
        sync_all(&mut e, T0 + 5);
        let c1 = login(&mut e[2], 1, "c1", T0 + 10);
        let c2 = login(&mut e[2], 2, "c2", T0 + 11);
        let c3 = e[2].put(item(1), vec![(16, text("c3"))], T0 + 12).unwrap();
        // B gets all of C's ops; G gets only the first, then removes C.
        e[1].receive(&[c1.clone(), c2.clone(), c3.clone()], T0 + 13);
        e[0].receive(std::slice::from_ref(&c1), T0 + 13);
        assert_eq!(e[1].visible_items().len(), 2);
        let rm = e[0].remove_device(IDS[2], false, T0 + 14).unwrap();
        assert_eq!(e[0].registry().cutoff(&IDS[2]), Some(1));
        // G still accepts (verifies, counts) later ops from C, with no effect.
        e[0].receive(&[c2, c3], T0 + 15);
        assert_eq!(e[0].version_vector().get(&IDS[2]), 3);
        assert_eq!(e[0].visible_items().len(), 1);
        // B sees the removal late: retraction rebuild.
        let rep = e[1].receive(&[rm], T0 + 16);
        assert!(rep.registry_changed && rep.items_rebuilt);
        assert_eq!(e[1].visible_items().len(), 1);
        assert_eq!(e[1].state_bytes(), e[0].state_bytes());
        assert_eq!(e[1].item(&item(1)).unwrap().value(16), Some(&text("c1")));
        // C is not active any more and cannot be removed twice.
        assert_eq!(
            e[0].remove_device(IDS[2], true, T0 + 17),
            Err(Error::UnknownDevice)
        );
        assert_eq!(
            e[0].add_device(record_for(&keys(3), IDS[2]), T0 + 18),
            Err(Error::AlreadyKnown)
        );
        e[2].receive(&e[0].records_missing_from(e[2].version_vector()), T0 + 19);
        assert_eq!(
            e[2].put(item(3), vec![(0, Value::Int(0))], T0 + 20),
            Err(Error::NotActive)
        );
    }

    #[test]
    fn concurrent_removes_take_the_max_cutoff() {
        let mut e = trio();
        sync_all(&mut e, T0 + 5);
        let c1 = login(&mut e[2], 1, "c1", T0 + 10);
        let c2 = login(&mut e[2], 2, "c2", T0 + 11);
        e[0].receive(std::slice::from_ref(&c1), T0 + 12);
        e[1].receive(&[c1, c2], T0 + 12);
        let r0 = e[0].remove_device(IDS[2], false, T0 + 13).unwrap();
        let r1 = e[1].remove_device(IDS[2], true, T0 + 13).unwrap();
        e[0].receive(&[r1], T0 + 14);
        e[1].receive(&[r0], T0 + 14);
        sync_all(&mut e, T0 + 20);
        assert_eq!(e[0].registry().cutoff(&IDS[2]), Some(2));
        assert_eq!(e[1].registry().cutoff(&IDS[2]), Some(2));
        assert_eq!(e[0].visible_items().len(), 2);
        assert_eq!(e[0].state_bytes(), e[1].state_bytes());
        assert!(e[0].registry().get(&IDS[2]).unwrap().lost);
    }

    #[test]
    fn compaction_needs_acks_and_keeps_state_and_device_ops() {
        let mut e = trio();
        for i in 0..4u8 {
            login(&mut e[0], i, "x", T0 + 10 + u64::from(i));
        }
        assert_eq!(e[0].compact(), 0, "no acks yet");
        sync_all(&mut e, T0 + 20);
        let before = e[0].state_bytes();
        let log = e[0].log_len();
        let n = e[0].compact();
        assert_eq!(n, 4);
        assert_eq!(e[0].log_len(), log - 4);
        assert_eq!(e[0].state_bytes(), before);
        // A sponsor's export now carries a base; the joiner gets the same state.
        e[0].add_device(record_for(&keys(4), [4; 16]), T0 + 30)
            .unwrap();
        let j = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(4),
            olk(9),
            1,
            &e[0].export(),
            T0 + 31,
        )
        .unwrap();
        assert_eq!(j.state_bytes(), e[0].state_bytes());
        assert_eq!(j.version_vector(), e[0].version_vector());
        // The joiner can read the device list and keep syncing.
        assert!(j.registry().is_active(&IDS[2]));
        // Later ops from the others still arrive after compaction.
        login(&mut e[1], 9, "after", T0 + 40);
        sync_all(&mut e, T0 + 41);
        assert_eq!(e[0].visible_items().len(), 5);
        assert_eq!(e[0].state_bytes(), e[2].state_bytes());
        // A stale peer blocks compaction: an unacked op is never folded.
        let r = login(&mut e[2], 10, "unacked", T0 + 50);
        e[0].receive(&[r], T0 + 51);
        let c = e[0].compact();
        assert_eq!(c, 0, "C's op is not acked by B");
    }

    #[test]
    fn record_ack_only_grows() {
        let [mut g, ..] = trio();
        let mut hi = VersionVector::new();
        hi.set(IDS[0], 5);
        let mut lo = VersionVector::new();
        lo.set(IDS[0], 2);
        g.record_ack(IDS[1], &hi);
        g.record_ack(IDS[1], &lo);
        assert_eq!(g.acks[&IDS[1]].get(&IDS[0]), 5);
    }

    #[test]
    fn rejects_bad_put_input() {
        let [mut g, ..] = trio();
        assert!(g.put(item(1), vec![], T0).is_err());
        assert!(
            g.put(item(1), vec![(1, Value::Null), (1, Value::Null)], T0)
                .is_err()
        );
        let mut deep = Value::Null;
        for _ in 0..40 {
            deep = Value::Array(vec![deep]);
        }
        assert!(g.put(item(1), vec![(16, deep)], T0).is_err());
        assert!(
            g.put(item(1), vec![(16, Value::Int(i128::MAX))], T0)
                .is_err()
        );
    }

    /// A record signed by `signer` over arbitrary `op_bytes`, labelled `(device, seq)`.
    fn signed_record(signer: &DeviceKeys, device: DeviceId, seq: u64, op_bytes: &[u8]) -> Vec<u8> {
        use tuck_crypto::{Kind, aad, padding, seal};
        let mut signed = op_bytes.to_vec();
        signed.extend_from_slice(&signer.sign(&crate::op::signing_message(op_bytes)));
        let padded = padding::pad(&signed, crate::op::PAD_FLOOR);
        let env = seal(Kind::OpLog, &olk(9), 1, &padded, &aad::op(&V, &device, seq)).unwrap();
        let mut rec = device.to_vec();
        rec.extend_from_slice(&seq.to_be_bytes());
        rec.extend_from_slice(&env);
        rec
    }

    #[test]
    fn signed_but_undecodable_op_is_counted_and_does_not_stall() {
        let [mut g, mut b, _] = trio();
        let n = b.version_vector().get(&IDS[1]) + 1;
        let junk = signed_record(&keys(2), IDS[1], n, &tuck_cbor::encode(&Value::Int(5)));
        let _ = login(&mut b, 1, "real-1", T0 + 5); // seq n, replaced by junk on the wire
        let r2 = login(&mut b, 2, "real-2", T0 + 6); // seq n + 1
        let before = g.last_hlc();
        let rep = g.receive(&[r2, junk.clone()], T0 + 7);
        assert_eq!((rep.accepted, rep.invalid, rep.pending), (2, 0, 0));
        assert_eq!(g.version_vector().get(&IDS[1]), n + 1);
        assert_eq!(
            g.visible_items().len(),
            1,
            "only the decodable op has effect"
        );
        assert!(g.last_hlc() <= before.max(b.last_hlc()));
        // Forwarded and exported, no state effect.
        assert!(
            g.records_missing_from(&VersionVector::new())
                .contains(&junk)
        );
        assert!(g.export().records.contains(&junk));
        // Bad signature over junk is still dropped, never counted.
        let forged = signed_record(&keys(77), IDS[1], n + 2, &[0xff]);
        assert_eq!(g.receive(&[forged], T0 + 8).invalid, 1);
        assert_eq!(g.version_vector().get(&IDS[1]), n + 1);
    }

    #[test]
    fn signed_header_mismatch_is_counted_without_effect() {
        let [mut g, b, _] = trio();
        let n = b.version_vector().get(&IDS[1]) + 1;
        let inner = Op {
            vault_id: V,
            epoch: 2, // disagrees with the record epoch
            device_id: IDS[1],
            seq: n,
            hlc: Hlc::from_ms(T0 + 1_000_000),
            body: OpBody::ItemPurge { item_id: item(1) },
        };
        let rec = signed_record(&keys(2), IDS[1], n, &inner.encode());
        let before = g.last_hlc();
        let rep = g.receive(&[rec], T0 + 9);
        assert_eq!((rep.accepted, rep.invalid), (1, 0));
        assert_eq!(g.version_vector().get(&IDS[1]), n);
        assert!(g.item(&item(1)).is_none());
        assert_eq!(g.last_hlc(), before, "unknown HLC is not observed");
    }

    #[test]
    fn device_ops_sort_after_those_they_depend_on_despite_a_fast_clock() {
        let day = 24 * 3600 * 1000;
        let mut g =
            Engine::create_vault_with_id(V, IDS[0], keys(1), olk(9), 1, T0 + 2 * day).unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), T0 + 2 * day + 1)
            .unwrap();
        let mut b = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(2),
            olk(9),
            1,
            &g.export(),
            T0,
        )
        .unwrap();
        // B's clock is 2 days behind G's, and absorption of G's HLCs is capped at +24 h.
        b.add_device(record_for(&keys(3), IDS[2]), T0 + 5).unwrap();
        let c = Engine::join(
            V,
            IDS[0],
            keys(1).dpk(),
            keys(3),
            olk(9),
            1,
            &b.export(),
            T0 + 6,
        )
        .expect("C joins from B's export");
        let mut e = [g, b, c];
        login(&mut e[1], 1, "b item", T0 + 7);
        e[1].remove_device(IDS[2], false, T0 + 8).unwrap();
        sync_all(&mut e, T0 + 9);
        for x in &e {
            assert!(x.registry().is_active(&IDS[1]));
            assert!(!x.registry().is_active(&IDS[2]));
            assert_eq!(x.registry().cutoff(&IDS[2]), Some(0));
        }
        assert_eq!(e[0].state_bytes(), e[1].state_bytes());
        assert_eq!(e[0].version_vector(), e[1].version_vector());
        // The bump leaves the clock (and item HLCs) alone.
        assert!(e[1].last_hlc().ms() < T0 + 2 * day);
    }

    #[test]
    fn debug_hides_state() {
        let [mut g, ..] = trio();
        login(&mut g, 1, "hunter2", T0);
        assert!(!format!("{g:?}").contains("hunter2"));
    }
}
