//! New-chain VK rotation on removal (ADR 0013 "New-chain VK rotation on removal", QK1–QK8):
//! which keys a q-chain has, which are valid, which a removed device may hold, which key a
//! device writes item content with, and which keys it grants. Pure: the key bytes, sealing and
//! opening deliveries are [`crate::qsync`]'s.
//!
//! The old chain's design (ADR 0003 §12) carried over: keys are named `(epoch, commit)`, key ops
//! travel under the chain's genesis key (the invite's VKq, `(0, chain_id)`), a rotation is valid
//! only under the strict rule with dense epochs, rings are never pruned. Two rules are stricter
//! (QK5): a key is *exposed* if any device removed in this device's view may hold it, including a
//! removed device the rotation's author didn't list as excluded; and a device writes item content
//! only under a key that is not exposed, rotating first if it holds none (the old chain kept
//! writing at an older epoch). Grants are gated (QK7): a device grants a key only once every
//! device the key's author excluded is removed in its own view too.

use crate::hlc::Hlc;
use crate::qbody::{QBody, RemoveOrigin};
use crate::qchain::ChainId;
use crate::qreg::{ChainInfo, QRecords, QReg};
use crate::ring::KeyId;
use keylet_crypto::DeviceId;
use std::collections::{BTreeMap, BTreeSet};

/// The chain's genesis key: the invite's VKq, `(0, chain_id)` (the 3c mailbox key id).
pub fn genesis_key(c: &ChainId) -> KeyId {
    (0, *c)
}

/// One key of a chain, as this device's records name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QCand {
    /// Author of the earliest op naming it (the chain's author for the genesis key).
    pub author: DeviceId,
    /// HLC of that op (the genesis HLC for the genesis key).
    pub hlc: Hlc,
    /// Devices every counting rotation naming it lists as excluded (empty if none counts).
    pub excluded: BTreeSet<DeviceId>,
    /// Devices any verified rotation naming it lists as excluded, counting or not: whom its
    /// author meant to keep out (the grant gate, QK7).
    pub named_excluded: BTreeSet<DeviceId>,
    /// Who holds it by counting key ops (the genesis key: every invitee and added device).
    pub holders: BTreeSet<DeviceId>,
    /// QK3: the genesis key; or named by a rotation whose author is trusted, signed under its
    /// one key and within its cutoff, at epoch 1 or above a valid key at the epoch below.
    pub valid: bool,
}

/// The keys of one chain in this device's view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QKeyView {
    /// Every key named by a verified rotation, and the genesis key.
    pub cands: BTreeMap<KeyId, QCand>,
    /// Devices counted removed here that may have been keyed on the chain (QK5).
    exposure: BTreeSet<DeviceId>,
}

impl QKeyView {
    /// Derives the keys of a chain from its genesis, registry and records (order-free).
    pub fn build(info: &ChainInfo, reg: &QReg, recs: &QRecords) -> Self {
        let mut cands: BTreeMap<KeyId, QCand> = BTreeMap::new();
        let mut holders0: BTreeSet<DeviceId> = info.invitees.keys().copied().collect();
        holders0.extend(reg.known.iter().copied());
        cands.insert(
            genesis_key(&info.chain_id),
            QCand {
                author: info.author,
                hlc: info.hlc,
                excluded: BTreeSet::new(),
                named_excluded: BTreeSet::new(),
                holders: holders0,
                valid: true,
            },
        );
        // Rotations: every verified one names a candidate; only counting ones (the strict rule)
        // add holders, exclusions and validity.
        let mut counting: BTreeMap<KeyId, Vec<BTreeSet<DeviceId>>> = BTreeMap::new();
        for r in recs.values() {
            let QBody::Rotate {
                epoch,
                commit,
                excluded,
                deliveries,
            } = &r.body
            else {
                continue;
            };
            let id = (*epoch, *commit);
            let e = cands.entry(id).or_insert_with(|| QCand {
                author: r.author,
                hlc: r.hlc,
                excluded: BTreeSet::new(),
                named_excluded: BTreeSet::new(),
                holders: BTreeSet::new(),
                valid: false,
            });
            e.named_excluded.extend(excluded.iter().copied());
            if (r.hlc, r.author) < (e.hlc, e.author) {
                e.hlc = r.hlc;
                e.author = r.author;
            }
            if reg.content_ok(r) {
                e.holders.insert(r.author);
                e.holders.extend(deliveries.iter().map(|(d, _)| *d));
                counting
                    .entry(id)
                    .or_default()
                    .push(excluded.iter().copied().collect());
            }
        }
        for (id, sets) in &counting {
            let mut it = sets.iter();
            let first = it.next().cloned().unwrap_or_default();
            let ex = it.fold(first, |a, b| a.intersection(b).copied().collect());
            if let Some(c) = cands.get_mut(id) {
                c.excluded = ex;
            }
        }
        for r in recs.values() {
            if let QBody::Grant {
                device_id, keys, ..
            } = &r.body
                && reg.content_ok(r)
            {
                for k in keys {
                    if let Some(c) = cands.get_mut(k) {
                        c.holders.insert(*device_id);
                    }
                }
            }
        }
        // QK3 validity, epochs ascending (dense).
        let mut valid_epochs: BTreeSet<u32> = BTreeSet::from([0]);
        let ids: Vec<KeyId> = cands.keys().copied().filter(|k| k.0 > 0).collect();
        for id in ids {
            let ok =
                counting.contains_key(&id) && (id.0 == 1 || valid_epochs.contains(&(id.0 - 1)));
            if ok {
                valid_epochs.insert(id.0);
                if let Some(c) = cands.get_mut(&id) {
                    c.valid = true;
                }
            }
        }
        // QK5: who may have been keyed here: invitees, added devices, and any device a removal
        // first made on a chain names (its author knew it as a member). A re-issued old-chain
        // removal (origin 0) of a device that is neither invited nor added names a device that
        // never was a member here, so it exposes nothing.
        let mut maybe: BTreeSet<DeviceId> = info.invitees.keys().copied().collect();
        maybe.extend(reg.known.iter().copied());
        for r in recs.values() {
            if let QBody::Remove {
                target,
                origin: RemoveOrigin::Chain(_),
                ..
            } = &r.body
                && reg.claims(r)
            {
                maybe.insert(*target);
            }
        }
        let exposure = reg
            .cut
            .keys()
            .copied()
            .filter(|d| maybe.contains(d))
            .collect();
        Self { cands, exposure }
    }

    /// QK5: some device removed in this view (other than `me`) may hold key `k`: it is a holder
    /// by a counting key op or the key's author, or it may have been keyed here and the key's
    /// author didn't exclude it. An unknown key is exposed.
    pub fn exposed(&self, reg: &QReg, k: &KeyId, me: &DeviceId) -> bool {
        let Some(c) = self.cands.get(k) else {
            return true;
        };
        reg.cut.keys().filter(|x| *x != me).any(|x| {
            c.holders.contains(x)
                || c.author == *x
                || (self.exposure.contains(x) && (k.0 == 0 || !c.excluded.contains(x)))
        })
    }

    fn rank(&self, k: &KeyId) -> (u32, Hlc, DeviceId, [u8; 32]) {
        let c = &self.cands[k];
        (k.0, c.hlc, c.author, k.1)
    }

    /// QK5: the key `me` writes item content with: the best held, valid, unexposed key by
    /// `(epoch, hlc, author, commit)`. `None` means it must rotate first.
    pub fn write_key(
        &self,
        reg: &QReg,
        me: &DeviceId,
        held: impl Fn(&KeyId) -> bool,
    ) -> Option<KeyId> {
        self.cands
            .iter()
            .filter(|(k, c)| c.valid && held(k) && !self.exposed(reg, k, me))
            .map(|(k, _)| *k)
            .max_by_key(|k| self.rank(k))
    }

    /// The best held valid key, exposed or not (a device that can't rotate: not active here).
    pub fn fallback_key(&self, held: impl Fn(&KeyId) -> bool) -> Option<KeyId> {
        self.cands
            .iter()
            .filter(|(k, c)| c.valid && held(k))
            .map(|(k, _)| *k)
            .max_by_key(|k| self.rank(k))
    }

    /// QK6: the epoch of a new rotation: one above the highest valid key.
    pub fn next_epoch(&self) -> u32 {
        self.cands
            .iter()
            .filter(|(_, c)| c.valid)
            .map(|(k, _)| k.0)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// QK6: the devices a rotation by `me` delivers to (active here, not `me`) and the devices
    /// it lists as excluded (every device removed here).
    pub fn rotation_parties(
        &self,
        reg: &QReg,
        me: &DeviceId,
    ) -> (BTreeSet<DeviceId>, BTreeSet<DeviceId>) {
        let to = reg.active.iter().copied().filter(|d| d != me).collect();
        (to, reg.cut.keys().copied().collect())
    }

    /// True if `d` holds `k` by a counting key op (or the genesis key as a member).
    pub fn holds(&self, d: &DeviceId, k: &KeyId) -> bool {
        self.cands.get(k).is_some_and(|c| c.holders.contains(d))
    }

    /// QK7: the grants `me` owes: for every other active device, the held keys (genesis key
    /// excepted) it doesn't hold, limited to keys whose every device *any* verified rotation
    /// naming it excluded is removed in this view too (so `me` knows every removal the key's
    /// author had seen). The gate reads rotations that don't count here as well: a key whose
    /// author was removed after writing with it still carries content members need, so it is
    /// granted, but never to a device its author meant to keep out.
    pub fn grants(
        &self,
        reg: &QReg,
        me: &DeviceId,
        held: impl Fn(&KeyId) -> bool,
    ) -> BTreeMap<DeviceId, Vec<KeyId>> {
        let mut out: BTreeMap<DeviceId, Vec<KeyId>> = BTreeMap::new();
        for d in reg.active.iter().filter(|d| *d != me) {
            for (k, c) in &self.cands {
                if k.0 == 0
                    || !held(k)
                    || c.holders.contains(d)
                    || !c.named_excluded.iter().all(|x| reg.cut.contains_key(x))
                {
                    continue;
                }
                out.entry(*d).or_default().push(*k);
            }
        }
        out
    }
}
