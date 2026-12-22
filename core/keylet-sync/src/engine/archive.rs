//! The old chain after a clean cutover (ADR 0013 step 3c): what chain choice reads from it
//! ([`OldView`]), its read-only archive, the retired old mailbox (V5) and the archive's deletion.

use super::Engine;
use crate::cutover::{OldKeys, OldView};
use crate::op::{OpBody, open_record_ring};
use crate::qbody::{CarryWrite, QBody};
use crate::ring::KeyId;
use crate::{Error, SETTINGS_ITEM_ID};
use keylet_crypto::{DeviceId, Mbid, Mbt, Olk, mailbox_reader_id};
use std::collections::BTreeSet;

/// The old chain's state after this device's cutover. Set by the caller on every load from the
/// cutover state; never persisted by the engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Archive {
    /// The device has crossed: the old chain is a read-only archive (no item writes). Device
    /// removals and wipes can still be written there for devices left behind.
    pub read_only: bool,
    /// The old mailbox is retired (V5): only wipe-pending deliveries are uploaded to it.
    pub retired: bool,
    /// The archive's content was deleted: old-mailbox records are no longer taken (control
    /// messages, such as wipe reports, still are).
    pub deleted: bool,
}

/// Where a device is reached on the old mailbox: the key, its OLK, address, token and the
/// device's reader id there.
pub struct OldRoute {
    /// The mailbox's key.
    pub key: KeyId,
    /// Its segment key.
    pub olk: Olk,
    /// Its address.
    pub mbid: Mbid,
    /// Its bearer token.
    pub mbt: Mbt,
}

impl Engine {
    /// The archive state.
    pub fn archive(&self) -> Archive {
        self.archive
    }

    /// Sets the archive state (from the cutover state, on every load).
    pub fn set_archive(&mut self, a: Archive) {
        self.archive = a;
    }

    /// ADR 0013 V4: true until this device crosses to a q-chain. Until then an old-chain wipe
    /// order and `LockAll` still count (a lost device that saw an invite but never joined must
    /// stay wipeable); from the crossing on, both are ignored. `wiped` reports from devices
    /// left behind are still taken (V5 keeps their wipe-pending delivery until one arrives).
    pub fn honours_old_control(&self) -> bool {
        !self.archive.read_only
    }

    pub(crate) fn require_live(&self) -> Result<(), Error> {
        if self.archive.read_only {
            Err(Error::Archived)
        } else {
            Ok(())
        }
    }

    /// What chain choice reads from the old chain (ADR 0013 step 3b's [`OldView`]): the active
    /// devices and every known device's keys, the removals and their records, this device's own
    /// removals, purges and wipes, its own live writes, and the whole view's state.
    ///
    /// Own purges come from the log: a compacted purge is causally stable, so every device
    /// (the genesis author included) already holds its tombstone in its snapshot.
    pub fn old_view(&self) -> OldView {
        let mut v = OldView {
            active: self.registry.active().into_iter().collect(),
            ..OldView::default()
        };
        for (id, e) in self.registry.known() {
            if let (Some(dpk), Some(r)) = (e.dpk, &e.record) {
                v.keys.insert(
                    *id,
                    OldKeys {
                        dpk,
                        dkpk: r.dkpk.clone(),
                    },
                );
            }
            if e.removed {
                v.removed.insert(*id);
            }
        }
        for h in self.log.values() {
            let Some(op) = &h.op else { continue };
            let mine = op.device_id == self.id;
            match &op.body {
                OpBody::DeviceRemove { device_id, .. } => {
                    if v.removed.contains(device_id) {
                        v.removal_records.push(h.record.clone());
                    }
                    if mine {
                        v.own_removals.insert(*device_id);
                    }
                }
                OpBody::DeviceWipe { device_id, .. } if mine => {
                    v.own_wipes.insert(*device_id);
                }
                OpBody::ItemPurge { item_id } if mine && h.effective => {
                    v.own_purges.push(QBody::ItemPurge { item_id: *item_id });
                }
                OpBody::HistoryPurge { scope, .. } if mine && h.effective => {
                    v.own_purges.push(QBody::HistoryPurge {
                        scope: scope.clone(),
                    });
                }
                _ => {}
            }
        }
        for it in self.items.values() {
            if it.is_purged() {
                if *it.item_id() != SETTINGS_ITEM_ID {
                    v.purged.push(*it.item_id());
                }
                continue;
            }
            for (field, reg) in it.fields() {
                for w in reg.writes() {
                    let cw = CarryWrite {
                        item_id: *it.item_id(),
                        field,
                        hlc: w.hlc,
                        device: w.device,
                        value: w.value.clone(),
                        old: true,
                    };
                    if w.device == self.id {
                        v.own_writes.push(cw.clone());
                    }
                    v.writes.push(cw);
                }
            }
        }
        v
    }

    /// CU6: the target of an old-chain removal record embedded in a genesis, if it opens under
    /// a key of this device's ring, its op signature verifies under its author's DPK in `view`
    /// (the frozen view once crossed), and it is a `device_remove`/`device_lost` admin-signed
    /// under the old APK.
    pub fn embedded_removal_target(&self, record: &[u8], view: &OldView) -> Option<DeviceId> {
        let apk = self.anchor.admin_pk?;
        let opened = open_record_ring(&self.ring, &self.vault_id, record).ok()?;
        let dpk = view.keys.get(&opened.device_id)?.dpk;
        if !opened.verify(&dpk) {
            return None;
        }
        let op = opened.decode_op(&self.vault_id).ok()?;
        match &op.body {
            OpBody::DeviceRemove {
                device_id,
                admin_sig: Some(sig),
                ..
            } if keylet_crypto::verify_admin(&apk, &op.admin_message()?, sig) => Some(*device_id),
            _ => None,
        }
    }

    /// The old mailbox `peer` reads: the newest key it is confirmed to hold (ADR 0003 §14,
    /// as [`Engine::mailbox_plan`] chooses it).
    pub fn old_route(&self, peer: &DeviceId) -> Option<OldRoute> {
        let genesis = self.genesis_key();
        let proofs = self.key_proofs(genesis.0);
        let ack = self.acks.get(peer);
        let ids: Vec<KeyId> = self.ring.ids().copied().collect();
        let key = ids
            .iter()
            .rev()
            .find(|k| {
                proofs.get(peer).is_some_and(|v| {
                    v.iter().any(|(pk, author, seq)| {
                        pk == *k && (*seq == 0 || ack.is_some_and(|vv| vv.get(author) >= *seq))
                    })
                })
            })
            .copied()
            .unwrap_or(genesis);
        let (olk, mbid, mbt) = self.mailbox_creds(&key)?;
        Some(OldRoute {
            key,
            olk,
            mbid,
            mbt,
        })
    }

    /// This device's reader id in the old mailbox of `route`.
    pub fn old_rid(&self, route: &OldRoute, device: &DeviceId) -> [u8; 16] {
        mailbox_reader_id(&route.mbt, device)
    }

    /// The OLK of the old mailbox of `key`, if the ring holds it.
    pub fn old_olk(&self, key: &KeyId) -> Option<Olk> {
        self.mailbox_creds(key).map(|(o, _, _)| o)
    }

    /// Deletes the archive's content (ADR 0013 V5, owner answer 5): every item becomes a
    /// tombstone and every item-op record is dropped. Device ops stay (the registry, and the
    /// wipe-pending delivery that outlives retirement). Persist with the next delta; the store
    /// should checkpoint afterwards. Returns how many records were dropped.
    pub fn delete_archive(&mut self) -> usize {
        let drop: Vec<(DeviceId, u64)> = self
            .log
            .iter()
            .filter(|(_, h)| h.is_item_op())
            .map(|(k, _)| *k)
            .collect();
        for k in &drop {
            self.log.remove(k);
        }
        let ids: BTreeSet<_> = self.base.keys().chain(self.items.keys()).copied().collect();
        for id in ids {
            let it = self
                .base
                .entry(id)
                .or_insert_with(|| crate::ItemState::new(id));
            if !it.is_purged() || it.fields().next().is_some() {
                it.purge();
            }
            self.dirty_base.insert(id);
        }
        self.items = self.base.clone();
        self.archive.deleted = true;
        self.archive.read_only = true;
        self.checkpoint_due = true;
        drop.len()
    }
}
