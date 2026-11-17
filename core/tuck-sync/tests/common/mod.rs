//! A small in-memory model of a device's database, applying engine deltas the way the store
//! does, for the persistence tests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use tuck_crypto::{DeviceId, ItemId};
use tuck_sync::{Delta, Engine, ItemState, Restore, SyncState};

/// What a database would hold for one device.
#[derive(Default)]
pub struct Disk {
    pub log: BTreeMap<(DeviceId, u64), Vec<u8>>,
    pub pending: Vec<Vec<u8>>,
    pub base: BTreeMap<ItemId, ItemState>,
    /// The encoded sync state (decoded again on restore).
    pub state: Vec<u8>,
}

impl Disk {
    /// Applies one delta as a transaction would.
    pub fn apply(&mut self, d: &Delta) {
        for (dev, seq, rec) in &d.log_added {
            self.log.insert((*dev, *seq), rec.clone());
        }
        for k in &d.log_removed {
            self.log.remove(k);
        }
        if let Some(p) = &d.pending {
            self.pending = p.iter().map(|(_, _, r)| r.clone()).collect();
        }
        for it in &d.base_changed {
            self.base.insert(*it.item_id(), it.clone());
        }
        self.state = d.state.encode();
    }

    /// Persists the engine's delta and marks it persisted.
    pub fn save(&mut self, e: &mut Engine) {
        let d = e.delta();
        self.apply(&d);
        e.mark_persisted(&d);
    }

    /// The restore input for engine `e`'s identity (device id, vault, genesis).
    pub fn restore_input(&self, e: &Engine) -> Restore {
        let (genesis_id, genesis_dpk) = e.genesis();
        Restore {
            vault_id: *e.vault_id(),
            epoch: e.epoch(),
            device_id: *e.device_id(),
            genesis_id,
            genesis_dpk,
            base: self.base.values().cloned().collect(),
            log: self.log.values().cloned().collect(),
            pending: self.pending.clone(),
            state: SyncState::decode(&self.state, e.vault_id()).expect("stored state decodes"),
        }
    }
}
