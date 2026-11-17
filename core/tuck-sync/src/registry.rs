//! The device registry: a replay of every device op in canonical order (ADR 0003 §5).

use crate::op::{DeviceRecord, Op, OpBody};
use std::collections::BTreeMap;
use tuck_crypto::{DeviceId, ED25519_PK_LEN};

/// What the registry knows about one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The DPK fixed by the first valid add (or the genesis anchor).
    pub dpk: Option<[u8; ED25519_PK_LEN]>,
    /// The record from the first valid add.
    pub record: Option<DeviceRecord>,
    /// Highest accepted seq, set by valid removes (max of all); `None` = no limit.
    pub cutoff: Option<u64>,
    /// True if any valid remove was a `device_lost`.
    pub lost: bool,
}

/// The replayed device registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    devices: BTreeMap<DeviceId, DeviceEntry>,
}

impl Registry {
    /// Replays `ops` (device ops only, each with the DPK its signature was verified against)
    /// from the genesis anchor. The order of `ops` does not matter; it is sorted here by
    /// `(hlc, device_id, seq)`.
    pub fn replay(
        genesis_id: DeviceId,
        genesis_dpk: [u8; ED25519_PK_LEN],
        ops: &[(&Op, &[u8; ED25519_PK_LEN])],
    ) -> Self {
        let mut devices: BTreeMap<DeviceId, DeviceEntry> = BTreeMap::new();
        devices.insert(
            genesis_id,
            DeviceEntry {
                dpk: Some(genesis_dpk),
                ..DeviceEntry::default()
            },
        );
        let mut sorted: Vec<&(&Op, &[u8; ED25519_PK_LEN])> = ops.iter().collect();
        sorted.sort_by_key(|(op, _)| (op.hlc, op.device_id, op.seq));
        for (op, dpk_used) in sorted {
            let valid = devices.get(&op.device_id).is_some_and(|e| {
                e.dpk.as_ref() == Some(*dpk_used) && e.cutoff.is_none_or(|c| op.seq <= c)
            });
            if !valid {
                continue;
            }
            match &op.body {
                OpBody::DeviceAdd(rec) => {
                    let e = devices.entry(rec.device_id).or_default();
                    let anchored_elsewhere = e.dpk.is_some_and(|d| d != rec.dpk);
                    if e.cutoff.is_some() || e.record.is_some() || anchored_elsewhere {
                        continue; // remove beats add; the first valid add wins
                    }
                    e.dpk = Some(rec.dpk);
                    e.record = Some(rec.clone());
                }
                OpBody::DeviceRemove {
                    device_id,
                    cutoff,
                    lost,
                } => {
                    let e = devices.entry(*device_id).or_default();
                    e.cutoff = Some(e.cutoff.map_or(*cutoff, |c| c.max(*cutoff)));
                    e.lost |= *lost;
                }
                _ => {}
            }
        }
        Self { devices }
    }

    /// The entry for `id`, if the registry has seen the device at all.
    pub fn get(&self, id: &DeviceId) -> Option<&DeviceEntry> {
        self.devices.get(id)
    }

    /// The DPK of a known device.
    pub fn dpk(&self, id: &DeviceId) -> Option<[u8; ED25519_PK_LEN]> {
        self.devices.get(id)?.dpk
    }

    /// The final removal cutoff of `id`, if it was removed.
    pub fn cutoff(&self, id: &DeviceId) -> Option<u64> {
        self.devices.get(id)?.cutoff
    }

    /// Known (DPK fixed) devices, removed or not.
    pub fn known(&self) -> impl Iterator<Item = (&DeviceId, &DeviceEntry)> {
        self.devices.iter().filter(|(_, e)| e.dpk.is_some())
    }

    /// Known and not removed.
    pub fn is_active(&self, id: &DeviceId) -> bool {
        self.devices
            .get(id)
            .is_some_and(|e| e.dpk.is_some() && e.cutoff.is_none())
    }

    /// Ids of all active devices, ascending.
    pub fn active(&self) -> Vec<DeviceId> {
        self.known()
            .filter(|(_, e)| e.cutoff.is_none())
            .map(|(id, _)| *id)
            .collect()
    }

    /// True if an op by `author` with this `seq`, verified against `dpk`, counts (author known
    /// with that DPK and seq within the final cutoff).
    pub fn accepts(&self, author: &DeviceId, dpk: &[u8; ED25519_PK_LEN], seq: u64) -> bool {
        self.devices
            .get(author)
            .is_some_and(|e| e.dpk.as_ref() == Some(dpk) && e.cutoff.is_none_or(|c| seq <= c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hlc::Hlc,
        op::test_util::{keys, record_for},
    };

    const G: DeviceId = [1; 16];
    const B: DeviceId = [2; 16];
    const C: DeviceId = [3; 16];

    fn op(dev: DeviceId, seq: u64, ms: u64, body: OpBody) -> Op {
        Op {
            vault_id: [0; 16],
            epoch: 1,
            device_id: dev,
            seq,
            hlc: Hlc::from_ms(ms),
            body,
        }
    }

    fn add(dev: DeviceId, seq: u64, ms: u64, who: DeviceId, k: u8) -> (Op, [u8; 32]) {
        let o = op(dev, seq, ms, OpBody::DeviceAdd(record_for(&keys(k), who)));
        (o, keys(dev[0]).dpk())
    }

    fn rm(dev: DeviceId, seq: u64, ms: u64, who: DeviceId, cutoff: u64) -> (Op, [u8; 32]) {
        let o = op(
            dev,
            seq,
            ms,
            OpBody::DeviceRemove {
                device_id: who,
                cutoff,
                lost: false,
            },
        );
        (o, keys(dev[0]).dpk())
    }

    fn replay(ops: &[(Op, [u8; 32])]) -> Registry {
        let refs: Vec<(&Op, &[u8; 32])> = ops.iter().map(|(o, d)| (o, d)).collect();
        Registry::replay(G, keys(1).dpk(), &refs)
    }

    // keys(n) is the key of device [n; 16].
    #[test]
    fn adds_make_devices_known_and_order_of_input_is_irrelevant() {
        let ops = vec![
            add(G, 1, 10, G, 1),
            add(G, 2, 20, B, 2),
            add(B, 1, 30, C, 3),
        ];
        let r = replay(&ops);
        assert_eq!(r.active(), vec![G, B, C]);
        assert_eq!(r.dpk(&B), Some(keys(2).dpk()));
        let mut rev = ops.clone();
        rev.reverse();
        assert_eq!(replay(&rev), r);
    }

    #[test]
    fn unknown_author_ops_are_ignored() {
        let r = replay(&[add(B, 1, 10, C, 3), add(G, 1, 5, G, 1)]);
        assert!(!r.is_active(&C));
        assert!(r.is_active(&G));
    }

    #[test]
    fn wrong_dpk_for_author_is_ignored() {
        let (o, _) = add(G, 2, 20, B, 2);
        let r = replay(&[add(G, 1, 10, G, 1), (o, keys(9).dpk())]);
        assert!(!r.is_active(&B));
    }

    #[test]
    fn remove_sets_cutoff_and_concurrent_removes_take_max() {
        let r = replay(&[
            add(G, 1, 10, G, 1),
            add(G, 2, 20, B, 2),
            add(G, 3, 21, C, 3),
            rm(G, 4, 30, C, 5),
            rm(B, 1, 31, C, 9),
        ]);
        assert_eq!(r.cutoff(&C), Some(9));
        assert!(!r.is_active(&C));
        assert!(r.accepts(&C, &keys(3).dpk(), 9));
        assert!(!r.accepts(&C, &keys(3).dpk(), 10));
        assert!(r.accepts(&B, &keys(2).dpk(), 1000));
    }

    #[test]
    fn remove_beats_add_and_first_add_fixes_dpk() {
        let r = replay(&[
            add(G, 1, 10, G, 1),
            add(G, 2, 20, B, 2),
            rm(G, 3, 30, B, 0),
            add(G, 4, 40, B, 7), // after the remove: ignored
            add(G, 5, 41, C, 3),
            add(G, 6, 42, C, 8), // second add: ignored
        ]);
        assert!(!r.is_active(&B));
        assert_eq!(r.dpk(&C), Some(keys(3).dpk()));
    }

    #[test]
    fn ops_past_the_authors_cutoff_so_far_do_not_count() {
        // C is removed with cutoff 1; its seq 2 add of a new device is invalid at its turn.
        let r = replay(&[
            add(G, 1, 10, G, 1),
            add(G, 2, 20, C, 3),
            rm(G, 3, 30, C, 1),
            add(C, 1, 31, B, 2),
            add(C, 2, 40, [4; 16], 4),
        ]);
        assert!(r.get(&B).is_some_and(|e| e.dpk.is_some()));
        assert!(r.get(&[4; 16]).is_none());
    }

    #[test]
    fn genesis_anchor_cannot_be_replaced() {
        let r = replay(&[add(G, 1, 10, G, 5)]);
        assert_eq!(r.dpk(&G), Some(keys(1).dpk()));
        assert!(r.get(&G).unwrap().record.is_none());
    }
}
