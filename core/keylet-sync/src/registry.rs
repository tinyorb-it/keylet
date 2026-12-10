//! The device registry: an order-free function of the anchor and every device op
//! (ADR 0003 §5, "Registry").

use crate::op::{DeviceRecord, Op, OpBody};
use keylet_crypto::{DeviceId, ED25519_PK_LEN, verify_admin};
use std::collections::BTreeMap;

/// The trust anchor of a vault: the genesis device and the admin public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// The genesis device's id.
    pub genesis_id: DeviceId,
    /// The genesis device's DPK.
    pub genesis_dpk: [u8; ED25519_PK_LEN],
    /// The admin public key (APK). `None` for a vault that has none yet: no device can be
    /// added or removed.
    pub admin_pk: Option<[u8; ED25519_PK_LEN]>,
}

/// What the registry knows about one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The DPK fixed by the first counting add under the item (`cut`) rule, or the anchor.
    pub dpk: Option<[u8; ED25519_PK_LEN]>,
    /// The record from that add.
    pub record: Option<DeviceRecord>,
    /// Trusted: the strict (`cut_all`) pass fixed the same DPK.
    pub trusted: bool,
    /// Some admin-signed remove targets this device.
    pub removed: bool,
    /// Some such remove was a `device_lost`.
    pub lost: bool,
    /// Minimum cutoff over the removes that are *in*; `None` = no limit.
    pub cut: Option<u64>,
    /// Minimum cutoff over every remove; `None` = not removed.
    pub cut_all: Option<u64>,
}

/// The replayed device registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    devices: BTreeMap<DeviceId, DeviceEntry>,
}

type Admitted = BTreeMap<DeviceId, ([u8; ED25519_PK_LEN], Option<DeviceRecord>)>;

fn admin_signed(apk: Option<&[u8; ED25519_PK_LEN]>, op: &Op, sig: Option<&[u8; 64]>) -> bool {
    match (apk, sig, op.admin_message()) {
        (Some(apk), Some(sig), Some(msg)) => verify_admin(apk, &msg, sig),
        _ => false,
    }
}

/// One pass over the admin-signed adds, in canonical order. An add counts if its author is
/// admitted with the DPK the op was verified against, its seq is within `limit(author)`, and
/// the target's DPK is not fixed yet.
fn admit(
    anchor: &Anchor,
    adds: &[(&Op, &DeviceRecord, &[u8; ED25519_PK_LEN])],
    limit: impl Fn(&DeviceId) -> Option<u64>,
) -> Admitted {
    let mut m: Admitted = BTreeMap::new();
    m.insert(anchor.genesis_id, (anchor.genesis_dpk, None));
    for (op, rec, dpk_used) in adds {
        let author_ok = m.get(&op.device_id).is_some_and(|(d, _)| d == *dpk_used)
            && limit(&op.device_id).is_none_or(|c| op.seq <= c);
        // The genesis anchor fixes its own DPK; only its record is still open.
        let target_ok = match m.get(&rec.device_id) {
            None => true,
            Some((d, r)) => r.is_none() && *d == rec.dpk,
        };
        if author_ok && target_ok {
            m.insert(rec.device_id, (rec.dpk, Some((*rec).clone())));
        }
    }
    m
}

impl Registry {
    /// Replays `ops` (device ops only, each with the DPK its signature was verified against)
    /// from the anchor. The order of `ops` does not matter.
    pub fn replay(anchor: &Anchor, ops: &[(&Op, &[u8; ED25519_PK_LEN])]) -> Self {
        let apk = anchor.admin_pk.as_ref();
        // (author, seq, dpk used, target, cutoff)
        let mut removes: Vec<(DeviceId, u64, &[u8; ED25519_PK_LEN], DeviceId, u64)> = Vec::new();
        let mut adds: Vec<(&Op, &DeviceRecord, &[u8; ED25519_PK_LEN])> = Vec::new();
        let mut devices: BTreeMap<DeviceId, DeviceEntry> = BTreeMap::new();
        for (op, dpk_used) in ops {
            match &op.body {
                OpBody::DeviceRemove {
                    device_id,
                    cutoff,
                    lost,
                    admin_sig,
                } if admin_signed(apk, op, admin_sig.as_ref()) => {
                    removes.push((op.device_id, op.seq, dpk_used, *device_id, *cutoff));
                    let e = devices.entry(*device_id).or_default();
                    e.removed = true;
                    e.lost |= *lost;
                    e.cut_all = Some(e.cut_all.map_or(*cutoff, |c| c.min(*cutoff)));
                }
                OpBody::DeviceAdd { record, admin_sig } => {
                    let genesis_self = op.device_id == anchor.genesis_id
                        && op.seq == 1
                        && record.device_id == anchor.genesis_id
                        && record.dpk == anchor.genesis_dpk
                        && **dpk_used == anchor.genesis_dpk;
                    if genesis_self || admin_signed(apk, op, admin_sig.as_ref()) {
                        adds.push((op, record, dpk_used));
                    }
                }
                _ => {}
            }
        }
        adds.sort_by_key(|(op, _, _)| (op.hlc, op.device_id, op.seq));
        let cut_all_of = |d: &DeviceId| devices.get(d).and_then(|e| e.cut_all);
        let trusted = admit(anchor, &adds, cut_all_of);
        // In-removes: the author is trusted (with the DPK used) and within its own cut_all.
        let mut cuts: BTreeMap<DeviceId, u64> = BTreeMap::new();
        for (author, seq, dpk_used, target, cutoff) in &removes {
            let is_in = trusted.get(author).is_some_and(|(d, _)| d == *dpk_used)
                && cut_all_of(author).is_none_or(|c| *seq <= c);
            if is_in {
                let c = cuts.entry(*target).or_insert(*cutoff);
                *c = (*c).min(*cutoff);
            }
        }
        let known = admit(anchor, &adds, |d| cuts.get(d).copied());
        for (id, (dpk, rec)) in known {
            let e = devices.entry(id).or_default();
            e.trusted = trusted.get(&id).is_some_and(|(d, _)| *d == dpk);
            e.dpk = Some(dpk);
            e.record = rec;
        }
        for (id, c) in cuts {
            devices.entry(id).or_default().cut = Some(c);
        }
        Self { devices }
    }

    /// The entry for `id`, if the registry has seen the device at all.
    pub fn get(&self, id: &DeviceId) -> Option<&DeviceEntry> {
        self.devices.get(id)
    }

    /// The (known) DPK of a device.
    pub fn dpk(&self, id: &DeviceId) -> Option<[u8; ED25519_PK_LEN]> {
        self.devices.get(id)?.dpk
    }

    /// Minimum cutoff over the in-removes of `id` (the item cutoff); `None` = no limit.
    pub fn cut(&self, id: &DeviceId) -> Option<u64> {
        self.devices.get(id)?.cut
    }

    /// Minimum cutoff over every remove of `id` (the strict cutoff); `None` = not removed.
    pub fn cut_all(&self, id: &DeviceId) -> Option<u64> {
        self.devices.get(id)?.cut_all
    }

    /// True if any remove of `id` was a `device_lost`.
    pub fn lost(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|e| e.lost)
    }

    /// DPK fixed (by the item rule), removed or not.
    pub fn is_known(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|e| e.dpk.is_some())
    }

    /// Admitted under the strict rule, removed or not.
    pub fn is_trusted(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|e| e.trusted)
    }

    /// Some admin-signed remove targets `id`.
    pub fn is_removed(&self, id: &DeviceId) -> bool {
        self.devices.get(id).is_some_and(|e| e.removed)
    }

    /// Trusted and not removed.
    pub fn is_active(&self, id: &DeviceId) -> bool {
        self.devices
            .get(id)
            .is_some_and(|e| e.trusted && !e.removed)
    }

    /// Known (DPK fixed) devices, trusted or removed or not.
    pub fn known(&self) -> impl Iterator<Item = (&DeviceId, &DeviceEntry)> {
        self.devices.iter().filter(|(_, e)| e.dpk.is_some())
    }

    /// Trusted devices, removed or not.
    pub fn trusted(&self) -> impl Iterator<Item = (&DeviceId, &DeviceEntry)> {
        self.devices.iter().filter(|(_, e)| e.trusted)
    }

    /// Ids of all active devices, ascending.
    pub fn active(&self) -> Vec<DeviceId> {
        self.devices
            .iter()
            .filter(|(_, e)| e.trusted && !e.removed)
            .map(|(id, _)| *id)
            .collect()
    }

    /// True if an item op by `author` with this `seq`, verified against `dpk`, counts: the
    /// author is known with that DPK and the seq is within `cut`.
    pub fn accepts(&self, author: &DeviceId, dpk: &[u8; ED25519_PK_LEN], seq: u64) -> bool {
        self.devices
            .get(author)
            .is_some_and(|e| e.dpk.as_ref() == Some(dpk) && e.cut.is_none_or(|c| seq <= c))
    }

    /// True if a key op by `author` counts: the author is trusted with that DPK and the seq
    /// is within `cut_all`.
    pub fn accepts_strict(&self, author: &DeviceId, dpk: &[u8; ED25519_PK_LEN], seq: u64) -> bool {
        self.devices.get(author).is_some_and(|e| {
            e.trusted && e.dpk.as_ref() == Some(dpk) && e.cut_all.is_none_or(|c| seq <= c)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hlc::Hlc,
        op::test_util::{keys, record_for},
    };
    use keylet_crypto::AdminKey;

    const G: DeviceId = [1; 16];
    const B: DeviceId = [2; 16];
    const C: DeviceId = [3; 16];
    const D: DeviceId = [4; 16];

    fn admin() -> AdminKey {
        AdminKey::from_bytes([7; 32])
    }

    fn anchor() -> Anchor {
        Anchor {
            genesis_id: G,
            genesis_dpk: keys(1).dpk(),
            admin_pk: Some(admin().public()),
        }
    }

    /// How an op is signed.
    #[derive(Clone, Copy, PartialEq)]
    enum Sig {
        Admin,
        None,
        Other,
    }

    fn sign(mut o: Op, how: Sig) -> Op {
        let key = match how {
            Sig::None => return o,
            Sig::Admin => admin(),
            Sig::Other => AdminKey::from_bytes([8; 32]),
        };
        let sig = Some(key.sign(&o.admin_message().unwrap()));
        match &mut o.body {
            OpBody::DeviceAdd { admin_sig, .. } | OpBody::DeviceRemove { admin_sig, .. } => {
                *admin_sig = sig;
            }
            _ => unreachable!(),
        }
        o
    }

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

    // keys(n) is the key of device [n; 16].
    fn add_s(dev: DeviceId, seq: u64, ms: u64, who: DeviceId, k: u8, how: Sig) -> (Op, [u8; 32]) {
        let body = OpBody::DeviceAdd {
            record: record_for(&keys(k), who),
            admin_sig: None,
        };
        (sign(op(dev, seq, ms, body), how), keys(dev[0]).dpk())
    }

    fn add(dev: DeviceId, seq: u64, ms: u64, who: DeviceId, k: u8) -> (Op, [u8; 32]) {
        add_s(dev, seq, ms, who, k, Sig::Admin)
    }

    fn rm_s(
        dev: DeviceId,
        seq: u64,
        ms: u64,
        who: DeviceId,
        cutoff: u64,
        lost: bool,
        how: Sig,
    ) -> (Op, [u8; 32]) {
        let body = OpBody::DeviceRemove {
            device_id: who,
            cutoff,
            lost,
            admin_sig: None,
        };
        (sign(op(dev, seq, ms, body), how), keys(dev[0]).dpk())
    }

    fn rm(dev: DeviceId, seq: u64, ms: u64, who: DeviceId, cutoff: u64) -> (Op, [u8; 32]) {
        rm_s(dev, seq, ms, who, cutoff, false, Sig::Admin)
    }

    fn replay_with(a: &Anchor, ops: &[(Op, [u8; 32])]) -> Registry {
        let refs: Vec<(&Op, &[u8; 32])> = ops.iter().map(|(o, d)| (o, d)).collect();
        Registry::replay(a, &refs)
    }

    fn replay(ops: &[(Op, [u8; 32])]) -> Registry {
        replay_with(&anchor(), ops)
    }

    fn base() -> Vec<(Op, [u8; 32])> {
        vec![
            add_s(G, 1, 10, G, 1, Sig::None),
            add(G, 2, 20, B, 2),
            add(G, 3, 21, C, 3),
        ]
    }

    #[test]
    fn adds_make_devices_known_and_order_of_input_is_irrelevant() {
        let ops = vec![
            add_s(G, 1, 10, G, 1, Sig::None),
            add(G, 2, 20, B, 2),
            add(B, 1, 30, C, 3),
        ];
        let r = replay(&ops);
        assert_eq!(r.active(), vec![G, B, C]);
        assert_eq!(r.dpk(&B), Some(keys(2).dpk()));
        assert!(r.is_known(&C) && r.is_trusted(&C) && !r.is_removed(&C));
        let mut rev = ops.clone();
        rev.reverse();
        assert_eq!(replay(&rev), r);
    }

    #[test]
    fn unsigned_and_wrongly_signed_adds_are_ignored_but_genesis_self_add_is_exempt() {
        let r = replay(&[
            add_s(G, 1, 10, G, 1, Sig::None),
            add_s(G, 2, 20, B, 2, Sig::None),
            add_s(G, 3, 21, C, 3, Sig::Other),
        ]);
        assert!(r.is_active(&G));
        assert!(
            r.get(&G).unwrap().record.is_some(),
            "the genesis self-add counts"
        );
        assert!(r.get(&B).is_none() && r.get(&C).is_none());
        // A signature lifted from another op (different seq) is no signature.
        let (mut lifted, dpk) = add(G, 2, 20, B, 2);
        lifted.seq = 3;
        let r = replay(&[add_s(G, 1, 10, G, 1, Sig::None), (lifted, dpk)]);
        assert!(!r.is_known(&B));
        // The exemption is for seq 1 only.
        let r = replay(&[add_s(G, 2, 10, G, 1, Sig::None)]);
        assert!(r.get(&G).unwrap().record.is_none());
    }

    #[test]
    fn unsigned_and_wrongly_signed_removes_are_ignored() {
        let mut ops = base();
        ops.push(rm_s(G, 4, 30, B, 0, false, Sig::None));
        ops.push(rm_s(G, 5, 31, C, 0, true, Sig::Other));
        let r = replay(&ops);
        assert_eq!(r.active(), vec![G, B, C]);
        assert_eq!(r.cut_all(&B), None);
        assert!(!r.lost(&C));
    }

    #[test]
    fn a_vault_without_an_admin_key_changes_no_devices() {
        let a = Anchor {
            admin_pk: None,
            ..anchor()
        };
        let mut ops = base();
        ops.push(rm(G, 4, 30, G, 0));
        let r = replay_with(&a, &ops);
        assert_eq!(r.active(), vec![G]);
        assert!(!r.is_removed(&G));
    }

    #[test]
    fn unknown_author_ops_are_ignored() {
        let r = replay(&[add(B, 1, 10, C, 3), add_s(G, 1, 5, G, 1, Sig::None)]);
        assert!(!r.is_active(&C));
        assert!(r.is_active(&G));
    }

    #[test]
    fn wrong_dpk_for_author_is_ignored() {
        let (o, _) = add(G, 2, 20, B, 2);
        let r = replay(&[add_s(G, 1, 10, G, 1, Sig::None), (o, keys(9).dpk())]);
        assert!(!r.is_active(&B));
    }

    #[test]
    fn a_remove_counts_even_from_a_removed_author() {
        let mut ops = base();
        ops.push(rm(G, 4, 30, B, 1)); // B accepted up to seq 1
        ops.push(rm(B, 5, 5, C, 9)); // B's seq 5 is past its cut_all, back-dated HLC
        let r = replay(&ops);
        assert!(r.is_removed(&B) && r.is_removed(&C));
        assert!(!r.is_active(&C));
        assert_eq!(r.cut_all(&C), Some(9));
        assert_eq!(r.cut(&C), None, "a late remove never retracts edits");
        assert!(r.accepts(&C, &keys(3).dpk(), 1000));
        assert!(!r.accepts_strict(&C, &keys(3).dpk(), 10));
    }

    #[test]
    fn concurrent_removes_take_the_min_cutoff() {
        let mut ops = base();
        ops.push(rm(G, 4, 30, C, 5));
        ops.push(rm(B, 1, 31, C, 9));
        let r = replay(&ops);
        assert_eq!(r.cut(&C), Some(5));
        assert_eq!(r.cut_all(&C), Some(5));
        assert!(!r.is_active(&C));
        assert!(r.accepts(&C, &keys(3).dpk(), 5));
        assert!(!r.accepts(&C, &keys(3).dpk(), 6));
        assert!(r.accepts(&B, &keys(2).dpk(), 1000));
        let mut flipped = ops.clone();
        flipped.reverse();
        assert_eq!(replay(&flipped), r);
    }

    #[test]
    fn in_removes_cut_and_late_removes_only_deactivate() {
        let mut ops = base();
        ops.push(add(G, 4, 22, D, 4));
        ops.push(rm(G, 5, 30, B, 1)); // B accepted up to seq 1
        ops.push(rm(B, 1, 31, C, 7)); // in: seq 1 <= 1
        ops.push(rm(B, 2, 32, D, 7)); // late: seq 2 > 1
        let r = replay(&ops);
        assert_eq!((r.cut(&C), r.cut_all(&C)), (Some(7), Some(7)));
        assert_eq!((r.cut(&D), r.cut_all(&D)), (None, Some(7)));
        assert!(r.is_removed(&D) && !r.is_active(&D));
    }

    #[test]
    fn cut_differs_from_cut_all_when_a_late_remove_is_lower() {
        let mut ops = base();
        ops.push(rm(G, 4, 30, B, 1));
        ops.push(rm(G, 5, 31, C, 9)); // in
        ops.push(rm(B, 2, 32, C, 3)); // late, lower
        let r = replay(&ops);
        assert_eq!(r.cut(&C), Some(9));
        assert_eq!(r.cut_all(&C), Some(3));
        let k = keys(3).dpk();
        assert!(r.accepts(&C, &k, 9) && !r.accepts(&C, &k, 10));
        assert!(r.accepts_strict(&C, &k, 3) && !r.accepts_strict(&C, &k, 4));
    }

    #[test]
    fn mutual_removal_removes_both_and_neither_has_a_cut() {
        let mut ops = base();
        ops.push(rm(B, 3, 40, C, 0)); // C's VV entry for B's remove was lower than its seq
        ops.push(rm(C, 3, 41, B, 2));
        let r = replay(&ops);
        assert!(r.is_removed(&B) && r.is_removed(&C));
        assert!(!r.is_active(&B) && !r.is_active(&C));
        assert_eq!((r.cut(&B), r.cut(&C)), (None, None));
        assert!(r.accepts(&B, &keys(2).dpk(), 1000) && r.accepts(&C, &keys(3).dpk(), 1000));
        assert!(r.is_active(&G));
    }

    #[test]
    fn a_removed_devices_add_past_cut_all_is_untrusted() {
        // Y (C) is removed by G with cut_all 0; Y's remove of B is late (so B has no cut), and
        // B's admin-signed add of D at seq 5 is past B's cut_all of 1: known, never trusted.
        let mut ops = base();
        ops.push(rm(G, 4, 30, C, 0));
        ops.push(rm(C, 1, 31, B, 1));
        ops.push(add(B, 5, 32, D, 4));
        let r = replay(&ops);
        assert_eq!((r.cut(&B), r.cut_all(&B)), (None, Some(1)));
        assert!(r.is_known(&D));
        assert!(!r.is_trusted(&D) && !r.is_active(&D));
        // A removed author whose cut covers the add keeps D trusted.
        let mut ops = base();
        ops.push(rm(G, 4, 30, B, 5));
        ops.push(add(B, 5, 32, D, 4));
        assert!(replay(&ops).is_active(&D));
    }

    #[test]
    fn removal_is_permanent_and_the_first_add_fixes_the_dpk() {
        let mut ops = base();
        ops.push(rm(G, 4, 30, B, 0));
        ops.push(add(G, 5, 40, B, 7)); // after the remove: B stays removed, DPK unchanged
        ops.push(add(G, 6, 42, C, 8)); // second add: ignored
        let r = replay(&ops);
        assert!(!r.is_active(&B));
        assert_eq!(r.dpk(&B), Some(keys(2).dpk()));
        assert_eq!(r.dpk(&C), Some(keys(3).dpk()));
    }

    #[test]
    fn a_remove_of_an_unknown_device_keeps_it_unknown() {
        let mut ops = base();
        ops.push(rm_s(G, 4, 30, D, 0, true, Sig::Admin));
        let r = replay(&ops);
        assert!(!r.is_known(&D) && r.is_removed(&D) && r.lost(&D));
        assert!(!r.is_active(&D));
    }

    #[test]
    fn genesis_anchor_cannot_be_replaced() {
        let r = replay(&[add_s(G, 1, 10, G, 5, Sig::None)]);
        assert_eq!(r.dpk(&G), Some(keys(1).dpk()));
        assert!(r.get(&G).unwrap().record.is_none());
        let r = replay(&[add(G, 2, 10, G, 5)]);
        assert_eq!(r.dpk(&G), Some(keys(1).dpk()));
    }

    #[test]
    fn shuffled_input_gives_the_same_registry() {
        let mut ops = base();
        ops.push(add(G, 4, 22, D, 4));
        ops.push(rm(G, 5, 30, B, 1));
        ops.push(rm(B, 1, 31, C, 7));
        ops.push(rm(B, 2, 32, D, 7));
        ops.push(add(C, 1, 33, [9; 16], 9));
        let want = replay(&ops);
        for rot in 1..ops.len() {
            let mut v = ops.clone();
            v.rotate_left(rot);
            assert_eq!(replay(&v), want);
            v.reverse();
            assert_eq!(replay(&v), want);
        }
    }
}
