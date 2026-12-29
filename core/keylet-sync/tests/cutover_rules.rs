//! ADR 0013 clean cutover, step 3b: one targeted test per rule built here (CU3–CU9, CU6b, C8,
//! V1, V2, V4, V6, V7), the build tests B-T4, B-T5, B-T7 and B-T14, and the real-signature paths
//! (op v3 bodies, ingest with pending records, the snapshot object, embedded-removal checks).
//! The property tests are in `cutover_props.rs`.

use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AdminKeyQ, DeviceId, DeviceKeys, DevicePqKey, ItemId, Olk, VaultId, VaultKey,
    XWingKeyPair,
};
use keylet_sync::cutover::{
    Cutover, Decision, EmbeddedCheck, GENESIS_HLC_SLACK_MS, OldKeys, OldRemovalCheck, OldView,
};
use keylet_sync::op::{Op, OpBody, PurgeScope, seal_record};
use keylet_sync::qbody::{CarryWrite, QBody, QRec, QSnapshot, RemoveOrigin, verify_qrecord};
use keylet_sync::qchain::{ChainId, GenesisBody, Invitee, QGenesis, QKeys, QSignerKeys, QSlot};
use keylet_sync::qreg::{ChainInfo, InviteeKeys, QReg};
use keylet_sync::state::SecretValue;
use keylet_sync::{Error, Hlc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const NOW: u64 = 1_800_000_000_000;

struct Dev {
    id: DeviceId,
    keys: DeviceKeys,
    pq: DevicePqKey,
    fresh: XWingKeyPair,
}

fn dev(n: u8) -> Dev {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    Dev {
        id: [n; 16],
        keys: DeviceKeys::from_secret_bytes(&b),
        pq: DevicePqKey::from_seed(&[n.wrapping_add(100); 32]),
        fresh: XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]),
    }
}

impl Dev {
    fn qkeys(&self) -> QKeys {
        QKeys::new(&self.pq, self.fresh.public())
    }
    fn fp(&self) -> [u8; 32] {
        self.qkeys().fingerprint()
    }
    fn old_keys(&self) -> OldKeys {
        OldKeys {
            dpk: self.keys.dpk(),
            dkpk: self.keys.dkpk().as_bytes().to_vec(),
        }
    }
    fn row(&self) -> InviteeKeys {
        InviteeKeys {
            dpk: self.keys.dpk(),
            dkpk: self.keys.dkpk().as_bytes().to_vec(),
        }
    }
}

fn id(n: u8) -> DeviceId {
    [n; 16]
}

/// An embedded removal record here is just the target's id byte.
struct Byte;
impl EmbeddedCheck for Byte {
    fn removal_target(&self, r: &[u8]) -> Option<DeviceId> {
        (r.len() == 1).then(|| id(r[0]))
    }
}

fn info(tag: u8, author: u8, invited: &[u8], hlc_ms: u64, emb: &[u8]) -> ChainInfo {
    let a = dev(author);
    let mut invitees: BTreeMap<DeviceId, InviteeKeys> =
        invited.iter().map(|n| (id(*n), dev(*n).row())).collect();
    invitees.insert(a.id, a.row());
    ChainInfo {
        chain_id: Sha256::digest([tag]).into(),
        author: a.id,
        hlc: Hlc::from_ms(hlc_ms),
        invitees,
        author_key: a.fp(),
        author_dkpk: a.fresh.public().as_bytes().to_vec(),
        embedded: emb.iter().map(|b| vec![*b]).collect(),
        snapshot: QSnapshot {
            nonce: [tag; 32],
            writes: vec![],
            purged: vec![],
        }
        .reference(),
    }
}

fn rec(n: u8, seq: u64, body: QBody) -> QRec {
    QRec {
        author: id(n),
        seq,
        hlc: Hlc::from_ms(NOW + seq),
        key: dev(n).fp(),
        epoch: 0,
        body,
    }
}
fn enrol(n: u8, seq: u64) -> QRec {
    rec(
        n,
        seq,
        QBody::Enrol {
            keys: dev(n).qkeys(),
        },
    )
}
fn remove(n: u8, seq: u64, target: u8, cutoff: u64, origin: RemoveOrigin) -> QRec {
    rec(
        n,
        seq,
        QBody::Remove {
            target: id(target),
            cutoff,
            origin,
            lost: false,
        },
    )
}
fn item(u: u8) -> ItemId {
    [u; 16]
}
fn put(n: u8, seq: u64, u: u8) -> QRec {
    rec(
        n,
        seq,
        QBody::ItemPut {
            item_id: item(u),
            writes: vec![(1, SecretValue::new(Value::Int(u as i128)))],
        },
    )
}
fn write(u: u8, by: u8, old: bool) -> CarryWrite {
    CarryWrite {
        item_id: item(u),
        field: 1,
        hlc: Hlc::from_ms(NOW - 1000 + u as u64),
        device: id(by),
        value: SecretValue::new(Value::Int(u as i128)),
        old,
    }
}

fn old_view(active: &[u8]) -> OldView {
    OldView {
        active: active.iter().map(|n| id(*n)).collect(),
        keys: active
            .iter()
            .map(|n| (id(*n), dev(*n).old_keys()))
            .collect(),
        ..Default::default()
    }
}

fn opened(me: u8, chains: &[&ChainInfo]) -> Cutover {
    let mut c = Cutover::new(id(me));
    for i in chains {
        c.open((*i).clone(), None, &Byte, NOW).unwrap();
    }
    c
}

fn records(rs: Vec<QRec>) -> BTreeMap<(DeviceId, u64), QRec> {
    rs.into_iter().map(|r| ((r.author, r.seq), r)).collect()
}

// ---- CU3: the q-registry ---------------------------------------------------------------------

#[test]
fn cu3_invitees_are_anchor_members_keyed_by_their_own_enrolment() {
    let i = info(1, 1, &[2, 3], NOW, &[]);
    let reg = QReg::replay(&i, &records(vec![enrol(2, 1)]));
    assert!(
        reg.active.contains(&id(1)),
        "the author is keyed by the genesis"
    );
    assert!(reg.active.contains(&id(2)));
    assert!(
        !reg.active.contains(&id(3)) && reg.trusted.contains(&id(3)),
        "an invitee without enrolment holds no key"
    );
    // An enrolment by a non-invitee counts for nothing.
    let reg = QReg::replay(&i, &records(vec![enrol(4, 1)]));
    assert!(!reg.known.contains(&id(4)) && !reg.claimed.contains_key(&id(4)));
}

#[test]
fn c8_two_enrolled_keys_mean_no_key() {
    let i = info(1, 1, &[2], NOW, &[]);
    let other = QKeys::new(&DevicePqKey::from_seed(&[9; 32]), dev(2).fresh.public());
    let second = QRec {
        key: other.fingerprint(),
        ..rec(2, 2, QBody::Enrol { keys: other })
    };
    let reg = QReg::replay(&i, &records(vec![enrol(2, 1), second, put(2, 3, 7)]));
    assert!(!reg.keyed.contains_key(&id(2)) && !reg.active.contains(&id(2)));
    let one = records(vec![enrol(2, 1), put(2, 3, 7)]);
    assert!(
        QReg::replay(&i, &one)
            .content(None, &one)
            .live_items()
            .contains(&item(7))
    );
    let both = records(vec![
        enrol(2, 1),
        QRec {
            key: QKeys::new(&DevicePqKey::from_seed(&[9; 32]), dev(2).fresh.public()).fingerprint(),
            ..rec(
                2,
                2,
                QBody::Enrol {
                    keys: QKeys::new(&DevicePqKey::from_seed(&[9; 32]), dev(2).fresh.public()),
                },
            )
        },
        put(2, 3, 7),
    ]);
    assert!(
        QReg::replay(&i, &both)
            .content(None, &both)
            .live_items()
            .is_empty(),
        "C8: its content is void"
    );
    // The same key enrolled twice (a relay re-enrolling) is still one key.
    let reg = QReg::replay(&i, &records(vec![enrol(2, 1), enrol(2, 2)]));
    assert_eq!(reg.keyed.get(&id(2)), Some(&dev(2).fp()));
}

#[test]
fn cu3_removes_count_whoever_and_whenever_content_takes_the_strict_cutoff() {
    let i = info(1, 1, &[2, 3], NOW, &[]);
    // 1 removes 2 at cutoff 2; 2 (removed) removes 3 late at seq 5: still counts (ADR 0003 DoS limit).
    let rs = records(vec![
        enrol(2, 1),
        put(2, 2, 5),
        put(2, 3, 6),
        enrol(3, 1),
        remove(1, 1, 2, 2, RemoveOrigin::Chain(i.chain_id)),
        remove(2, 4, 3, 0, RemoveOrigin::Chain(i.chain_id)),
    ]);
    let reg = QReg::replay(&i, &rs);
    assert_eq!(reg.cut.get(&id(2)), Some(&2));
    assert_eq!(
        reg.cut.get(&id(3)),
        Some(&0),
        "a removed device's late remove counts"
    );
    let live = reg.content(None, &rs).live_items();
    assert!(
        live.contains(&item(5)) && !live.contains(&item(6)),
        "content past the cutoff is void"
    );
}

#[test]
fn cu3_adds_known_without_cutoffs_trusted_only_within() {
    let i = info(1, 1, &[2], NOW, &[]);
    let d8 = dev(8);
    let add = |seq| {
        rec(
            2,
            seq,
            QBody::Add {
                device_id: id(8),
                dpk: d8.keys.dpk(),
                keys: d8.qkeys(),
                meta: vec![],
            },
        )
    };
    let rs = records(vec![
        enrol(2, 1),
        remove(1, 1, 2, 1, RemoveOrigin::Chain(i.chain_id)),
        add(2),
    ]);
    let reg = QReg::replay(&i, &rs);
    assert!(reg.known.contains(&id(8)), "M15: knownness has no cutoffs");
    assert!(
        !reg.trusted.contains(&id(8)),
        "an add past the author's cutoff gives no trust"
    );
    let rs = records(vec![enrol(2, 1), add(2)]);
    assert!(QReg::replay(&i, &rs).active.contains(&id(8)));
}

// ---- CU4, CU5, CU6b at enrolment ---------------------------------------------------------------

#[test]
fn cu4_cu5_cu6b_first_enrolment_writes() {
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let mut c = opened(2, &[&a]);
    let mut old = old_view(&[1, 2, 3]);
    old.own_removals = [id(4), id(9)].into(); // 9: a non-member removed just before the cutover
    old.removed = [id(4), id(5), id(9)].into();
    old.own_writes = vec![write(10, 2, true)];
    old.writes = vec![write(10, 2, true), write(11, 3, true)];
    old.own_purges = vec![QBody::ItemPurge { item_id: item(12) }];
    old.own_wipes = [id(4)].into();
    assert!(!c.crossed() && c.honours_old_control());
    let out = c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    assert!(matches!(out[0], QBody::Enrol { .. }));
    let carried: Vec<&CarryWrite> = out
        .iter()
        .flat_map(|b| {
            if let QBody::Carry { writes } = b {
                writes.iter().collect()
            } else {
                vec![]
            }
        })
        .collect();
    assert_eq!(carried.len(), 1, "CU5: only its own old content crosses");
    assert_eq!(carried[0].device, id(2));
    let removes: BTreeSet<DeviceId> = out
        .iter()
        .filter_map(|b| {
            if let QBody::Remove {
                target,
                cutoff: 0,
                origin: RemoveOrigin::Old,
                ..
            } = b
            {
                Some(*target)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        removes,
        [id(4), id(9)].into(),
        "CU4: own old removals, non-members too"
    );
    let taints: BTreeSet<DeviceId> = out
        .iter()
        .filter_map(|b| {
            if let QBody::Taint { target } = b {
                Some(*target)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        taints,
        [id(4), id(5), id(9)].into(),
        "CU6b: every removal in its old view"
    );
    assert!(
        out.contains(&QBody::ItemPurge { item_id: item(12) })
            && out.contains(&QBody::Wipe { target: id(4) }),
        "V7: own old purges and wipes cross"
    );
    assert!(
        c.crossed() && !c.honours_old_control(),
        "V4: old control ignored once crossed"
    );
    assert_eq!(
        c.frozen_view().unwrap().writes.len(),
        0,
        "V2: the frozen view keeps no content"
    );
}

#[test]
fn cu5_moving_carries_own_q_content_and_own_snapshot_only() {
    let a = info(1, 2, &[1, 3], NOW, &[]);
    let b = info(2, 3, &[1, 2], NOW + 10, &[]);
    let mut c = opened(2, &[&a, &b]);
    let old = old_view(&[1, 2, 3]);
    // 2 authored chain a with a snapshot holding 1's old write.
    c.put_snapshot(
        &a.chain_id,
        QSnapshot {
            nonce: [0; 32],
            writes: vec![write(20, 1, true)],
            purged: vec![],
        },
    );
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), true);
    for r in [
        put(2, 50, 21),
        enrol(1, 1),
        put(1, 2, 22),
        rec(
            2,
            51,
            QBody::Kit {
                rpk: dev(2).fresh.public().as_bytes().to_vec(),
                fpk: None,
            },
        ),
        rec(
            1,
            3,
            QBody::Kit {
                rpk: dev(1).fresh.public().as_bytes().to_vec(),
                fpk: None,
            },
        ),
    ] {
        c.insert(&a.chain_id, r);
    }
    let out = c.enrol(&old, &b.chain_id, &dev(2).qkeys(), false);
    let carried: BTreeSet<ItemId> = out
        .iter()
        .flat_map(|x| {
            if let QBody::Carry { writes } = x {
                writes.iter().map(|w| w.item_id).collect()
            } else {
                vec![]
            }
        })
        .collect();
    assert_eq!(
        carried,
        [item(20), item(21)].into(),
        "own q writes and its own snapshot, not 1's edit"
    );
    let kits = out
        .iter()
        .filter(|x| matches!(x, QBody::Kit { .. }))
        .count();
    assert_eq!(kits, 1, "V6: carries only a kit_set it wrote");
    assert!(out.contains(&QBody::Kit {
        rpk: dev(2).fresh.public().as_bytes().to_vec(),
        fpk: None,
    }));
}

// ---- CU6 list check, V2 frozen view (B-T5) ---------------------------------------------------

#[test]
fn cu6_list_check_and_embedded_removals() {
    let old = old_view(&[1, 2, 3]);
    let leaves_out = info(1, 1, &[2], NOW, &[]);
    let explained = info(2, 1, &[2], NOW, &[3]);
    let c = opened(2, &[&leaves_out, &explained]);
    assert!(!c.list_ok(&old, &leaves_out.chain_id) && c.level(&old, &leaves_out.chain_id) == 0);
    assert!(
        c.list_ok(&old, &explained.chain_id),
        "an embedded removal explains the omission"
    );
    // Every invite list of a chain it opened counts too: 4 is invited elsewhere.
    let other = info(3, 3, &[2, 4], NOW, &[]);
    let c = opened(2, &[&explained, &other]);
    assert!(!c.list_ok(&old, &explained.chain_id));
}

#[test]
fn bt5_v2_forged_old_add_after_crossing_changes_neither_list_check_nor_invite_list() {
    let a = info(1, 1, &[2], NOW, &[]);
    let mut c = opened(2, &[&a]);
    let old = old_view(&[1, 2]);
    let recs = c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    assert!(!recs.is_empty());
    // After crossing, a forged old device_add of 9 enters the live old view.
    let mut live = old_view(&[1, 2, 9]);
    live.removed.insert(id(1));
    assert!(
        c.list_ok(&live, &a.chain_id),
        "the list check reads the frozen view"
    );
    assert_eq!(
        c.level(&live, &a.chain_id),
        2,
        "an old removal after crossing taints nothing"
    );
    assert!(!c.candidates(&live).contains(&id(9)));
    c.insert(&a.chain_id, enrol(1, 1));
    c.insert(
        &a.chain_id,
        remove(2, 9, 1, 0, RemoveOrigin::Chain(a.chain_id)),
    );
    let plan = c.plan_recut(&live, [0; 32]).unwrap();
    assert!(
        !plan.invitees.contains_key(&id(9)),
        "nor the re-cut invite list"
    );
}

// ---- CU6b before crossing --------------------------------------------------------------------

#[test]
fn cu6b_author_removed_in_own_old_view_is_out_before_crossing_taint_is_fallback() {
    let mut old = old_view(&[1, 2, 3]);
    old.removed.insert(id(1));
    let a = info(1, 1, &[2, 3], NOW + 5, &[]);
    let b = info(2, 3, &[1, 2], NOW, &[]);
    let c = opened(2, &[&a, &b]);
    assert_eq!(c.level(&old, &a.chain_id), 0);
    assert_eq!(c.choose(&old), Decision::Move(b.chain_id));
    // A crossed device sees 1 only tainted (by 3's Taint on b): fallback, not out.
    let mut c = opened(2, &[&a, &b]);
    let clean = old_view(&[1, 2, 3]);
    c.enrol(&clean, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&b.chain_id, rec(3, 1, QBody::Taint { target: id(1) }));
    assert_eq!(c.level(&clean, &a.chain_id), 1);
    assert_eq!(c.level(&clean, &b.chain_id), 2);
    assert_eq!(
        c.choose(&clean),
        Decision::Move(b.chain_id),
        "preferred beats fallback"
    );
}

// ---- CU7 levels, order, re-cut ----------------------------------------------------------------

#[test]
fn cu7_order_levels_and_recut() {
    let old = old_view(&[1, 2, 3]);
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let b = info(2, 3, &[1, 2], NOW + 1, &[]);
    let mut c = opened(2, &[&a, &b]);
    assert_eq!(
        c.choose(&old),
        Decision::Move(b.chain_id),
        "higher (hlc, author, chain_id) wins"
    );
    c.enrol(&old, &b.chain_id, &dev(2).qkeys(), false);
    c.insert(&b.chain_id, enrol(2, 1));
    assert_eq!(c.choose(&old), Decision::Stay);
    // b's author removed natively with cutoff 3: b stays eligible.
    c.insert(&b.chain_id, enrol(1, 1));
    c.insert(
        &b.chain_id,
        remove(1, 2, 3, 3, RemoveOrigin::Chain(b.chain_id)),
    );
    assert_eq!(c.level(&old, &b.chain_id), 2);
    // ...but removed with cutoff 0 (or outside it): out; a is eligible, so move back.
    c.insert(
        &b.chain_id,
        remove(1, 3, 3, 0, RemoveOrigin::Chain(b.chain_id)),
    );
    assert_eq!(c.level(&old, &b.chain_id), 0);
    assert_eq!(c.choose(&old), Decision::Move(a.chain_id));
    // With a removed too (relayed from outside), nothing is eligible: re-cut.
    c.insert(&b.chain_id, remove(1, 4, 1, 0, RemoveOrigin::Old));
    assert_eq!(c.level(&old, &a.chain_id), 0);
    assert_eq!(c.choose(&old), Decision::Recut);
    let plan = c.plan_recut(&old, [1; 32]).unwrap();
    assert!(plan.needs_kit, "V6: a re-cut asks for a new Kit");
    assert_eq!(
        plan.invitees.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::new(),
        "1 and 3 are removed; 2 is the author"
    );
    // A device that sees its own removal never moves or re-cuts.
    c.insert(
        &b.chain_id,
        remove(1, 5, 2, 0, RemoveOrigin::Chain(b.chain_id)),
    );
    assert_eq!(c.choose(&old), Decision::Stay);
}

#[test]
fn cu7_uncrossed_device_with_no_eligible_chain_starts_from_old() {
    let mut old = old_view(&[1, 2]);
    old.removed.insert(id(1));
    let a = info(1, 1, &[2], NOW, &[]);
    let c = opened(2, &[&a]);
    assert_eq!(c.choose(&old), Decision::StartFromOld);
    let plan = c.plan_from_old(&old, [0; 32]);
    // Every invitee of a chain it opened is a candidate (CU6), so the author of a is invited;
    // the old removal behind it is embedded.
    assert_eq!(
        plan.invitees.keys().copied().collect::<BTreeSet<_>>(),
        [id(1)].into()
    );
    assert!(plan.needs_kit);
}

// ---- CU8 relays ------------------------------------------------------------------------------

#[test]
fn cu8_relays_removals_both_ways_and_enrols_first() {
    let old = old_view(&[1, 2, 3]);
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let b = info(2, 3, &[1, 2], NOW + 1, &[]);
    let mut c = opened(2, &[&a, &b]);
    c.enrol(&old, &b.chain_id, &dev(2).qkeys(), false);
    c.insert(&b.chain_id, enrol(2, 1));
    c.insert(&b.chain_id, enrol(1, 1));
    // 1 removed 3 natively on a at cutoff 4; 2 learned it through a, but not via b.
    c.insert(
        &a.chain_id,
        remove(1, 1, 3, 4, RemoveOrigin::Chain(a.chain_id)),
    );
    // 1 removed 9 (a non-member) on b: into a it goes, enrolling there first.
    c.insert(
        &b.chain_id,
        remove(1, 2, 9, 0, RemoveOrigin::Chain(b.chain_id)),
    );
    let relays: BTreeMap<ChainId, Vec<QBody>> =
        c.relays(&old, &dev(2).qkeys()).into_iter().collect();
    let into_a = &relays[&a.chain_id];
    assert!(
        matches!(into_a[0], QBody::Enrol { .. }),
        "enrols in a first (it holds no key there)"
    );
    let into_b = &relays[&b.chain_id];
    assert!(into_b.contains(&QBody::Remove {
        target: id(3),
        cutoff: 0,
        origin: RemoveOrigin::Chain(a.chain_id),
        lost: false
    }));
    // A removal native to b learned through a is relayed back into b with its own cutoff.
    c.insert(
        &a.chain_id,
        remove(1, 2, 1, 7, RemoveOrigin::Chain(b.chain_id)),
    );
    c.insert(&a.chain_id, enrol(2, 1));
    let relays: BTreeMap<ChainId, Vec<QBody>> =
        c.relays(&old, &dev(2).qkeys()).into_iter().collect();
    assert!(relays[&b.chain_id].contains(&QBody::Remove {
        target: id(1),
        cutoff: 7,
        origin: RemoveOrigin::Chain(b.chain_id),
        lost: false
    }));
    // Once relayed, nothing more to relay into b.
    for (n, body) in relays[&b.chain_id].iter().enumerate() {
        c.insert(&b.chain_id, rec(2, 20 + n as u64, body.clone()));
    }
    let relays: BTreeMap<ChainId, Vec<QBody>> =
        c.relays(&old, &dev(2).qkeys()).into_iter().collect();
    assert!(!relays.contains_key(&b.chain_id));
}

// ---- CU9 provenance ----------------------------------------------------------------------------

#[test]
fn cu9_q_writes_of_a_cutoff_0_device_are_void_wherever_they_come_from() {
    let i = info(1, 1, &[2, 3], NOW, &[]);
    let snap = QSnapshot {
        nonce: [0; 32],
        writes: vec![write(30, 3, false), write(31, 3, true)],
        purged: vec![],
    };
    let rs = records(vec![
        enrol(2, 1),
        rec(
            2,
            2,
            QBody::Carry {
                writes: vec![write(32, 3, false)],
            },
        ),
        remove(2, 3, 3, 0, RemoveOrigin::Chain(i.chain_id)),
    ]);
    let live = QReg::replay(&i, &rs).content(Some(&snap), &rs).live_items();
    assert_eq!(
        live,
        [item(31)].into(),
        "q-chain writes by 3 void; its old-chain write keeps old cuts"
    );
}

// ---- V6 kit_set ---------------------------------------------------------------------------------

#[test]
fn v6_kit_counts_only_under_its_setter_and_is_void_once_removed() {
    let i = info(1, 1, &[2], NOW, &[]);
    let kit = |n: u8, seq| {
        rec(
            n,
            seq,
            QBody::Kit {
                rpk: dev(n).fresh.public().as_bytes().to_vec(),
                fpk: None,
            },
        )
    };
    let rs = records(vec![enrol(2, 1), kit(1, 1), kit(2, 2)]);
    assert_eq!(
        QReg::replay(&i, &rs).kit.map(|k| k.0),
        Some(id(2)),
        "the latest kit_set"
    );
    let rs = records(vec![
        enrol(2, 1),
        kit(1, 1),
        kit(2, 2),
        remove(1, 2, 2, 9, RemoveOrigin::Chain(i.chain_id)),
    ]);
    assert_eq!(
        QReg::replay(&i, &rs).kit.map(|k| k.0),
        Some(id(1)),
        "void once its setter is removed, at any cutoff"
    );
    let rs = records(vec![
        enrol(2, 1),
        kit(2, 2),
        remove(1, 2, 2, 9, RemoveOrigin::Chain(i.chain_id)),
    ]);
    assert_eq!(
        QReg::replay(&i, &rs).kit,
        None,
        "no Kit until the owner makes a new one (N6)"
    );
}

// ---- V7 purges and wipes (B-T14) ---------------------------------------------------------------

#[test]
fn bt14_purge_on_a_losing_chain_reaches_the_winner_and_a_straggler_carry_stays_purged() {
    let old = old_view(&[1, 2, 3]);
    let lose = info(1, 1, &[2, 3], NOW, &[]);
    let win = info(2, 3, &[1, 2], NOW + 1, &[]);
    let mut c = opened(2, &[&lose, &win]);
    c.enrol(&old, &win.chain_id, &dev(2).qkeys(), false);
    c.insert(&win.chain_id, enrol(2, 1));
    c.insert(
        &lose.chain_id,
        rec(1, 1, QBody::ItemPurge { item_id: item(40) }),
    );
    // A straggler (3) carries its own old copy of item 40 into the winner.
    c.insert(
        &win.chain_id,
        rec(
            3,
            1,
            QBody::Carry {
                writes: vec![write(40, 3, true)],
            },
        ),
    );
    assert!(
        c.chain(&win.chain_id)
            .unwrap()
            .content()
            .live_items()
            .contains(&item(40))
    );
    let relays: BTreeMap<ChainId, Vec<QBody>> =
        c.relays(&old, &dev(2).qkeys()).into_iter().collect();
    let purge = QBody::ItemPurge { item_id: item(40) };
    assert!(
        relays[&win.chain_id].contains(&purge),
        "V7: the purge relays like a removal"
    );
    c.insert(&win.chain_id, rec(2, 2, purge.clone()));
    assert!(
        !c.chain(&win.chain_id)
            .unwrap()
            .content()
            .live_items()
            .contains(&item(40)),
        "the carried item stays purged"
    );
    // A later carry of the same item can't bring it back.
    c.insert(
        &win.chain_id,
        rec(
            3,
            2,
            QBody::Carry {
                writes: vec![write(40, 3, false)],
            },
        ),
    );
    assert!(
        !c.chain(&win.chain_id)
            .unwrap()
            .content()
            .live_items()
            .contains(&item(40))
    );
}

#[test]
fn v7_relay_is_blocked_only_by_a_counting_copy() {
    let old = old_view(&[1, 2, 3]);
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let b = info(2, 3, &[1, 2], NOW + 1, &[]);
    let mut c = opened(2, &[&a, &b]);
    c.enrol(&old, &b.chain_id, &dev(2).qkeys(), false);
    c.insert(&b.chain_id, enrol(2, 1));
    c.insert(&b.chain_id, enrol(1, 1));
    c.insert(&a.chain_id, rec(1, 1, QBody::Wipe { target: id(9) }));
    // b holds a copy by 1, but 1 is cut on b before it: that copy doesn't count.
    c.insert(
        &b.chain_id,
        remove(3, 1, 1, 1, RemoveOrigin::Chain(b.chain_id)),
    );
    c.insert(&b.chain_id, rec(1, 2, QBody::Wipe { target: id(9) }));
    let relays: BTreeMap<ChainId, Vec<QBody>> =
        c.relays(&old, &dev(2).qkeys()).into_iter().collect();
    assert!(relays[&b.chain_id].contains(&QBody::Wipe { target: id(9) }));
}

#[test]
fn v4_wipe_on_q_executes_once_it_counts() {
    let a = info(1, 1, &[2], NOW, &[]);
    let mut c = opened(2, &[&a]);
    c.insert(&a.chain_id, rec(1, 1, QBody::Wipe { target: id(2) }));
    assert!(c.wiped_on_q());
}

// ---- V1 invite keys (B-T4) ---------------------------------------------------------------------

#[test]
fn bt4_v1_crossed_recut_seals_to_enrolment_keys_and_ignores_later_dkpk_swaps() {
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let mut c = opened(2, &[&a]);
    let old = old_view(&[1, 2, 3, 4]);
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&a.chain_id, enrol(3, 1));
    // After crossing, a forged old device_add swaps 3's and 4's DKPK in the live view.
    let mut live = old.clone();
    live.keys.insert(id(3), dev(13).old_keys());
    live.keys.insert(id(4), dev(14).old_keys());
    let k3 = c.invite_keys(&live, &id(3)).unwrap();
    assert_eq!(
        k3.dkpk,
        dev(3).fresh.public().as_bytes().to_vec(),
        "an enrolled device: its enrolment's DKPK"
    );
    assert_eq!(
        k3.dpk,
        dev(3).keys.dpk(),
        "and its DPK from the genesis table"
    );
    let k4 = c.invite_keys(&live, &id(4)).unwrap();
    assert_eq!(
        k4.dkpk,
        dev(4).keys.dkpk().as_bytes().to_vec(),
        "never enrolled: the frozen view's key"
    );
    // 1 (the author) is keyed by the genesis.
    assert_eq!(c.invite_keys(&live, &id(1)).unwrap().dkpk, a.author_dkpk);
    // Before crossing, the live view is the source (R1 legacy).
    let fresh = opened(2, &[&a]);
    assert_eq!(
        fresh.invite_keys(&live, &id(4)).unwrap().dkpk,
        dev(14).keys.dkpk().as_bytes().to_vec()
    );
}

// ---- B-T7 genesis HLC cap ----------------------------------------------------------------------

#[test]
fn bt7_genesis_hlc_beyond_now_plus_24h_is_refused() {
    let mut c = Cutover::new(id(2));
    let ok = info(1, 1, &[2], NOW + GENESIS_HLC_SLACK_MS, &[]);
    assert!(c.open(ok, None, &Byte, NOW).is_ok());
    let far = info(2, 1, &[2], NOW + GENESIS_HLC_SLACK_MS + 1, &[]);
    assert!(matches!(
        c.open(far, None, &Byte, NOW),
        Err(Error::Malformed(_))
    ));
    assert_eq!(c.opened().count(), 1);
}

// ---- real signatures: bodies, ingest, snapshot, embedded removals -------------------------------

fn ask() -> AdminKeyQ {
    AdminKeyQ::from_bytes(&[0x55; 32], &V)
}

fn genesis(author: &Dev, others: &[&Dev], snapshot: &QSnapshot) -> QGenesis {
    let mut invitees: Vec<Invitee> = others
        .iter()
        .chain([&author])
        .map(|d| Invitee {
            device_id: d.id,
            dpk: d.keys.dpk(),
            dkpk: d.keys.dkpk().as_bytes().to_vec(),
        })
        .collect();
    invitees.sort_by_key(|i| i.device_id);
    let a = ask();
    let body = GenesisBody {
        vault_id: V,
        hlc: Hlc::from_ms(NOW),
        author: author.id,
        apk_q: a.public(),
        author_keys: author.qkeys(),
        invitees,
        snapshot: snapshot.reference(),
        removals: vec![],
    };
    QGenesis::sign(body, &a, &author.keys, &author.pq).unwrap()
}

fn slot(g: &QGenesis, d: &Dev, seq: u64) -> QSlot {
    QSlot {
        chain_id: g.chain_id(),
        epoch: 0,
        device_id: d.id,
        seq,
        hlc: Hlc::from_ms(NOW + seq),
    }
}

#[test]
fn op_v3_bodies_round_trip_under_real_signatures() {
    let (d1, d2, d8) = (dev(1), dev(2), dev(8));
    let snap = QSnapshot {
        nonce: [3; 32],
        writes: vec![],
        purged: vec![],
    };
    let g = genesis(&d1, &[&d2], &snap);
    let a = ask();
    let signer = QSignerKeys {
        dpk: d1.keys.dpk(),
        mldsa: d1.pq.public(),
    };
    let bodies = vec![
        QBody::Add {
            device_id: d8.id,
            dpk: d8.keys.dpk(),
            keys: d8.qkeys(),
            meta: vec![],
        },
        // Build note 3e-1: the joiner's sealed name rides in the add (key 3, admin block last).
        QBody::Add {
            device_id: d8.id,
            dpk: d8.keys.dpk(),
            keys: d8.qkeys(),
            meta: vec![0x5a; 40],
        },
        QBody::Remove {
            target: d2.id,
            cutoff: 4,
            origin: RemoveOrigin::Old,
            lost: false,
        },
        QBody::Remove {
            target: d2.id,
            cutoff: 0,
            origin: RemoveOrigin::Chain([9; 32]),
            lost: true,
        },
        QBody::Taint { target: d2.id },
        QBody::Wipe { target: d2.id },
        QBody::HistoryPurge {
            scope: PurgeScope::Items {
                floor: Hlc::from_ms(NOW),
                ids: vec![item(1), item(2)],
            },
        },
        QBody::Kit {
            rpk: d1.fresh.public().as_bytes().to_vec(),
            fpk: None,
        },
        // ADR 0013 Phase 4: FPK in the kit_set (key 1, admin block last).
        QBody::Kit {
            rpk: d1.fresh.public().as_bytes().to_vec(),
            fpk: Some(
                keylet_crypto::FrodoKeyPair::from_seed(&[0x46; keylet_crypto::FRODO_SEED_LEN])
                    .public()
                    .as_bytes()
                    .to_vec(),
            ),
        },
        QBody::ItemPut {
            item_id: item(5),
            writes: vec![(1, SecretValue::new(Value::Int(5)))],
        },
        QBody::ItemPurge { item_id: item(5) },
        QBody::Carry {
            writes: vec![write(6, 2, true), write(7, 1, false)],
        },
    ];
    for (n, b) in bodies.into_iter().enumerate() {
        let signed = b
            .sign(&slot(&g, &d1, n as u64 + 1), Some(&a), &d1.keys, &d1.pq)
            .unwrap();
        let r = verify_qrecord(g.body(), &g.chain_id(), &signed, &signer).unwrap();
        assert_eq!(r.body, b);
        assert_eq!(r.key, d1.fp());
        // Another chain's id, or another ASKq on an admin kind, is refused.
        assert!(verify_qrecord(g.body(), &[0; 32], &signed, &signer).is_err());
        if b.is_admin() {
            let wrong = b
                .sign(
                    &slot(&g, &d1, 99),
                    Some(&AdminKeyQ::from_bytes(&[0x56; 32], &V)),
                    &d1.keys,
                    &d1.pq,
                )
                .unwrap();
            assert!(verify_qrecord(g.body(), &g.chain_id(), &wrong, &signer).is_err());
        }
    }
    // An admin kind without ASKq can't be signed at all.
    assert!(
        QBody::Taint { target: d2.id }
            .sign(&slot(&g, &d1, 1), None, &d1.keys, &d1.pq)
            .is_err()
    );
}

#[test]
fn ingest_holds_records_until_their_key_arrives_and_checks_the_snapshot() {
    let (d1, d2, d3) = (dev(1), dev(2), dev(3));
    let snap = QSnapshot {
        nonce: [4; 32],
        writes: vec![write(1, 1, true)],
        purged: vec![item(2)],
    };
    let g = genesis(&d1, &[&d2, &d3], &snap);
    let a = ask();
    let mut c = Cutover::new(d3.id);
    c.open_genesis(&g, &Byte, NOW).unwrap();
    let cid = g.chain_id();
    let mut bad = snap.encode();
    bad[40] ^= 1;
    assert!(c.set_snapshot(&cid, &bad).is_err());
    c.set_snapshot(&cid, &snap.encode()).unwrap();
    let item_op = QBody::ItemPut {
        item_id: item(9),
        writes: vec![(1, SecretValue::new(Value::Int(9)))],
    }
    .sign(&slot(&g, &d2, 2), None, &d2.keys, &d2.pq)
    .unwrap();
    assert_eq!(
        c.ingest(&cid, &item_op).unwrap(),
        0,
        "no key for 2 yet: pending"
    );
    let en = QBody::Enrol { keys: d2.qkeys() }
        .sign(&slot(&g, &d2, 1), Some(&a), &d2.keys, &d2.pq)
        .unwrap();
    assert_eq!(
        c.ingest(&cid, &en).unwrap(),
        2,
        "the enrolment, then the pending record"
    );
    let author_op = QBody::ItemPut {
        item_id: item(8),
        writes: vec![(1, SecretValue::new(Value::Int(8)))],
    }
    .sign(&slot(&g, &d1, 1), None, &d1.keys, &d1.pq)
    .unwrap();
    assert_eq!(
        c.ingest(&cid, &author_op).unwrap(),
        1,
        "the author signs under its genesis keys"
    );
    let live = c.chain(&cid).unwrap().content().live_items();
    assert_eq!(live, [item(1), item(8), item(9)].into());
    assert!(c.reg(&cid).active.contains(&d2.id));
    // A forged op in 3's name (it never enrolled; no key) never counts.
    let forged = QBody::Remove {
        target: d2.id,
        cutoff: 0,
        origin: RemoveOrigin::Old,
        lost: false,
    }
    .sign(&slot(&g, &d3, 1), Some(&a), &dev(13).keys, &dev(13).pq)
    .unwrap();
    assert_eq!(c.ingest(&cid, &forged).unwrap(), 0);
    assert!(c.reg(&cid).cut.is_empty());
}

#[test]
fn embedded_removals_are_checked_against_the_old_chain() {
    let (d1, d2) = (dev(1), dev(2));
    let admin = AdminKey::from_bytes([7; 32]);
    let olk = Olk::derive(&VaultKey::from_bytes([9; 32]), &V, 1);
    let rm = |signer: &AdminKey, target: DeviceId| {
        let mut op = Op {
            vault_id: V,
            epoch: 1,
            device_id: d1.id,
            seq: 3,
            hlc: Hlc::from_ms(NOW),
            body: OpBody::DeviceRemove {
                device_id: target,
                cutoff: 0,
                lost: false,
                admin_sig: None,
            },
        };
        let sig = signer.sign(&op.admin_message().unwrap());
        if let OpBody::DeviceRemove { admin_sig, .. } = &mut op.body {
            *admin_sig = Some(sig);
        }
        seal_record(&olk, &d1.keys, &op).unwrap()
    };
    let view = OldView {
        keys: [(d1.id, d1.old_keys()), (d2.id, d2.old_keys())].into(),
        ..Default::default()
    };
    let check = OldRemovalCheck {
        vault_id: V,
        epoch: 1,
        olk: &olk,
        apk: admin.public(),
        view: &view,
    };
    assert_eq!(check.removal_target(&rm(&admin, [5; 16])), Some([5; 16]));
    assert_eq!(
        check.removal_target(&rm(&AdminKey::from_bytes([8; 32]), [5; 16])),
        None,
        "not admin-signed"
    );
    let stranger = OldView::default();
    let check2 = OldRemovalCheck {
        view: &stranger,
        ..check
    };
    assert_eq!(
        check2.removal_target(&rm(&admin, [5; 16])),
        None,
        "author unknown to the reader"
    );
    assert_eq!(check.removal_target(b"junk"), None);
}

#[test]
fn snapshot_object_is_canonical_and_bound_to_the_genesis() {
    let s = QSnapshot {
        nonce: [1; 32],
        writes: vec![write(1, 1, true), write(2, 2, false)],
        purged: vec![item(3), item(4)],
    };
    let b = s.encode();
    assert_eq!(QSnapshot::decode(&b).unwrap(), s);
    assert_eq!(QSnapshot::open(&b, &s.reference()).unwrap(), s);
    let other = QSnapshot {
        nonce: [2; 32],
        ..s.clone()
    };
    assert_ne!(
        other.reference().hash,
        s.reference().hash,
        "the nonce keeps the hash from confirming content"
    );
    assert!(QSnapshot::open(&other.encode(), &s.reference()).is_err());
    let unsorted = QSnapshot {
        purged: vec![item(4), item(3)],
        ..s
    };
    assert!(QSnapshot::decode(&unsorted.encode()).is_err());
}

/// ADR 0013 3f F2, fixed in 3g (owner answer O2). A thief who knows the password and is already
/// removed (cutoff 0) on the honest chain writes a new genesis inviting an honest device and a
/// phantom device 9 whose keys it chose. The invite opens (the thief knows the password). CU6
/// and V1's third key source read invite lists only of chains whose author is not removed, so
/// 9 is no candidate, the honest chain keeps its level, nothing asks for a re-cut, and no plan
/// seals to the thief's keys. The removed author's chain still counts for its removals (CU8).
#[test]
fn f3_phantom_invitee_of_a_removed_authors_chain_is_ignored() {
    let old = old_view(&[1, 2, 3]);
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let mut c = opened(2, &[&a]);
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&a.chain_id, enrol(2, 1));
    // 1 removes the thief 3 with cutoff 0.
    c.insert(
        &a.chain_id,
        remove(1, 1, 3, 0, RemoveOrigin::Chain(a.chain_id)),
    );
    assert_eq!(c.choose(&old), Decision::Stay);
    let before = c.level(&old, &a.chain_id);
    // The removed thief's chain: invites 2 and a phantom 9.
    let t = info(9, 3, &[2, 9], NOW + 10, &[]);
    c.open(t.clone(), None, &Byte, NOW + 10).unwrap();
    assert_eq!(c.level(&old, &t.chain_id), 0, "its author is removed");
    assert!(
        !c.candidates(&old).contains(&id(9)),
        "a removed author's list makes no candidate"
    );
    assert_eq!(
        c.level(&old, &a.chain_id),
        before,
        "the honest chain passes CU6"
    );
    assert_eq!(c.choose(&old), Decision::Stay, "no re-cut is forced");
    assert_eq!(
        c.invite_keys(&old, &id(9)),
        None,
        "V1 takes no keys from a removed author's invitee table"
    );
    // Even a re-cut the owner asks for ("Reset vault keys") can't seal to the thief's keys.
    let plan = c.plan_recut(&old, [2; 32]).unwrap();
    assert!(!plan.invitees.contains_key(&id(9)));
    // The same chain by an author who is not removed still lists 9 (the rule is the author).
    let mut c2 = opened(2, &[&a]);
    c2.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c2.insert(&a.chain_id, enrol(2, 1));
    c2.open(t.clone(), None, &Byte, NOW + 10).unwrap();
    assert!(c2.candidates(&old).contains(&id(9)));
    assert_eq!(
        c2.invite_keys(&old, &id(9)).unwrap().dkpk,
        dev(9).row().dkpk
    );
}

/// O2 before crossing: a device that hasn't crossed lives on its old view; a thief removed there
/// (the usual case: a stolen device removed before the cutover) writes a genesis inviting a
/// phantom. The phantom makes no candidate, the honest chain stays acceptable, and a cutover
/// started from the old view seals nothing to the thief's keys.
#[test]
fn o2_phantom_invitee_of_an_author_removed_in_the_old_view_is_ignored_before_crossing() {
    let mut old = old_view(&[1, 2]);
    old.keys.insert(id(3), dev(3).old_keys());
    old.removed.insert(id(3));
    let a = info(1, 1, &[2], NOW, &[3]);
    let t = info(9, 3, &[2, 9], NOW + 10, &[]);
    let c = opened(2, &[&a, &t]);
    assert_eq!(c.level(&old, &t.chain_id), 0, "CU6b: its author is removed");
    assert!(!c.candidates(&old).contains(&id(9)));
    assert!(c.list_ok(&old, &a.chain_id));
    assert_eq!(c.choose(&old), Decision::Move(a.chain_id));
    assert_eq!(c.invite_keys(&old, &id(9)), None);
    let plan = c.plan_from_old(&old, [1; 32]);
    assert!(!plan.invitees.contains_key(&id(9)) && !plan.unsealable.contains(&id(9)));
}

/// O2, the other half: a removed author's list still vouches for devices the reader knows. Here
/// honest 1 wrote its chain before an (honest) removal; the thief 4 then removed honest 3 on the
/// old chain and writes a chain that leaves 3 out. 1's list is the reader's only evidence that 3
/// is a member: the thief's chain must still fail CU6. 1's list adds no phantom (9).
#[test]
fn o2_a_removed_authors_list_still_vouches_for_known_members() {
    let mut old = old_view(&[2, 4]);
    for n in [1, 3] {
        old.keys.insert(id(n), dev(n).old_keys());
        old.removed.insert(id(n));
    }
    let a = info(1, 1, &[2, 3, 4, 9], NOW, &[]);
    let t = info(4, 4, &[2], NOW + 10, &[]);
    let c = opened(2, &[&a, &t]);
    let cand = c.candidates(&old);
    assert!(cand.contains(&id(3)), "known to the old view, listed by 1");
    assert!(
        !cand.contains(&id(9)),
        "a phantom is never added by a removed author's list"
    );
    assert!(
        !c.list_ok(&old, &t.chain_id),
        "the thief's chain must explain leaving 3 out"
    );
    assert_eq!(c.level(&old, &t.chain_id), 0);
}

/// F6, crossed: a device on an honest chain opens a chain by a member nobody removed that also
/// invites a phantom (9) and leaves a member out. The phantom makes its own chain fail CU6 and
/// the other chain is out too, so CU7 would re-cut (and invite the phantom): the owner is asked
/// first. "Don't join" puts everything back: no candidate, no keys, no re-cut.
#[test]
fn f6_a_recut_waits_for_the_answer_and_dont_join_restores_the_chain() {
    let old = old_view(&[1, 2, 3]);
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let mut c = opened(2, &[&a]);
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&a.chain_id, enrol(2, 1));
    assert_eq!(c.choose(&old), Decision::Stay);
    let t = info(9, 3, &[2, 9], NOW + 10, &[]);
    c.open(t.clone(), None, &Byte, NOW + 10).unwrap();
    assert_eq!(
        c.level(&old, &a.chain_id),
        0,
        "the phantom counts as a candidate"
    );
    assert_eq!(c.unknown_invitees(&old, &t.chain_id), [id(9)].into());
    assert_eq!(
        c.choose(&old),
        Decision::Confirm(t.chain_id),
        "no silent re-cut"
    );
    assert!(
        c.answer(&old, &a.chain_id, false).is_err(),
        "nothing asked there"
    );
    c.answer(&old, &t.chain_id, false).unwrap();
    assert!(c.answer(&old, &t.chain_id, true).is_err(), "answered once");
    assert!(!c.candidates(&old).contains(&id(9)));
    assert_eq!(c.level(&old, &t.chain_id), 0);
    assert_eq!(c.level(&old, &a.chain_id), 2);
    assert_eq!(c.choose(&old), Decision::Stay);
    assert_eq!(c.invite_keys(&old, &id(9)), None);
    let plan = c.plan_recut(&old, [2; 32]).unwrap();
    assert!(!plan.invitees.contains_key(&id(9)) && !plan.unsealable.contains(&id(9)));
    // Nothing is relayed into the refused chain.
    assert!(
        c.relays(&old, &dev(2).qkeys())
            .iter()
            .all(|(x, _)| *x != t.chain_id)
    );
    // The answer is part of the persisted state.
    let back = Cutover::restore(id(2), c.parts());
    assert!(back.refused().contains(&t.chain_id));
}

/// F6: "known" is the old view plus devices keyed on the chain the device sits on (or on a
/// chain the owner confirmed), never the chain asked about. 5 joined the honest chain without
/// being in 2's old view: a later chain inviting it asks nothing; before 5 enrolled, it would.
#[test]
fn f6_devices_keyed_on_the_current_chain_are_known() {
    let old = old_view(&[1, 2]);
    let a = info(1, 1, &[2, 5], NOW, &[]);
    let r = info(7, 1, &[2, 5], NOW + 10, &[]);
    let mut c = opened(2, &[&a]);
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&a.chain_id, enrol(2, 1));
    c.open(r.clone(), None, &Byte, NOW + 10).unwrap();
    assert_eq!(c.unknown_invitees(&old, &r.chain_id), [id(5)].into());
    assert_eq!(c.choose(&old), Decision::Confirm(r.chain_id));
    c.insert(&a.chain_id, enrol(5, 1));
    assert!(c.unknown_invitees(&old, &r.chain_id).is_empty());
    assert_eq!(c.choose(&old), Decision::Move(r.chain_id));
    // An uncrossed device: only its old view counts; "Continue" makes the chain's invitees known.
    let mut u = opened(2, &[&r]);
    assert_eq!(u.choose(&old), Decision::Confirm(r.chain_id));
    u.answer(&old, &r.chain_id, true).unwrap();
    assert_eq!(u.choose(&old), Decision::Move(r.chain_id));
}

/// F6b: the forged-device split of build note F6, closed by "Remove this device". 1 crossed onto
/// its own chain before the forged old-chain add of 9 reached it; 2 saw the add first (9 is in
/// its old view), so 1's chain fails 2's list check and 2's chain invites 9. Refusing at 1 splits
/// them; 1 removes 9 on its chain instead. Then 1 moves to 2's chain (no unknown invitee left),
/// and at 2 the removal explains 1's chain's omission of 9 (both chains pass, the later wins).
#[test]
fn f6b_removing_the_forged_device_closes_the_split() {
    let old1 = old_view(&[1, 2]);
    let old2 = old_view(&[1, 2, 9]);
    let a = info(1, 1, &[2], NOW, &[]);
    let b = info(2, 2, &[1, 9], NOW + 10, &[]);
    // Device 1, crossed on a.
    let mut c1 = opened(1, &[&a]);
    c1.enrol(&old1, &a.chain_id, &dev(1).qkeys(), true);
    c1.open(b.clone(), None, &Byte, NOW + 10).unwrap();
    assert_eq!(c1.unknown_invitees(&old1, &b.chain_id), [id(9)].into());
    assert_eq!(c1.choose(&old1), Decision::Confirm(b.chain_id));
    assert!(c1.removal_offered(&old1, &b.chain_id));
    assert!(
        !c1.removal_offered(&old1, &a.chain_id),
        "nothing asked there"
    );
    // Device 2 refuses a (9 is a candidate a leaves out) and sits on b.
    let mut c2 = opened(2, &[&a, &b]);
    assert_eq!(c2.level(&old2, &a.chain_id), 0);
    assert_eq!(c2.choose(&old2), Decision::Move(b.chain_id));
    c2.enrol(&old2, &b.chain_id, &dev(2).qkeys(), true);
    // "Remove this device" at 1: a q device_remove on a (9 never wrote there: cutoff 0).
    let r = remove(
        1,
        1,
        9,
        c1.vv(&a.chain_id, &id(9)),
        RemoveOrigin::Chain(a.chain_id),
    );
    c1.insert(&a.chain_id, r.clone());
    assert!(c1.unknown_invitees(&old1, &b.chain_id).is_empty());
    assert!(
        !c1.removal_offered(&old1, &b.chain_id),
        "nothing to ask any more"
    );
    assert_eq!(c1.choose(&old1), Decision::Move(b.chain_id));
    // The removal reaches 2 through a; 2 stays on b, and a no longer fails its list check.
    c2.insert(&a.chain_id, r);
    assert!(c2.removed_anywhere().contains(&id(9)));
    assert_eq!(c2.level(&old2, &a.chain_id), 2);
    assert_eq!(c2.choose(&old2), Decision::Stay);
    // 1 moves and relays the removal into b, where 9 is then removed for every member.
    c1.enrol(&old1, &b.chain_id, &dev(1).qkeys(), false);
    let relays = c1.relays(&old1, &dev(1).qkeys());
    assert!(relays.iter().any(|(x, bodies)| {
        *x == b.chain_id
            && bodies
                .iter()
                .any(|q| matches!(q, QBody::Remove { target, .. } if *target == id(9)))
    }));
}

/// F6b: where "Remove this device" is offered. A crossed device removes on the chain it sits
/// on, so only while it is active there. A device that hasn't crossed has nowhere to remove the
/// device but the chain asked about: only when the question is a move there (it joins, then
/// removes), not when it would start a chain from its old view.
#[test]
fn f6b_removal_is_offered_on_a_move_or_once_crossed() {
    let old = old_view(&[1, 2, 3]);
    // Uncrossed, the question is a move to r.
    let r = info(7, 1, &[2, 3, 5], NOW + 10, &[]);
    let u = opened(2, &[&r]);
    assert_eq!(u.choose(&old), Decision::Confirm(r.chain_id));
    assert!(u.removal_offered(&old, &r.chain_id));
    // Uncrossed, the question comes before a start: t leaves 1 out (list check fails), so 2
    // would start from its old view, and t's unknown invitee would be a candidate.
    let t = info(8, 3, &[2, 5], NOW + 10, &[]);
    let s = opened(2, &[&t]);
    assert_eq!(s.level(&old, &t.chain_id), 0);
    assert_eq!(s.choose(&old), Decision::Confirm(t.chain_id));
    assert!(!s.removal_offered(&old, &t.chain_id));
    // Crossed and active: offered for a re-cut question too (the F6 re-cut case).
    let a = info(1, 1, &[2, 3], NOW, &[]);
    let mut c = opened(2, &[&a]);
    c.enrol(&old, &a.chain_id, &dev(2).qkeys(), false);
    c.insert(&a.chain_id, enrol(2, 1));
    let p = info(9, 3, &[2, 9], NOW + 10, &[]);
    c.open(p.clone(), None, &Byte, NOW + 10).unwrap();
    assert_eq!(c.choose(&old), Decision::Confirm(p.chain_id));
    assert!(c.removal_offered(&old, &p.chain_id));
    // Removed on its own chain: nowhere to write a removal.
    c.insert(
        &a.chain_id,
        remove(1, 1, 2, 1, RemoveOrigin::Chain(a.chain_id)),
    );
    assert!(!c.removal_offered(&old, &p.chain_id));
}

// ---- Build note 1.6d: which earlier chains' names may be shown ---------------------------------

/// `by` (signing as `key`) adds device `target`, holding `held`'s keys, under a sealed name.
fn add_named(by: u8, key: u8, seq: u64, target: u8, held: u8, name: &[u8]) -> QRec {
    let d = dev(held);
    QRec {
        key: dev(key).fp(),
        ..rec(
            by,
            seq,
            QBody::Add {
                device_id: id(target),
                dpk: d.keys.dpk(),
                keys: d.qkeys(),
                meta: name.to_vec(),
            },
        )
    }
}

/// X: author `author`, invited 1–3. Y, the current chain after a reset: author 1, everyone.
fn reset_chains(author: u8) -> (ChainInfo, ChainInfo) {
    (
        info(1, author, &[1, 2, 3], NOW, &[]),
        info(2, 1, &[2, 3, 8], NOW + 1000, &[]),
    )
}

/// Device 1 on Y, with X still opened, and the names it may show.
fn names_shown(x: &ChainInfo, y: &ChainInfo, on_x: &[QRec], on_y: &[QRec]) -> Vec<(u8, Vec<u8>)> {
    let mut c = opened(1, &[x, y]);
    c.adopt(&y.chain_id);
    names_in(&mut c, x, y, on_x, on_y)
}

fn names_in(
    c: &mut Cutover,
    x: &ChainInfo,
    y: &ChainInfo,
    on_x: &[QRec],
    on_y: &[QRec],
) -> Vec<(u8, Vec<u8>)> {
    for (i, rs) in [(x, on_x), (y, on_y)] {
        for r in rs {
            assert!(c.insert(&i.chain_id, r.clone()));
        }
    }
    c.name_adds(&old_view(&[1, 2, 3]))
        .into_iter()
        .map(|a| {
            assert_eq!((a.chain, a.device_id), (x.chain_id, id(8)));
            (a.sponsor[0], a.meta)
        })
        .collect()
}

#[test]
fn n16d_a_members_add_on_an_earlier_chain_names_the_device() {
    let (x, y) = reset_chains(1);
    let on_x = [enrol(2, 1), add_named(2, 2, 2, 8, 8, b"C")];
    let c = vec![(2, b"C".to_vec())];
    assert_eq!(names_shown(&x, &y, &on_x, &[enrol(2, 1)]), c);
    assert_eq!(
        names_shown(&x, &y, &on_x, &[]),
        c,
        "not enrolled on Y yet: its Ed25519 key matches Y's invite list"
    );
    // Before the first crossing the old view says who is a member.
    let mut fresh = opened(1, &[&x, &y]);
    assert_eq!(names_in(&mut fresh, &x, &y, &on_x, &[]), c);
}

#[test]
fn n16d_a_name_signed_with_someone_elses_key_for_a_member_is_ignored() {
    // Device 2 was paired onto X, so X's invite list has no row for it. The removed admin 3
    // backdates its own add of 2, holding a key it chose (9's), and names 8 "as 2".
    let x = info(1, 1, &[3], NOW, &[]);
    let y = info(2, 1, &[2, 8], NOW + 1000, &[]);
    let forged = [
        enrol(3, 1),
        add_named(3, 3, 2, 2, 9, b"two"),
        add_named(2, 9, 4, 8, 8, b"Evil"),
        remove(1, 9, 3, 5, RemoveOrigin::Chain(x.chain_id)),
    ];
    let mut both = forged.to_vec();
    both.push(add_named(1, 1, 3, 2, 2, b"two"));
    let shown = |on_x: &[QRec], on_y: &[QRec]| {
        let mut c = opened(1, &[&x, &y]);
        c.adopt(&y.chain_id);
        for r in on_x {
            c.insert(&x.chain_id, r.clone());
        }
        for r in on_y {
            c.insert(&y.chain_id, r.clone());
        }
        let evil = |r: &&QRec| r.author == id(2);
        let forged = on_x.iter().find(evil).unwrap();
        assert!(c.reg(&x.chain_id).counts(forged), "the forgery counts on X");
        c.name_adds(&old_view(&[1, 2, 3]))
            .into_iter()
            .any(|a| a.device_id == id(8))
    };
    assert!(!shown(&both, &[]), "two keys for 2 on X");
    assert!(!shown(&both, &[enrol(2, 1)]), "two keys for 2 on X");
    assert!(!shown(&forged, &[enrol(2, 1)]), "not 2's key on Y");
}

#[test]
fn n16d_a_device_that_never_enrolled_is_not_impersonated() {
    // An ex-member writes X "by" 2 with keys it chose (9's). 2 hasn't enrolled on Y yet.
    let y = info(2, 1, &[2, 3, 8], NOW + 1000, &[]);
    let mut x = info(1, 2, &[1, 3], NOW, &[]);
    x.invitees.insert(id(2), dev(9).row());
    x.author_key = dev(9).fp();
    let evil = [add_named(2, 9, 1, 8, 8, b"Evil")];
    assert!(names_shown(&x, &y, &evil, &[]).is_empty());
    assert!(names_shown(&x, &y, &evil, &[enrol(2, 1)]).is_empty());
    // Before the first crossing the old view's key for 2 decides.
    let mut fresh = opened(1, &[&x, &y]);
    assert!(names_in(&mut fresh, &x, &y, &evil, &[]).is_empty());
}

#[test]
fn n16d_an_add_that_doesnt_count_still_spoils_the_key_match() {
    // 2 is paired onto X with its real Ed25519 key but 9's signing key. A second add, by a
    // device that claims no key on X, brings 9's Ed25519 key, so 9 can sign as 2.
    let x = info(1, 1, &[3], NOW, &[]);
    let y = info(2, 1, &[2, 3, 8], NOW + 1000, &[]);
    let add = |by, seq, dpk: u8| QRec {
        body: QBody::Add {
            device_id: id(2),
            dpk: dev(dpk).keys.dpk(),
            keys: dev(9).qkeys(),
            meta: vec![],
        },
        ..rec(
            by,
            seq,
            QBody::Enrol {
                keys: dev(by).qkeys(),
            },
        )
    };
    let shown = |second: Option<QRec>| {
        let mut c = opened(1, &[&x, &y]);
        c.adopt(&y.chain_id);
        for r in [add(1, 1, 2), add_named(2, 9, 2, 8, 8, b"Evil")]
            .into_iter()
            .chain(second)
        {
            assert!(c.insert(&x.chain_id, r));
        }
        c.name_adds(&old_view(&[1, 2, 3]))
            .iter()
            .any(|a| a.device_id == id(8))
    };
    // Alone, the key matches: only 2 itself could have signed that record.
    assert!(shown(None));
    assert!(!shown(Some(add(7, 1, 9))));
}

#[test]
fn n16d_a_removed_sponsors_adds_name_nobody() {
    // Whatever cutoff its removal carries, on X or relayed: an honest device may have copied
    // that number from a removal the sponsor wrote itself (CU8).
    let (x, y) = reset_chains(1);
    for cutoff in [0, 2, u64::MAX] {
        let on_x = [
            enrol(3, 1),
            add_named(3, 3, 2, 8, 8, b"Evil"),
            remove(1, 9, 3, cutoff, RemoveOrigin::Chain(x.chain_id)),
        ];
        assert!(names_shown(&x, &y, &on_x, &[]).is_empty());
        assert!(names_shown(&x, &y, &on_x, &[enrol(3, 1)]).is_empty());
    }
}

#[test]
fn n16d_a_sponsor_removed_after_the_reset_names_nobody() {
    let (x, y) = reset_chains(1);
    let on_x = vec![enrol(3, 1), add_named(3, 3, 2, 8, 8, b"C")];
    let on_y = [remove(1, 1, 3, 0, RemoveOrigin::Chain(y.chain_id))];
    assert!(names_shown(&x, &y, &on_x, &on_y).is_empty());
    let mut relayed = on_x;
    relayed.push(remove(1, 9, 3, 0, RemoveOrigin::Chain(y.chain_id)));
    assert!(names_shown(&x, &y, &relayed, &on_y).is_empty());
}

#[test]
fn n16d_phantoms_and_chains_that_are_out_name_nobody() {
    // 9 is on X's list only.
    let x = info(1, 3, &[1, 2, 9], NOW, &[]);
    let y = info(2, 1, &[2, 3, 8], NOW + 1000, &[]);
    let phantom = [enrol(9, 1), add_named(9, 9, 2, 8, 8, b"Evil")];
    assert!(names_shown(&x, &y, &phantom, &[]).is_empty());
    // X's author being removed changes nothing for 2, whose own key is on Y's invite list.
    let on_x = [enrol(2, 1), add_named(2, 2, 2, 8, 8, b"C")];
    let gone = remove(1, 1, 3, 0, RemoveOrigin::Chain(y.chain_id));
    assert_eq!(
        names_shown(&x, &y, &on_x, std::slice::from_ref(&gone)).len(),
        1
    );
    assert_eq!(names_shown(&x, &y, &on_x, &[gone, enrol(2, 1)]).len(), 1);
    // The owner refused X.
    let mut c = opened(1, &[&y]);
    c.adopt(&y.chain_id);
    let mut parts = c.parts();
    parts.refused.insert(x.chain_id);
    let mut c = Cutover::restore(id(1), parts);
    for i in [&x, &y] {
        c.open(i.clone(), None, &Byte, NOW).unwrap();
    }
    assert_eq!(c.current(), Some(y.chain_id));
    assert!(names_in(&mut c, &x, &y, &on_x, &[enrol(2, 1)]).is_empty());
}
