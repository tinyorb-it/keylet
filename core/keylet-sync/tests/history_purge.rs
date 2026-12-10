//! History purge (ADR 0010 C and D): `history_purge`, kind 0x17, admin-signed.
//!
//! Scenario tests cover what a purge does and who may make one; the property test runs three
//! devices through purges of every scope, toggles, partial and reordered delivery, a device two
//! days ahead, restarts, compaction and a removal, and checks every device against an
//! independent fold of the rules written out in the ADR.

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{AdminKey, DeviceId, DeviceKeys, ItemId, Olk, VaultId, VaultKey};
use keylet_sync::{
    DeviceRecord, Engine, Export, HISTORY_CAP, HistoryPolicy, Hlc, ItemState, Op, OpBody,
    PurgeScope, SETTING_ACCOUNT_HISTORY, SETTINGS_ITEM_ID, SETTINGS_ITEM_TYPE, VersionVector,
    Write, WriteId, hlc_floor, op::seal_record,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
/// Device 1's clock runs this far ahead in the property test.
const SKEW: u64 = 20 * 3600 * 1000;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];
const FIELDS: [u64; 3] = [17, 18, 20];

fn keys(n: u8) -> DeviceKeys {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    DeviceKeys::from_secret_bytes(&b)
}

fn vk() -> VaultKey {
    VaultKey::from_bytes([9; 32])
}

fn record_for(n: u8) -> DeviceRecord {
    let k = keys(n);
    DeviceRecord {
        device_id: IDS[usize::from(n) - 1],
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn anchor() -> keylet_sync::Anchor {
    common::anchor(IDS[0], keys(1).dpk())
}

fn join(n: u8, export: &Export, now: u64) -> Engine {
    Engine::join(V, anchor(), keys(n), vk(), 1, export, now).unwrap()
}

fn item(n: u8) -> ItemId {
    [0xA0 + n; 16]
}

/// `n` devices: the first creates the vault and adds the others, who join from its export.
fn world(n: u8) -> Vec<Engine> {
    let mut g = Engine::create_vault_with_id(
        V,
        IDS[0],
        keys(1),
        vk(),
        1,
        Some(admin().public()),
        Value::Map(vec![]),
        T0,
    )
    .unwrap();
    for k in 2..=n {
        g.add_device(record_for(k), &admin(), T0 + u64::from(k))
            .unwrap();
    }
    let ex = g.export();
    let mut e = vec![g];
    for k in 2..=n {
        e.push(join(k, &ex, T0 + 10));
    }
    e
}

fn pull(e: &mut [Engine], from: usize, to: usize, now: u64) {
    let recs = e[from].records_missing_from(e[to].version_vector());
    e[to].receive(&recs, now);
    let (id, vv) = (*e[from].device_id(), e[from].version_vector().clone());
    e[to].record_ack(id, &vv);
}

fn heal(e: &mut [Engine], now: u64) {
    for _ in 0..3 {
        for i in 0..e.len() {
            for j in 0..e.len() {
                if i != j {
                    pull(e, i, j, now);
                }
            }
        }
    }
}

fn put(e: &mut Engine, it: u8, field: u64, v: i128, now: u64) -> Vec<u8> {
    e.put(
        item(it),
        vec![(0, Value::Int(0)), (field, Value::Int(v))],
        now,
    )
    .unwrap()
}

fn vals(e: &Engine, it: u8, field: u64) -> Vec<i128> {
    e.item(&item(it))
        .and_then(|s| s.field(field))
        .map(|r| {
            r.writes()
                .iter()
                .map(|w| match w.value.get() {
                    Value::Int(i) => *i,
                    _ => panic!("unexpected value"),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn write_id_of(e: &Engine, it: u8, field: u64, v: i128) -> WriteId {
    e.item(&item(it))
        .unwrap()
        .field(field)
        .unwrap()
        .writes()
        .iter()
        .find(|w| *w.value.get() == Value::Int(v))
        .unwrap()
        .id()
}

fn all_agree(e: &[Engine]) {
    for x in &e[1..] {
        assert_eq!(*x.state_bytes(), *e[0].state_bytes());
    }
}

// ---- what a purge does ----------------------------------------------------------------------

#[test]
fn purge_all_drops_replaced_values_everywhere_and_keeps_the_one_current_at_the_purge() {
    let mut e = world(3);
    let mut t = T0 + 100;
    for v in [1, 2, 3] {
        t += 10;
        put(&mut e[0], 1, 17, v, t);
    }
    for v in [10, 11] {
        t += 10;
        put(&mut e[1], 1, 18, v, t);
    }
    t += 10;
    put(&mut e[2], 2, 17, 5, t);
    t += 10;
    put(&mut e[2], 2, 17, 6, t);
    heal(&mut e, t);
    assert_eq!(vals(&e[2], 1, 17), vec![3, 2, 1]);
    t += 10;
    e[0].history_purge_all(&admin(), t).unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![3]);
        assert_eq!(vals(x, 1, 18), vec![11]);
        assert_eq!(vals(x, 2, 17), vec![6]);
    }
    all_agree(&e);
    // Review fix 1: the value that was current at the purge stays as history once replaced,
    // so the old password is still there after a rejected change.
    t += 10;
    put(&mut e[1], 1, 17, 4, t);
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![4, 3]);
    }
    all_agree(&e);
}

#[test]
fn an_offline_devices_late_write_below_the_floor_is_not_resurrected() {
    let mut e = world(3);
    let mut t = T0 + 100;
    put(&mut e[0], 1, 17, 1, t);
    heal(&mut e, t);
    // C goes offline and writes twice: once early (below the future floor), once late.
    let early = put(&mut e[2], 1, 17, 50, t + 5);
    for v in [2, 3] {
        t += 20;
        put(&mut e[0], 1, 17, v, t);
    }
    t += 20;
    e[0].history_purge_all(&admin(), t).unwrap();
    t += 20;
    put(&mut e[2], 1, 17, 60, t + 1_000);
    // C's early write is delivered only now. It is below the floor and not the winner.
    let _ = early;
    heal(&mut e, t + 2_000);
    for x in &e {
        // 60 is above the floor and wins; 3 was current at the floor and stays; 50, 2 and 1
        // were replaced by then.
        assert_eq!(vals(x, 1, 17), vec![60, 3]);
    }
    all_agree(&e);
}

#[test]
fn purge_items_names_its_items_and_leaves_the_others() {
    let mut e = world(2);
    let mut t = T0 + 100;
    for it in [1, 2] {
        for v in [1, 2, 3] {
            t += 10;
            put(&mut e[0], it, 17, v, t);
        }
    }
    heal(&mut e, t);
    t += 10;
    e[1].history_purge_items(&[item(2)], &admin(), t).unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![3, 2, 1]);
        assert_eq!(vals(x, 2, 17), vec![3]);
    }
    // The call refuses an empty list, the settings item and more than 1 024 ids.
    assert!(e[0].history_purge_items(&[], &admin(), t + 1).is_err());
    assert!(
        e[0].history_purge_items(&[SETTINGS_ITEM_ID], &admin(), t + 1)
            .is_err()
    );
    let many: Vec<ItemId> = (0..1025u32)
        .map(|i| {
            let mut id = [3u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    assert!(e[0].history_purge_items(&many, &admin(), t + 1).is_err());
    assert!(
        e[0].history_purge_items(&many[..1024], &admin(), t + 1)
            .is_ok()
    );
}

#[test]
fn a_field_purge_removes_the_chosen_value_and_older_ones_and_not_the_winner() {
    let mut e = world(2);
    let mut t = T0 + 100;
    for v in 1..=5 {
        t += 10;
        put(&mut e[0], 1, 17, v, t);
        put(&mut e[0], 1, 18, v, t + 1);
    }
    heal(&mut e, t);
    let three = write_id_of(&e[1], 1, 17, 3);
    t += 10;
    e[1].history_purge_field(item(1), 17, three, &admin(), t)
        .unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![5, 4]);
        assert_eq!(vals(x, 1, 18), vec![5, 4, 3, 2, 1], "other fields stay");
    }
    all_agree(&e);
    // Naming the winner drops all the history of that field and keeps the winner.
    let five = write_id_of(&e[0], 1, 17, 5);
    t += 10;
    e[0].history_purge_field(item(1), 17, five, &admin(), t)
        .unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![5]);
    }
    // Refused: a write the device does not hold, a metadata field, the settings item.
    assert!(
        e[0].history_purge_field(item(1), 17, (Hlc(1), [9; 16]), &admin(), t + 1)
            .is_err()
    );
    assert!(
        e[0].history_purge_field(item(1), 15, five, &admin(), t + 1)
            .is_err()
    );
    assert!(
        e[0].history_purge_field(SETTINGS_ITEM_ID, 16, five, &admin(), t + 1)
            .is_err()
    );
}

#[test]
fn the_settings_item_and_metadata_fields_are_untouched() {
    let mut e = world(2);
    let mut t = T0 + 100;
    for on in [false, true, false, true] {
        t += 10;
        e[0].put(
            SETTINGS_ITEM_ID,
            vec![
                (0, Value::Int(SETTINGS_ITEM_TYPE)),
                (SETTING_ACCOUNT_HISTORY, Value::Bool(on)),
            ],
            t,
        )
        .unwrap();
    }
    for v in [1, 2, 3] {
        t += 10;
        e[0].put(
            item(1),
            vec![(0, Value::Int(v)), (5, Value::Int(v)), (17, Value::Int(v))],
            t,
        )
        .unwrap();
    }
    heal(&mut e, t);
    let timeline = e[1]
        .item(&SETTINGS_ITEM_ID)
        .unwrap()
        .field(SETTING_ACCOUNT_HISTORY)
        .unwrap()
        .clone();
    assert_eq!(timeline.writes().len(), 4);
    t += 10;
    e[0].history_purge_all(&admin(), t).unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(
            x.item(&SETTINGS_ITEM_ID)
                .unwrap()
                .field(SETTING_ACCOUNT_HISTORY),
            Some(&timeline),
            "the toggle timeline keeps every toggle"
        );
        assert_eq!(vals(x, 1, 17), vec![3]);
        assert_eq!(vals(x, 1, 5), vec![3], "metadata keeps only its winner");
        assert_eq!(vals(x, 1, 0), vec![3]);
    }
    // After compaction the base holds the same.
    for x in &mut e {
        x.compact();
    }
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    let base_settings: Vec<_> = e[0]
        .base_items()
        .filter(|s| *s.item_id() == SETTINGS_ITEM_ID)
        .collect();
    assert_eq!(
        base_settings[0].field(SETTING_ACCOUNT_HISTORY),
        Some(&timeline)
    );
}

#[test]
fn a_purge_during_an_off_window_follows_the_documented_corner() {
    let mut e = world(2);
    let mut t = T0 + 100;
    put(&mut e[0], 1, 17, 1, t); // written while on
    t += 10;
    e[0].put(
        SETTINGS_ITEM_ID,
        vec![
            (0, Value::Int(SETTINGS_ITEM_TYPE)),
            (SETTING_ACCOUNT_HISTORY, Value::Bool(false)),
        ],
        t,
    )
    .unwrap();
    t += 10;
    put(&mut e[0], 1, 17, 2, t); // written while off: current at the floor
    heal(&mut e, t);
    assert_eq!(vals(&e[1], 1, 17), vec![2, 1]);
    t += 10;
    e[0].history_purge_all(&admin(), t).unwrap();
    heal(&mut e, t);
    // The value before the current one was written while on, counts as `m`, and survives C.
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![2, 1]);
    }
    // D removes it, and the app offers D for exactly this.
    let one = write_id_of(&e[1], 1, 17, 1);
    t += 10;
    e[1].history_purge_field(item(1), 17, one, &admin(), t)
        .unwrap();
    heal(&mut e, t);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![2]);
    }
    all_agree(&e);
}

// ---- who may purge ----------------------------------------------------------------------------

/// A record by device `n` (1-based) made by hand with `body`, at `ms`, sealed under the vault key.
fn forged(n: u8, seq: u64, ms: u64, body: OpBody, sign_with: Option<&AdminKey>) -> Vec<u8> {
    let mut op = Op {
        vault_id: V,
        epoch: 1,
        device_id: IDS[usize::from(n) - 1],
        seq,
        hlc: Hlc::from_ms(ms),
        body,
    };
    if let Some(a) = sign_with {
        let sig = Some(a.sign(&op.admin_message().unwrap()));
        match &mut op.body {
            OpBody::HistoryPurge { admin_sig, .. } | OpBody::DeviceRemove { admin_sig, .. } => {
                *admin_sig = sig;
            }
            _ => unreachable!(),
        }
    }
    seal_record(&Olk::derive(&vk(), &V, 1), &keys(n), &op).unwrap()
}

fn purge_all_body(floor_ms: u64) -> OpBody {
    OpBody::HistoryPurge {
        scope: PurgeScope::All {
            floor: Hlc::from_ms(floor_ms),
        },
        admin_sig: None,
    }
}

/// Three devices with `item(1)` field 17 holding 1, 2, 3, all synced, `t` after the writes.
fn with_history(n: u8) -> (Vec<Engine>, u64) {
    let mut e = world(n);
    let mut t = T0 + 100;
    for v in [1, 2, 3] {
        t += 10;
        put(&mut e[0], 1, 17, v, t);
    }
    heal(&mut e, t);
    (e, t)
}

#[test]
fn a_purge_without_a_valid_admin_signature_has_no_effect() {
    let (mut e, t) = with_history(3);
    let next = e[1].version_vector().get(&IDS[1]) + 1;
    let ms = t + 1_000;
    // A lifted signature: the admin's signature over a device_remove of the same slot.
    let rm = Op {
        vault_id: V,
        epoch: 1,
        device_id: IDS[1],
        seq: next,
        hlc: Hlc::from_ms(ms),
        body: OpBody::DeviceRemove {
            device_id: IDS[2],
            cutoff: 0,
            lost: false,
            admin_sig: None,
        },
    };
    let lifted = admin().sign(&rm.admin_message().unwrap());
    let wrong = AdminKey::from_bytes([8; 32]);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "no signature",
            forged(2, next, ms, purge_all_body(ms), None),
        ),
        (
            "wrong key",
            forged(2, next, ms, purge_all_body(ms), Some(&wrong)),
        ),
        ("lifted from device_remove", {
            let body = OpBody::HistoryPurge {
                scope: PurgeScope::All {
                    floor: Hlc::from_ms(ms),
                },
                admin_sig: Some(lifted),
            };
            forged(2, next, ms, body, None)
        }),
    ];
    for (what, rec) in cases {
        let mut g = world_clone(&e[0]);
        let rep = g.receive(std::slice::from_ref(&rec), t + 2_000);
        assert_eq!((rep.accepted, rep.invalid), (1, 0), "{what}: counted");
        assert_eq!(g.version_vector().get(&IDS[1]), next, "{what}");
        assert_eq!(vals(&g, 1, 17), vec![3, 2, 1], "{what}: history stays");
        assert!(g.purge_floors_in_effect().is_empty(), "{what}");
    }
    // Control: the same record with the real signature does take effect.
    let good = forged(2, next, ms, purge_all_body(ms), Some(&admin()));
    e[0].receive(std::slice::from_ref(&good), t + 2_000);
    assert_eq!(vals(&e[0], 1, 17), vec![3]);
}

/// A fresh engine holding what `e` holds, joined from its export (so tests can try several
/// records against the same state).
fn world_clone(e: &Engine) -> Engine {
    join(1, &e.export(), T0 + 50)
}

#[test]
fn a_replayed_purge_changes_nothing() {
    let (mut e, mut t) = with_history(3);
    t += 10;
    let rec = e[0].history_purge_all(&admin(), t).unwrap();
    heal(&mut e, t);
    let before = e[1].state_bytes().to_vec();
    let floors = e[1].purge_floors_in_effect().clone();
    for _ in 0..2 {
        let rep = e[1].receive(std::slice::from_ref(&rec), t + 5);
        assert_eq!(rep.duplicates, 1);
    }
    assert_eq!(*e[1].state_bytes(), before);
    assert_eq!(e[1].purge_floors_in_effect(), &floors);
    // A copy with another envelope (a replay under a new nonce) for the same slot is an
    // equivocation, not a second purge.
    let again = forged(
        1,
        e[0].version_vector().get(&IDS[0]),
        t + 1,
        purge_all_body(t + 1),
        Some(&admin()),
    );
    let rep = e[1].receive(&[again], t + 6);
    assert_eq!(rep.accepted, 0);
    assert_eq!(*e[1].state_bytes(), before);
}

#[test]
fn a_removed_authors_purge_past_its_cut_is_void() {
    let (mut e, t) = with_history(3);
    // A removes C with C's current seq as the cutoff; C then authors a purge past it. C knows
    // the master password in this story, so the signature is valid.
    e[0].remove_device(IDS[2], false, &admin(), t + 10).unwrap();
    let cut = e[0].registry().cut(&IDS[2]).unwrap();
    let rec = forged(
        3,
        cut + 1,
        t + 1_000,
        purge_all_body(t + 1_000),
        Some(&admin()),
    );
    // C's purge lands first on B (which does not know of the removal yet), then the removal.
    e[1].receive(std::slice::from_ref(&rec), t + 2_000);
    assert_eq!(
        vals(&e[1], 1, 17),
        vec![3],
        "counts until the removal is known"
    );
    heal(&mut e[..2], t + 3_000);
    e[0].receive(std::slice::from_ref(&rec), t + 3_000);
    for x in &e[..2] {
        assert_eq!(vals(x, 1, 17), vec![3, 2, 1], "void once the cut is known");
        assert!(x.purge_floors_in_effect().is_empty());
    }
    assert_eq!(*e[0].state_bytes(), *e[1].state_bytes());
}

#[test]
fn a_late_remove_does_not_void_a_stable_purge() {
    let (mut e, mut t) = with_history(4);
    t += 10;
    e[0].history_purge_all(&admin(), t).unwrap();
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    assert!(e[1].log_len() > 0);
    for x in &e {
        assert_eq!(vals(x, 1, 17), vec![3]);
    }
    // The owner removes X (device 4). X, who knows the password, then removes the purge's
    // author with a cutoff of 0, at a seq past its own cut.
    t += 10;
    let rm = e[1].remove_device(IDS[3], false, &admin(), t).unwrap();
    let cut = e[1].registry().cut(&IDS[3]).unwrap();
    let late = forged(
        4,
        cut + 1,
        t + 1_000,
        OpBody::DeviceRemove {
            device_id: IDS[0],
            cutoff: 0,
            lost: false,
            admin_sig: None,
        },
        Some(&admin()),
    );
    for x in e.iter_mut().take(3) {
        x.receive(&[rm.clone(), late.clone()], t + 2_000);
    }
    heal(&mut e[..3], t + 3_000);
    for x in &e[..3] {
        // The password holder's remove deactivates, but it sets no cut: A's ops still count.
        assert_eq!(x.registry().cut(&IDS[0]), None, "the late remove is void");
        assert_eq!(vals(x, 1, 17), vec![3], "the stable purge stands");
        assert!(!x.purge_floors_in_effect().is_empty());
    }
}

#[test]
fn an_in_remove_below_the_purges_seq_voids_an_unstable_purge_and_history_returns_in_the_view() {
    let mut e = world(3);
    let mut t = T0 + 100;
    for v in [1, 2, 3] {
        t += 10;
        put(&mut e[0], 1, 17, v, t);
    }
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    let base_before: Vec<Vec<u8>> = e[2].base_items().map(|s| s.encode().to_vec()).collect();
    assert!(!base_before.is_empty(), "history is in the base");
    // A writes 4, then purges. B hears of the write but not the purge, and removes A there.
    t += 10;
    let w4 = put(&mut e[0], 1, 17, 4, t);
    t += 10;
    let purge = e[0].history_purge_all(&admin(), t).unwrap();
    e[1].receive(std::slice::from_ref(&w4), t + 1);
    t += 20;
    let rm = e[1].remove_device(IDS[0], false, &admin(), t).unwrap();
    // C gets the purge first: it counts.
    e[2].receive(&[w4, purge], t + 1);
    assert_eq!(vals(&e[2], 1, 17), vec![4]);
    let base_unstable: Vec<Vec<u8>> = e[2].base_items().map(|s| s.encode().to_vec()).collect();
    assert_eq!(
        base_unstable, base_before,
        "an unstable purge leaves the base alone"
    );
    // Then the removal, whose cutoff is below the purge's seq: the purge is void.
    let rep = e[2].receive(&[rm], t + 2);
    assert!(rep.items_rebuilt);
    assert_eq!(
        vals(&e[2], 1, 17),
        vec![4, 3, 2, 1],
        "history returns in the view"
    );
    let base_after: Vec<Vec<u8>> = e[2].base_items().map(|s| s.encode().to_vec()).collect();
    assert_eq!(base_after, base_before, "and the base never changed");
}

#[test]
fn a_floor_above_the_ops_hlc_has_no_effect() {
    let (e, t) = with_history(3);
    let next = e[1].version_vector().get(&IDS[1]) + 1;
    let ms = t + 1_000;
    let mut g = world_clone(&e[0]);
    let rec = forged(2, next, ms, purge_all_body(ms + 10), Some(&admin()));
    let rep = g.receive(std::slice::from_ref(&rec), t + 2_000);
    assert_eq!((rep.accepted, rep.invalid), (1, 0));
    assert_eq!(vals(&g, 1, 17), vec![3, 2, 1]);
    assert!(g.purge_floors_in_effect().is_empty());
}

// ---- devices that predate 0x17 ---------------------------------------------------------------

#[test]
fn an_old_device_passes_the_purge_on_unchanged_and_an_upgraded_one_applies_it() {
    let mut e = world(3);
    e[2].emulate_pre_history_purge();
    let mut t = T0 + 100;
    for v in [1, 2, 3] {
        t += 10;
        put(&mut e[0], 1, 17, v, t);
    }
    heal(&mut e, t);
    t += 10;
    let purge = e[0].history_purge_all(&admin(), t).unwrap();
    // The old device receives it from B (so it must store and forward it unchanged).
    pull(&mut e, 0, 1, t);
    pull(&mut e, 1, 2, t);
    assert_eq!(
        vals(&e[2], 1, 17),
        vec![3, 2, 1],
        "the old device keeps its history"
    );
    assert!(e[2].purge_floors_in_effect().is_empty());
    // It forwards the record byte for byte, to a joiner and to a peer.
    let held: BTreeSet<Vec<u8>> = e[2]
        .records_missing_from(&VersionVector::new())
        .into_iter()
        .collect();
    assert!(held.contains(&purge));
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    heal(&mut e, t);
    for x in &mut e {
        x.compact();
    }
    assert_eq!(vals(&e[0], 1, 17), vec![3]);
    assert_eq!(vals(&e[1], 1, 17), vec![3]);
    assert_eq!(
        vals(&e[2], 1, 17),
        vec![3, 2, 1],
        "folded into its base, history and all"
    );
    let held: BTreeSet<Vec<u8>> = e[2]
        .records_missing_from(&VersionVector::new())
        .into_iter()
        .collect();
    assert!(
        held.contains(&purge),
        "compaction on the old device keeps the unknown kind"
    );
    let old_export = e[2].export();
    assert!(
        old_export
            .base_items
            .iter()
            .any(|s| s.field(17).is_some_and(|r| r.writes().len() == 3)),
        "the old sponsor's base still has the purged values"
    );
    // The old device upgrades: restart on the new decoder. It applies the purge on first
    // launch, rewrites its base rows once the purge is stable, and its export carries no
    // purged write.
    let mut disk = Disk::default();
    disk.save(&mut e[2]);
    let input = disk.restore_input(&e[2]);
    let mut up = Engine::restore(input, keys(3), vk(), t + 3).unwrap();
    assert_eq!(vals(&up, 1, 17), vec![3], "applied on first launch");
    assert_eq!(up.state_bytes().to_vec(), e[0].state_bytes().to_vec());
    up.compact();
    let ex = up.export();
    for s in &ex.base_items {
        for (_, r) in s.fields() {
            let vs: Vec<_> = r.writes().iter().map(|w| w.value.get().clone()).collect();
            assert!(
                !vs.contains(&Value::Int(1)) && !vs.contains(&Value::Int(2)),
                "export has no purged write"
            );
        }
    }
    assert!(
        up.take_checkpoint_due(),
        "base rows were rewritten under a purge"
    );
    assert!(!up.take_checkpoint_due(), "and it asks once");
    let rows: Vec<ItemState> = up.delta().base_changed;
    assert!(!rows.is_empty(), "the rewritten rows are in the delta");

    // A joiner from the old sponsor's export ends equal to the upgraded devices.
    t += 10;
    e[0].add_device(record_for(4), &admin(), t).unwrap();
    heal(&mut e, t);
    let joiner = join(4, &e[2].export(), t + 1);
    assert_eq!(vals(&joiner, 1, 17), vec![3]);
    assert_eq!(*joiner.state_bytes(), *e[0].state_bytes());
}

#[test]
fn a_purge_record_reaching_an_old_build_is_an_unknown_kind() {
    // The old build has no such call, so the only way a 0x17 reaches it is as a record.
    let (e, t) = with_history(2);
    let mut old = world_clone(&e[0]);
    old.emulate_pre_history_purge();
    let next = e[1].version_vector().get(&IDS[1]) + 1;
    let rec = forged(
        2,
        next,
        t + 1_000,
        purge_all_body(t + 1_000),
        Some(&admin()),
    );
    let rep = old.receive(std::slice::from_ref(&rec), t + 2_000);
    assert_eq!((rep.accepted, rep.invalid), (1, 0));
    assert_eq!(vals(&old, 1, 17), vec![3, 2, 1]);
}

// ---- the property test --------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Act {
    Put {
        dev: usize,
        item: u8,
        field: usize,
    },
    Toggle {
        dev: usize,
        on: bool,
    },
    PurgeAll {
        dev: usize,
    },
    PurgeItems {
        dev: usize,
        mask: u8,
    },
    PurgeField {
        dev: usize,
        item: u8,
        field: usize,
        pick: u8,
    },
    Sync {
        from: usize,
        to: usize,
        keep: u8,
    },
    Compact(usize),
    Restart(usize),
    Remove,
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        8 => (0..3usize, 0..2u8, 0..3usize).prop_map(|(dev, item, field)| Act::Put { dev, item, field }),
        2 => (0..3usize, any::<bool>()).prop_map(|(dev, on)| Act::Toggle { dev, on }),
        1 => (0..3usize).prop_map(|dev| Act::PurgeAll { dev }),
        1 => (0..3usize, 1..4u8).prop_map(|(dev, mask)| Act::PurgeItems { dev, mask }),
        2 => (0..3usize, 0..2u8, 0..3usize, any::<u8>())
            .prop_map(|(dev, item, field, pick)| Act::PurgeField { dev, item, field, pick }),
        6 => (0..3usize, 0..3usize, 1..8u8).prop_map(|(from, to, keep)| Act::Sync { from, to, keep }),
        2 => (0..3usize).prop_map(Act::Compact),
        1 => (0..3usize).prop_map(Act::Restart),
        1 => Just(Act::Remove),
    ]
}

/// A write and who authored it: `(write, author, seq)`.
type Authored = (Write, usize, u64);

/// A purge as the reference sees it.
#[derive(Clone, Debug)]
struct RefPurge {
    dev: usize,
    seq: u64,
    scope: PurgeScope,
}

struct Harness {
    e: Vec<Engine>,
    disks: Vec<Disk>,
    tick: u64,
    counter: i128,
    /// `(item, field)` to every write authored: `(write, author, seq)`.
    writes: BTreeMap<(ItemId, u64), Vec<Authored>>,
    /// Toggles authored: `(write, author, seq)`.
    toggles: Vec<(Write, usize, u64)>,
    purges: Vec<RefPurge>,
    /// Device 2 was removed by device 0 with this cutoff.
    removed: Option<u64>,
}

impl Harness {
    fn new() -> Self {
        let e = world(3);
        let mut h = Self {
            e,
            disks: (0..3).map(|_| Disk::default()).collect(),
            tick: 10,
            counter: 0,
            writes: BTreeMap::new(),
            toggles: vec![],
            purges: vec![],
            removed: None,
        };
        for i in 0..3 {
            h.save(i);
        }
        h
    }

    /// Wall clock for device `dev`: device 1 runs 20 hours ahead, inside the 24 h bound HLC
    /// causality covers (`Clock::observe` absorbs a remote HLC only up to `DRIFT_LIMIT_MS` ahead).
    fn now(&mut self, dev: usize) -> u64 {
        self.tick += 1;
        T0 + self.tick * 10 + if dev == 1 { SKEW } else { 0 }
    }

    fn save(&mut self, i: usize) {
        self.disks[i].save(&mut self.e[i]);
    }

    fn active(&self, i: usize) -> bool {
        !(i == 2 && self.removed.is_some())
    }

    fn open(&self, rec: &[u8]) -> (Op, u64) {
        let olk = Olk::derive(&vk(), &V, 1);
        let o = keylet_sync::open_record(&olk, &V, 1, rec).unwrap();
        (o.decode_op(&V).unwrap(), o.seq)
    }

    fn run(&mut self, a: &Act) {
        match *a {
            Act::Put {
                dev,
                item: n,
                field,
            } if self.active(dev) => {
                let now = self.now(dev);
                self.counter += 1;
                let rec = self.e[dev]
                    .put(
                        item(n),
                        vec![(FIELDS[field], Value::Int(self.counter))],
                        now,
                    )
                    .unwrap();
                let (op, seq) = self.open(&rec);
                let w = Write::new(op.hlc, IDS[dev], Value::Int(self.counter));
                self.writes
                    .entry((item(n), FIELDS[field]))
                    .or_default()
                    .push((w, dev, seq));
                self.save(dev);
            }
            Act::Toggle { dev, on } if self.active(dev) => {
                let now = self.now(dev);
                let rec = self.e[dev]
                    .put(
                        SETTINGS_ITEM_ID,
                        vec![
                            (0, Value::Int(SETTINGS_ITEM_TYPE)),
                            (SETTING_ACCOUNT_HISTORY, Value::Bool(on)),
                        ],
                        now,
                    )
                    .unwrap();
                let (op, seq) = self.open(&rec);
                self.toggles
                    .push((Write::new(op.hlc, IDS[dev], Value::Bool(on)), dev, seq));
                self.save(dev);
            }
            Act::PurgeAll { dev } if self.active(dev) => {
                let now = self.now(dev);
                let rec = self.e[dev].history_purge_all(&admin(), now).unwrap();
                self.note_purge(dev, &rec);
            }
            Act::PurgeItems { dev, mask } if self.active(dev) => {
                let ids: Vec<ItemId> = (0..2u8)
                    .filter(|i| mask & (1 << i) != 0)
                    .map(item)
                    .collect();
                let now = self.now(dev);
                let rec = self.e[dev]
                    .history_purge_items(&ids, &admin(), now)
                    .unwrap();
                self.note_purge(dev, &rec);
            }
            Act::PurgeField {
                dev,
                item: n,
                field,
                pick,
            } if self.active(dev) => {
                let Some(r) = self.e[dev]
                    .item(&item(n))
                    .and_then(|s| s.field(FIELDS[field]))
                else {
                    return;
                };
                let ws = r.writes();
                let id = ws[usize::from(pick) % ws.len()].id();
                let now = self.now(dev);
                // A write from the device 20 h ahead can't be named by a device whose
                // clock is behind it: refused up front, nothing is authored.
                let Ok(rec) =
                    self.e[dev].history_purge_field(item(n), FIELDS[field], id, &admin(), now)
                else {
                    return;
                };
                self.note_purge(dev, &rec);
            }
            Act::Sync { from, to, keep } => self.sync(from, to, Some(usize::from(keep))),
            Act::Compact(i) if self.active(i) => {
                self.e[i].compact();
                self.save(i);
            }
            Act::Restart(i) if self.active(i) => self.restart(i),
            Act::Remove if self.removed.is_none() => {
                let now = self.now(0);
                let cut = self.e[0].version_vector().get(&IDS[2]);
                self.e[0]
                    .remove_device(IDS[2], false, &admin(), now)
                    .unwrap();
                self.removed = Some(cut);
                self.save(0);
            }
            _ => {}
        }
    }

    fn note_purge(&mut self, dev: usize, rec: &[u8]) {
        let (op, seq) = self.open(rec);
        let OpBody::HistoryPurge { scope, .. } = op.body else {
            panic!("not a purge");
        };
        self.purges.push(RefPurge { dev, seq, scope });
        self.save(dev);
    }

    fn sync(&mut self, from: usize, to: usize, keep: Option<usize>) {
        if from == to || !self.active(from) || !self.active(to) {
            return;
        }
        let mut recs = self.e[from].records_missing_from(self.e[to].version_vector());
        if let Some(k) = keep {
            recs.truncate(k);
        }
        let now = self.now(to);
        self.e[to].receive(&recs, now);
        let (vf, vt) = (
            self.e[from].version_vector().clone(),
            self.e[to].version_vector().clone(),
        );
        self.e[from].record_ack(IDS[to], &vt);
        self.e[to].record_ack(IDS[from], &vf);
        self.save(from);
        self.save(to);
    }

    fn restart(&mut self, i: usize) {
        self.save(i);
        let now = self.now(i);
        let input = self.disks[i].restore_input(&self.e[i]);
        let r = Engine::restore(input, keys(u8::try_from(i).unwrap() + 1), vk(), now).unwrap();
        assert_eq!(
            *r.state_bytes(),
            *self.e[i].state_bytes(),
            "device {i} after restart"
        );
        self.e[i] = r;
    }

    fn heal(&mut self) {
        for _ in 0..3 {
            for (a, b) in [(0, 1), (1, 2), (0, 2)] {
                self.sync(a, b, None);
                self.sync(b, a, None);
            }
        }
    }

    /// An op by `dev` with `seq` counts (the removed device's ops past its cut are void).
    fn counts(&self, dev: usize, seq: u64) -> bool {
        !(dev == 2 && self.removed.is_some_and(|c| seq > c))
    }

    fn policy(&self) -> HistoryPolicy {
        let mut s = ItemState::new(SETTINGS_ITEM_ID);
        let valid: Vec<_> = self
            .toggles
            .iter()
            .filter(|(_, d, q)| self.counts(*d, *q))
            .collect();
        if let Some((first, _, _)) = valid.first() {
            s.put(
                0,
                Write::new(first.hlc, first.device, Value::Int(SETTINGS_ITEM_TYPE)),
            );
        }
        for (w, _, _) in valid {
            s.put(SETTING_ACCOUNT_HISTORY, w.clone());
        }
        HistoryPolicy::from_settings(Some(&s))
    }

    /// The register of `(it, field)` per the ADR text, from every counting write.
    fn reference(&self, it: ItemId, field: u64, p: &HistoryPolicy) -> Vec<WriteId> {
        let mut ws: Vec<&Write> = self
            .writes
            .get(&(it, field))
            .into_iter()
            .flatten()
            .filter(|(_, d, q)| self.counts(*d, *q))
            .map(|(w, _, _)| w)
            .collect();
        ws.sort_by_key(|w| std::cmp::Reverse(w.id()));
        let Some(winner) = ws.first() else {
            return vec![];
        };
        let mut floor_c: Option<WriteId> = None;
        let mut floor_d: Option<WriteId> = None;
        for pg in self.purges.iter().filter(|p| self.counts(p.dev, p.seq)) {
            match &pg.scope {
                PurgeScope::All { floor } => {
                    floor_c = floor_c.max(Some(hlc_floor(*floor)));
                }
                PurgeScope::Items { floor, ids } if ids.contains(&it) => {
                    floor_c = floor_c.max(Some(hlc_floor(*floor)));
                }
                PurgeScope::Field {
                    floor,
                    item: i,
                    field: f,
                } if *i == it && *f == field => {
                    floor_d = floor_d.max(Some(*floor));
                }
                _ => {}
            }
        }
        // `m`: the greatest write at or below the C floor that the timeline keeps.
        let m = floor_c.and_then(|fc| {
            ws.iter()
                .find(|w| w.id() <= fc && p.keeps(w))
                .map(|w| w.id())
        });
        let mut out = vec![winner.id()];
        out.extend(
            ws[1..]
                .iter()
                .filter(|w| p.keeps(w))
                .filter(|w| m.is_none_or(|m| w.id() >= m))
                .filter(|w| floor_d.is_none_or(|d| w.id() > d))
                .map(|w| w.id())
                .take(HISTORY_CAP),
        );
        out
    }

    fn registers(&self, i: usize, it: ItemId, field: u64) -> Vec<WriteId> {
        self.e[i]
            .item(&it)
            .and_then(|s| s.field(field))
            .map(|r| r.writes().iter().map(Write::id).collect())
            .unwrap_or_default()
    }

    fn base_bytes(&self, i: usize) -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = self.e[i]
            .base_items()
            .map(|s| s.encode().to_vec())
            .collect();
        v.sort();
        v
    }

    fn check(&mut self) {
        self.heal();
        let live: Vec<usize> = (0..3).filter(|i| self.active(*i)).collect();
        let p = self.policy();
        for &i in &live {
            for (it, field) in self.writes.keys() {
                assert_eq!(
                    self.registers(i, *it, *field),
                    self.reference(*it, *field, &p),
                    "device {i}: register of {field}"
                );
            }
        }
        // Current values: the newest counting write, never lost to a purge.
        for (key, ws) in &self.writes {
            let newest = ws
                .iter()
                .filter(|(_, d, q)| self.counts(*d, *q))
                .map(|(w, _, _)| w.id())
                .max();
            for &i in &live {
                assert_eq!(
                    self.registers(i, key.0, key.1).first().copied(),
                    newest,
                    "current value of {key:?} on device {i}"
                );
            }
        }
        for w in live.windows(2) {
            assert_eq!(
                *self.e[w[0]].state_bytes(),
                *self.e[w[1]].state_bytes(),
                "devices {} and {}",
                w[0],
                w[1]
            );
        }
        // Compact everything, then the bases are byte-identical too, and the view is the same.
        for _ in 0..2 {
            for &i in &live {
                self.e[i].compact();
                self.save(i);
            }
            self.heal();
        }
        for &i in &live {
            self.e[i].compact();
            self.save(i);
        }
        for w in live.windows(2) {
            assert_eq!(
                self.base_bytes(w[0]),
                self.base_bytes(w[1]),
                "bases of {} and {}",
                w[0],
                w[1]
            );
            assert_eq!(*self.e[w[0]].state_bytes(), *self.e[w[1]].state_bytes());
        }
        for &i in &live {
            for (it, field) in self.writes.keys() {
                assert_eq!(
                    self.registers(i, *it, *field),
                    self.reference(*it, *field, &p),
                    "device {i} after compaction: register of {field}"
                );
            }
            self.restart(i);
        }
    }
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|c| c.parse().ok())
            .unwrap_or(96),
        max_shrink_iters: 400,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Three devices, every purge scope, toggles, partial delivery, a device 20 hours ahead,
    /// compaction, restarts and a removal: every device holds exactly what the rules say, the
    /// views and bases are byte-identical, and no current value is lost.
    #[test]
    fn devices_converge_to_the_reference_fold(acts in prop::collection::vec(act(), 20..90)) {
        let mut h = Harness::new();
        for a in &acts {
            h.run(a);
        }
        h.check();
    }
}

/// The removal path on its own: the removed device's purge past its cut never counts.
#[test]
fn removal_and_purges_agree_with_the_reference() {
    let mut h = Harness::new();
    for a in [
        Act::Put {
            dev: 2,
            item: 0,
            field: 0,
        },
        Act::Put {
            dev: 0,
            item: 0,
            field: 0,
        },
        Act::Sync {
            from: 0,
            to: 2,
            keep: 7,
        },
        Act::PurgeAll { dev: 2 },
        Act::Put {
            dev: 2,
            item: 0,
            field: 0,
        },
        Act::Remove,
        Act::PurgeAll { dev: 0 },
        Act::Put {
            dev: 1,
            item: 0,
            field: 0,
        },
        Act::Sync {
            from: 1,
            to: 0,
            keep: 7,
        },
        Act::Compact(0),
    ] {
        h.run(&a);
    }
    h.check();
}
