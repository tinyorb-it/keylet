//! Persistence: the sync state codec, `Engine::restore` and the delta/`mark_persisted` cycle
//! (ADR 0003 §10).

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, ItemId, VaultId, VaultKey};
use keylet_sync::{
    DeviceFlags, DeviceRecord, Engine, Error, Hlc, KeyRing, SyncState, VersionVector,
};
use std::collections::BTreeMap;

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 3] = [[1; 16], [2; 16], [3; 16]];

fn secret(n: u8) -> [u8; 96] {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    b
}

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&secret(n))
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

fn item(n: u8) -> ItemId {
    [n; 16]
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
    e.put(item(id), vec![(0, Value::Int(0)), (16, text(title))], now)
        .unwrap()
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

fn pair() -> (Engine, Engine) {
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
    g.add_device(record_for(2), &admin(), T0 + 1).unwrap();
    let b = Engine::join(
        V,
        common::anchor(IDS[0], keys(1).dpk()),
        keys(2),
        vk(),
        1,
        &g.export(),
        T0 + 2,
    )
    .unwrap();
    (g, b)
}

// ---- SyncState ---------------------------------------------------------------------------

fn sample_state() -> SyncState {
    let mut vv = VersionVector::new();
    vv.set(IDS[0], 5);
    vv.set(IDS[1], 2);
    let mut ack = VersionVector::new();
    ack.set(IDS[0], 4);
    let mut acks = BTreeMap::new();
    acks.insert(IDS[1], ack);
    acks.insert(IDS[2], VersionVector::new());
    let mut flags = BTreeMap::new();
    flags.insert(
        IDS[1],
        DeviceFlags {
            equivocation: true,
            clock_drift: false,
        },
    );
    flags.insert(
        IDS[2],
        DeviceFlags {
            equivocation: true,
            clock_drift: true,
        },
    );
    SyncState {
        vv,
        clock: Hlc(0x1234_5678_9abc),
        acks,
        flags,
        ring: None,
        pw_marker: None,
        mailboxes: Default::default(),
        mailbox_server: None,
        control: Default::default(),
    }
}

fn state_value(vv: Value, clock: i128, acks: Value, flags: Value) -> Value {
    Value::Map(vec![
        (Value::Int(0), vv),
        (Value::Int(1), Value::Int(clock)),
        (Value::Int(2), acks),
        (Value::Int(3), flags),
    ])
}

fn empty_map() -> Value {
    Value::Map(vec![])
}

#[test]
fn sync_state_round_trips() {
    let s = sample_state();
    assert_eq!(SyncState::decode(&s.encode(), &V).unwrap(), s);
    let d = SyncState::default();
    assert_eq!(SyncState::decode(&d.encode(), &V).unwrap(), d);
    // A flag entry with no bit set is omitted, so it does not survive.
    let mut z = SyncState::default();
    z.flags.insert(IDS[0], DeviceFlags::default());
    assert_eq!(
        SyncState::decode(&z.encode(), &V).unwrap(),
        SyncState::default()
    );
}

#[test]
fn sync_state_decode_is_strict() {
    let good = sample_state().encode();
    let vv = sample_state().vv.to_value();
    let flag = |bits: i128| Value::Map(vec![(Value::Bytes(IDS[0].to_vec()), Value::Int(bits))]);
    let enc = |v: Value| keylet_cbor::encode(&v);

    // Non-canonical: the (valid) state with its first map header made indefinite-length-ish.
    let mut loose = good.clone();
    loose.insert(0, 0x00); // trailing/leading garbage
    assert!(SyncState::decode(&loose, &V).is_err());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(SyncState::decode(&trailing, &V).is_err());
    // An integer not in shortest form.
    let mut wide = vec![0xa4, 0x00];
    wide.extend(enc(vv.clone()));
    wide.extend([0x01, 0x18, 0x01]); // clock 1 encoded in two bytes
    wide.extend([0x02, 0xa0, 0x03, 0xa0]);
    assert!(SyncState::decode(&wide, &V).is_err());

    // Extra and missing keys.
    let mut extra = state_value(vv.clone(), 1, empty_map(), empty_map());
    if let Value::Map(m) = &mut extra {
        m.push((Value::Int(4), Value::Int(0)));
    }
    assert!(SyncState::decode(&enc(extra), &V).is_err());
    let missing = Value::Map(vec![
        (Value::Int(0), vv.clone()),
        (Value::Int(1), Value::Int(1)),
        (Value::Int(2), empty_map()),
    ]);
    assert!(SyncState::decode(&enc(missing), &V).is_err());

    // Flag values: zero, bit 2, valid.
    for bad in [0, 4, 5, 8] {
        let v = state_value(vv.clone(), 1, empty_map(), flag(bad));
        assert!(SyncState::decode(&enc(v), &V).is_err(), "flag {bad}");
    }
    let ok = state_value(vv.clone(), 1, empty_map(), flag(3));
    assert!(SyncState::decode(&enc(ok), &V).is_ok());

    // Device ids of the wrong length.
    let short = |m: Value| m;
    let short_flags = short(Value::Map(vec![(Value::Bytes(vec![1; 15]), Value::Int(1))]));
    assert!(
        SyncState::decode(
            &enc(state_value(vv.clone(), 1, empty_map(), short_flags)),
            &V
        )
        .is_err()
    );
    let short_acks = Value::Map(vec![(Value::Bytes(vec![1; 15]), empty_map())]);
    assert!(SyncState::decode(&enc(state_value(vv, 1, short_acks, empty_map())), &V).is_err());

    // Truncation at every length.
    for n in 0..good.len() {
        assert!(SyncState::decode(&good[..n], &V).is_err(), "prefix {n}");
    }
}

// ---- restore -------------------------------------------------------------------------------

struct Scenario {
    g: Engine,
    b: Engine,
    g_disk: Disk,
    /// B's seq n+1 record, which G has not seen (B's seq n+2 is pending at G).
    missing: Vec<u8>,
}

fn scenario() -> Scenario {
    let (mut g, mut b) = pair();
    let mut g_disk = Disk::default();
    for i in 1..=4u8 {
        put(&mut g, i, "g", T0 + 10 + u64::from(i));
    }
    for i in 5..=6u8 {
        put(&mut b, i, "b", T0 + 20 + u64::from(i));
    }
    b.put(item(1), vec![(17, text("by b"))], T0 + 40).unwrap();
    g.purge(item(2), T0 + 41).unwrap();
    sync(&mut g, &mut b, T0 + 50);
    g_disk.save(&mut g); // first save: everything is new
    assert!(g.delta().is_empty_change());
    g.record_ack(IDS[1], &b.version_vector().clone());
    assert!(g.compact() > 0);
    // Not folded: G's and B's later ops.
    put(&mut g, 7, "late g", T0 + 60);
    let r1 = put(&mut b, 8, "late b 1", T0 + 61);
    let r2 = b
        .put(item(8), vec![(17, text("late b 2"))], T0 + 62)
        .unwrap();
    let r3 = b
        .put(item(8), vec![(18, text("late b 3"))], T0 + 63)
        .unwrap();
    g.receive(&[r1, r3], T0 + 64);
    assert_eq!(g.pending_len(), 1);
    // A flag, to be persisted too.
    assert!(g.log_len() > 2);
    g_disk.save(&mut g);
    assert!(g.delta().is_empty_change());
    Scenario {
        g,
        b,
        g_disk,
        missing: r2,
    }
}

#[test]
fn restore_round_trip_then_both_continue_identically() {
    let Scenario {
        mut g,
        mut b,
        g_disk,
        missing,
    } = scenario();
    assert!(!g_disk.base.is_empty());
    let mut g2 = Engine::restore(g_disk.restore_input(&g), keys(1), vk(), T0 + 70).unwrap();
    assert_eq!(*g2.state_bytes(), *g.state_bytes());
    assert_eq!(g2.version_vector(), g.version_vector());
    assert!(g2.registry() == g.registry());
    assert_eq!(g2.last_hlc(), g.last_hlc());
    assert_eq!(g2.flagged_devices(), g.flagged_devices());
    assert_eq!(g2.pending_len(), g.pending_len());
    assert_eq!(g2.log_len(), g.log_len());
    assert_eq!(g2.sync_state(), g.sync_state());
    let d = g2.delta();
    assert!(d.is_empty_change(), "{d:?}");
    assert_eq!(d.state, g.sync_state());
    assert!(g2.can_author());

    // The gap closes at both; both author one more op.
    g.receive(std::slice::from_ref(&missing), T0 + 80);
    g2.receive(std::slice::from_ref(&missing), T0 + 80);
    assert_eq!(g.pending_len(), 0);
    assert_eq!(g2.pending_len(), 0);
    put(&mut g, 9, "after", T0 + 90);
    put(&mut g2, 9, "after", T0 + 90);
    assert_eq!(
        g.version_vector().get(&IDS[0]),
        g2.version_vector().get(&IDS[0])
    );
    assert_eq!(g.last_hlc(), g2.last_hlc());
    assert_eq!(*g.state_bytes(), *g2.state_bytes());
    // The restored engine converges with B.
    sync(&mut g2, &mut b, T0 + 100);
    assert_eq!(*g2.state_bytes(), *b.state_bytes());
    assert_eq!(g2.version_vector(), b.version_vector());
    // And so does the original.
    sync(&mut g, &mut b, T0 + 101);
    assert_eq!(*g.state_bytes(), *b.state_bytes());
}

#[test]
fn restore_with_another_devices_keys_is_read_only() {
    let s = scenario();
    let mut r = Engine::restore(s.g_disk.restore_input(&s.g), keys(2), vk(), T0 + 70).unwrap();
    assert_eq!(*r.state_bytes(), *s.g.state_bytes());
    assert!(!r.visible_items().is_empty());
    assert!(!r.can_author());
    assert_eq!(
        r.put(item(1), vec![(16, text("x"))], T0 + 71),
        Err(Error::KeyMismatch)
    );
    assert_eq!(r.purge(item(1), T0 + 71), Err(Error::KeyMismatch));
    assert_eq!(
        r.add_device(record_for(3), &admin(), T0 + 71),
        Err(Error::KeyMismatch)
    );
    assert_eq!(
        r.remove_device(IDS[1], false, &admin(), T0 + 71),
        Err(Error::KeyMismatch)
    );
}

#[test]
fn restore_rejects_inconsistent_storage() {
    let s = scenario();
    let restore = |d: &Disk| Engine::restore(d.restore_input(&s.g), keys(1), vk(), T0 + 70);
    let rebuilt = |d: &Disk| Disk {
        log: d.log.clone(),
        pending: d.pending.clone(),
        base: d.base.clone(),
        state: d.state.clone(),
    };
    assert!(restore(&s.g_disk).is_ok());

    // A flipped byte inside a stored log record.
    let mut bad = rebuilt(&s.g_disk);
    let key = *bad.log.keys().last().unwrap();
    let rec = bad.log.get_mut(&key).unwrap();
    let mid = rec.len() / 2;
    rec[mid] ^= 0x01;
    assert_eq!(restore(&bad).err(), Some(Error::Malformed("stored record")));

    // A log without B's device_add (G's seq 2): B's records cannot be verified.
    let mut bad = rebuilt(&s.g_disk);
    assert!(bad.log.remove(&(IDS[0], 2)).is_some());
    assert_eq!(restore(&bad).err(), Some(Error::Malformed("stored record")));

    // The wrong admin key: B's admin-signed add has no effect, so B's records can't verify.
    let mut r = s.g_disk.restore_input(&s.g);
    r.anchor.admin_pk = Some(keylet_crypto::AdminKey::from_bytes([8; 32]).public());
    assert_eq!(
        Engine::restore(r, keys(1), vk(), T0 + 70).err(),
        Some(Error::Malformed("stored record"))
    );

    // A duplicate base item.
    let mut r = s.g_disk.restore_input(&s.g);
    let first = r.base[0].clone();
    r.base.push(first);
    assert_eq!(
        Engine::restore(r, keys(1), vk(), T0 + 70).err(),
        Some(Error::Malformed("base"))
    );
}

// ---- delta ---------------------------------------------------------------------------------

fn solo() -> Engine {
    Engine::create_vault_with_id(
        V,
        IDS[0],
        keys(1),
        vk(),
        1,
        Some(admin().public()),
        Value::Map(vec![]),
        T0,
    )
    .unwrap()
}

#[test]
fn delta_after_create_carries_the_device_add() {
    let mut g = solo();
    let d = g.delta();
    assert_eq!(d.log_added.len(), 1);
    assert_eq!((d.log_added[0].0, d.log_added[0].1), (IDS[0], 1));
    assert!(d.log_removed.is_empty());
    assert!(d.pending.is_none());
    assert!(d.base_changed.is_empty());
    assert!(!d.is_empty_change());
    // Non-draining: asking again gives the same answer until it is marked.
    assert_eq!(g.delta().log_added, d.log_added);
    g.mark_persisted(&d);
    assert!(g.delta().is_empty_change());
}

#[test]
fn compaction_before_the_first_save_never_stores_the_record() {
    let mut g = solo();
    put(&mut g, 1, "a", T0 + 1);
    assert_eq!(g.compact(), 1);
    let d = g.delta();
    assert_eq!(d.base_changed.len(), 1);
    assert_eq!(*d.base_changed[0].item_id(), item(1));
    assert!(d.log_added.iter().all(|(_, s, _)| *s == 1));
    assert!(d.log_removed.is_empty());
}

#[test]
fn compaction_after_a_save_removes_the_stored_record() {
    let mut g = solo();
    put(&mut g, 1, "a", T0 + 1);
    let d = g.delta();
    g.mark_persisted(&d);
    assert_eq!(g.compact(), 1);
    let d = g.delta();
    assert_eq!(d.log_removed, vec![(IDS[0], 2)]);
    assert_eq!(d.base_changed.len(), 1);
    assert!(d.log_added.is_empty());
    g.mark_persisted(&d);
    assert!(g.delta().is_empty_change());
}

#[test]
fn delta_reports_pending_only_when_it_changes() {
    let (mut g, mut b) = pair();
    let _r1 = put(&mut b, 1, "a", T0 + 5);
    let r2 = b.put(item(1), vec![(17, text("u"))], T0 + 6).unwrap();
    g.receive(std::slice::from_ref(&r2), T0 + 7);
    let d = g.delta();
    assert_eq!(d.pending.as_ref().map(Vec::len), Some(1));
    g.mark_persisted(&d);
    assert!(g.delta().pending.is_none());
    g.receive(std::slice::from_ref(&r2), T0 + 8);
    assert!(g.delta().pending.is_none());
}

#[test]
fn debug_output_hides_records_and_values() {
    let mut g = solo();
    put(&mut g, 1, "hunter2", T0 + 1);
    g.compact();
    let d = g.delta();
    assert!(!format!("{d:?}").contains("hunter2"));
    let mut disk = Disk::default();
    disk.save(&mut g);
    assert!(!format!("{:?}", disk.restore_input(&g)).contains("hunter2"));
}

// ---- key ring (ADR 0003 §12) ----------------------------------------------------------------

fn two_epoch_ring() -> KeyRing {
    let mut r = KeyRing::new(V);
    r.insert(1, vk()).unwrap();
    r.insert(2, VaultKey::from_bytes([10; 32])).unwrap();
    r
}

#[test]
fn sync_state_ring_round_trips_with_and_without_key_4() {
    let mut s = sample_state();
    let bytes = s.encode();
    let Value::Map(m) = keylet_cbor::decode(&bytes).unwrap() else {
        panic!()
    };
    assert_eq!(m.len(), 4, "no key 4 without a ring");
    s.ring = Some(two_epoch_ring());
    let bytes = s.encode();
    let Value::Map(m) = keylet_cbor::decode(&bytes).unwrap() else {
        panic!()
    };
    assert_eq!(m.len(), 5);
    let back = SyncState::decode(&bytes, &V).unwrap();
    assert_eq!(back, s);
    assert_eq!(back.ring.as_ref().unwrap().len(), 2);
    assert!(!format!("{back:?}").contains("[10, 10"));
}

#[test]
fn sync_state_rejects_a_six_key_map_and_a_bad_ring() {
    let mut s = sample_state();
    s.ring = Some(two_epoch_ring());
    let Value::Map(mut m) = keylet_cbor::decode(&s.encode()).unwrap() else {
        panic!()
    };
    let mut six = m.clone();
    six.push((Value::Int(5), Value::Int(0)));
    assert!(SyncState::decode(&keylet_cbor::encode(&Value::Map(six)), &V).is_err());
    m[4].1 = Value::Array(vec![]);
    assert!(SyncState::decode(&keylet_cbor::encode(&Value::Map(m)), &V).is_err());
}

#[test]
fn restore_with_a_ring_holding_two_epochs() {
    let mut g = solo();
    put(&mut g, 1, "alpha", T0 + 1);
    let mut disk = Disk::default();
    disk.save(&mut g);
    // Epoch 1 is the write key; an epoch-2 key sits in the ring.
    let mut r = disk.restore_input(&g);
    r.state.ring = Some(two_epoch_ring());
    let mut e = Engine::restore(r, keys(1), vk(), T0 + 5).unwrap();
    assert_eq!(e.epoch(), 1);
    assert_eq!(e.key_ring().len(), 2);
    assert_eq!(e.visible_items().len(), 1);
    // A ring key that no rotation in the log names is not a candidate, so it is never the
    // write key. After a real rotation epoch 2 is the write key: epoch-1 records still open
    // through the ring.
    g.rotate(T0 + 2).unwrap();
    disk.save(&mut g);
    let wk2 = VaultKey::from_bytes(*g.write_vk().expose());
    let mut r = disk.restore_input(&g);
    r.epoch = 2;
    let mut e2 = Engine::restore(r, keys(1), wk2, T0 + 5).unwrap();
    assert_eq!(e2.epoch(), 2);
    assert_eq!(e2.write_key(), e2.key_ring().ids().nth(1).copied().unwrap());
    assert_eq!(e2.visible_items().len(), 1);
    let rec = put(&mut e2, 2, "beta", T0 + 6);
    assert_eq!(keylet_crypto::peek_header(&rec[24..]).unwrap().1, 2);
    let _ = put(&mut e, 3, "gamma", T0 + 7);
    // Without the older key in the ring the stored records cannot be opened.
    let mut r = disk.restore_input(&g);
    r.epoch = 2;
    r.state.ring = None;
    assert_eq!(
        Engine::restore(
            r,
            keys(1),
            VaultKey::from_bytes(*g.write_vk().expose()),
            T0 + 5
        )
        .err(),
        Some(Error::Malformed("stored record"))
    );
}
