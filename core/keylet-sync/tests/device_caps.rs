//! ADR 0013 Phase 2 (crypto-agility groundwork, review fix B3): the `device_caps` op (0x1C),
//! the op v2 capability gate, algorithm-tagged device-record keys, and writer choices taken only
//! from signed records. Rules P2-1 to P2-3 of the review; P2-4 is in `keylet-crypto::agility`.

mod common;

use common::admin;
use keylet_cbor::Value;
use keylet_crypto::{
    AlgKey, DeviceId, DeviceKeys, KeyAlg, Olk, SigAlg, SigObject, VaultId, VaultKey,
};
use keylet_sync::op::{OP_VERSION, OP_VERSION_2, open_record, seal_record, seal_record_v};
use keylet_sync::{
    Capability, DeviceRecord, Engine, Hlc, Op, OpBody, OpKind, RecordExt, VersionVector,
};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 5] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];

fn keys(n: u8) -> DeviceKeys {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(41).wrapping_add(i as u8);
    }
    DeviceKeys::from_secret_bytes(&b)
}

fn vk0() -> VaultKey {
    VaultKey::from_bytes([9; 32])
}

fn olk0() -> Olk {
    Olk::derive(&vk0(), &V, 0)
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

/// Device 1 creates the vault and adds 2..=n, who join from its export. `legacy` devices
/// (1-based) behave like builds from before Phase 2.
fn group(n: u8, legacy: &[u8]) -> Vec<Engine> {
    let mut g = Engine::create_vault_with_id(
        V,
        IDS[0],
        keys(1),
        vk0(),
        0,
        Some(admin().public()),
        Value::Map(vec![]),
        T0,
    )
    .unwrap();
    for i in 2..=n {
        g.add_device(record_for(i), &admin(), T0 + u64::from(i))
            .unwrap();
    }
    let ex = g.export();
    let mut out = vec![g];
    for i in 2..=n {
        let mut e = Engine::join(
            V,
            common::anchor(IDS[0], keys(1).dpk()),
            keys(i),
            vk0(),
            0,
            &ex,
            T0 + 10,
        )
        .unwrap();
        if legacy.contains(&i) {
            e.emulate_pre_caps();
        }
        out.push(e);
    }
    if legacy.contains(&1) {
        out[0].emulate_pre_caps();
    }
    out
}

fn push(e: &mut [Engine], from: usize, to: usize, now: u64) {
    let recs = e[from].records_missing_from(e[to].version_vector());
    e[to].receive(&recs, now);
    let vv = e[to].version_vector().clone();
    let id = *e[to].device_id();
    if e[from].registry().is_active(&id) {
        e[from].record_ack(id, &vv);
    }
}

fn sync_all(e: &mut [Engine], now: u64) {
    for _ in 0..3 {
        for i in 0..e.len() {
            for j in 0..e.len() {
                if i != j {
                    push(e, i, j, now);
                }
            }
        }
    }
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
    e.put(
        [id; 16],
        vec![(0, Value::Int(0)), (16, Value::Text(title.into()))],
        now,
    )
    .unwrap()
}

fn version_of(rec: &[u8]) -> u64 {
    open_record(&olk0(), &V, 0, rec).unwrap().sig.version()
}

/// A caps op for `author` at `seq`, signed with `signer`'s key, as op v1.
fn caps_record(signer: &DeviceKeys, author: DeviceId, seq: u64, protocol: u16) -> Vec<u8> {
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: author,
        seq,
        hlc: Hlc((T0 + 500) << 16),
        body: OpBody::DeviceCaps {
            protocol,
            suites: vec![1],
            algs: vec![1],
            unknown: vec![],
        },
    };
    seal_record(&olk0(), signer, &op).unwrap()
}

#[test]
fn caps_publish_once_and_every_replica_agrees() {
    let mut e = group(3, &[]);
    for x in e.iter_mut() {
        assert!(x.device_caps().is_empty());
        assert!(
            !x.all_active_at_least(2),
            "unpublished counts as protocol 1"
        );
        assert!(x.publish_caps(T0 + 100).unwrap().is_some());
        // Nothing changed: no second op.
        assert!(x.publish_caps(T0 + 101).unwrap().is_none());
    }
    sync_all(&mut e, T0 + 200);
    for x in &e {
        assert_eq!(x.device_caps().len(), 3);
        for c in x.device_caps().values() {
            assert_eq!(
                (c.protocol, &c.suites[..], &c.algs[..]),
                (3, &[1u8][..], &[1u8][..])
            );
        }
        assert!(x.all_active_at_least(3));
        assert!(!x.all_active_at_least(4));
        assert_eq!(x.devices_supporting(Capability::CleanCutover).len(), 3);
        assert_eq!(x.devices_supporting(Capability::LockAll).len(), 3);
        assert!(x.devices_supporting(Capability::HybridOps).is_empty());
        assert_eq!(x.op_write_version(), OP_VERSION);
    }
    assert_eq!(e[0].device_caps(), e[1].device_caps());
    assert_eq!(e[1].device_caps(), e[2].device_caps());
    // A capability change publishes again; the latest by seq wins.
    e[1].override_caps(3, vec![1], vec![1, 2]);
    assert!(e[1].publish_caps(T0 + 300).unwrap().is_some());
    sync_all(&mut e, T0 + 400);
    for x in &e {
        assert!(x.supports(&IDS[1], Capability::SigAlg(2)));
        assert!(!x.supports(&IDS[0], Capability::SigAlg(2)));
    }
}

/// P2-1: monotone. A lower protocol than one already published is ignored, by the author and
/// by every replica.
#[test]
fn a_lower_version_is_ignored() {
    let mut e = group(3, &[]);
    e[1].override_caps(3, vec![1], vec![1]);
    e[1].publish_caps(T0 + 100).unwrap().unwrap();
    // The author itself doesn't write a downgrade.
    e[1].override_caps(2, vec![1], vec![1]);
    assert!(e[1].publish_caps(T0 + 110).unwrap().is_none());
    // A signed downgrade (seq 2 of device 2 is its caps; next is 3) is held but ignored.
    let n = e[1].version_vector().get(&IDS[1]) + 1;
    let down = caps_record(&keys(2), IDS[1], n, 2);
    sync_all(&mut e, T0 + 200);
    for x in e.iter_mut() {
        let rep = x.receive(std::slice::from_ref(&down), T0 + 210);
        assert_eq!(rep.invalid, 0);
        assert_eq!(x.device_caps()[&IDS[1]].protocol, 3);
        assert_eq!(x.device_caps()[&IDS[1]].seq, n - 1);
    }
}

/// P2-1: caps of a removed device past its cutoff are void on every replica, including one that
/// received them before the removal.
#[test]
fn caps_past_a_removal_cutoff_are_void() {
    let mut e = group(3, &[]);
    sync_all(&mut e, T0 + 50);
    let rec = e[2].publish_caps(T0 + 100).unwrap().unwrap();
    // Device 2 sees device 3's caps; device 1 doesn't, and removes device 3 below them.
    e[1].receive(std::slice::from_ref(&rec), T0 + 110);
    assert!(e[1].device_caps().contains_key(&IDS[2]));
    e[0].remove_device(IDS[2], false, &admin(), T0 + 120)
        .unwrap();
    push(&mut e, 0, 1, T0 + 130);
    push(&mut e, 1, 0, T0 + 130);
    for x in &e[..2] {
        assert!(x.registry().is_removed(&IDS[2]));
        assert!(
            !x.device_caps().contains_key(&IDS[2]),
            "caps past the cutoff count nowhere"
        );
    }
    assert_eq!(e[0].device_caps(), e[1].device_caps());
}

/// A forged or edited caps record is refused and changes nothing; so is a caps op signed by one
/// device under another device's id.
#[test]
fn forged_or_edited_caps_are_rejected() {
    let mut e = group(3, &[]);
    let n = e[1].version_vector().get(&IDS[1]) + 1;
    // Unknown key.
    let forged = caps_record(&keys(77), IDS[1], n, 9);
    assert_eq!(e[0].receive(&[forged], T0 + 100).invalid, 1);
    // Device 3 signing "device 2's" caps.
    let other = caps_record(&keys(3), IDS[1], n, 9);
    assert_eq!(e[0].receive(&[other], T0 + 100).invalid, 1);
    // A genuine record with one byte changed.
    let mut edited = e[1].publish_caps(T0 + 100).unwrap().unwrap();
    let last = edited.len() - 1;
    edited[last] ^= 1;
    let rep = e[0].receive(&[edited], T0 + 110);
    assert_eq!(rep.accepted, 0);
    assert!(e[0].device_caps().is_empty());
    assert_eq!(e[0].version_vector().get(&IDS[1]), n - 1);
}

/// Old devices keep syncing: a pre-Phase-2 build verifies, keeps and forwards `device_caps`
/// unchanged as an unknown kind; a newer device that only hears it through the old one derives
/// the same caps.
#[test]
fn an_old_device_passes_caps_on_unchanged() {
    let mut e = group(3, &[2]);
    let rec = e[0].publish_caps(T0 + 100).unwrap().unwrap();
    push(&mut e, 0, 1, T0 + 110);
    assert!(
        e[1].device_caps().is_empty(),
        "the old build has no caps table"
    );
    assert!(
        e[1].records_missing_from(&VersionVector::new())
            .contains(&rec),
        "kept byte for byte"
    );
    // Device 3 hears device 1's caps only through the old device 2.
    push(&mut e, 1, 2, T0 + 120);
    assert_eq!(e[2].device_caps()[&IDS[0]].protocol, 3);
    assert_eq!(
        e[2].version_vector().get(&IDS[0]),
        e[0].version_vector().get(&IDS[0])
    );
    // The old device keeps syncing items both ways.
    put(&mut e[1], 1, "from old", T0 + 130);
    put(&mut e[0], 2, "from new", T0 + 131);
    sync_all(&mut e, T0 + 140);
    for x in &e {
        assert_eq!(x.visible_items().len(), 2);
    }
    // And the gate stays closed while it is active.
    assert!(!e[0].all_active_at_least(2));
}

/// Compaction folds item ops only; `device_caps` stays in the log and in every export, so a
/// joiner after compaction derives the same table.
#[test]
fn compaction_keeps_caps() {
    let mut e = group(3, &[]);
    for x in e.iter_mut() {
        x.publish_caps(T0 + 100).unwrap();
    }
    for i in 0..3u8 {
        put(&mut e[usize::from(i)], i + 1, "x", T0 + 110);
    }
    sync_all(&mut e, T0 + 200);
    let before = e[0].device_caps().clone();
    let folded: usize = e.iter_mut().map(|x| x.compact()).sum();
    assert!(folded > 0, "item ops were folded");
    for x in &e {
        assert_eq!(x.device_caps(), &before);
        let kinds: Vec<OpKind> = x
            .records_missing_from(&VersionVector::new())
            .iter()
            .map(|r| {
                let o = open_record(&olk0(), &V, 0, r).unwrap();
                o.decode_op(&V).unwrap().kind()
            })
            .collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == OpKind::DeviceCaps).count(),
            3
        );
        assert!(!kinds.contains(&OpKind::ItemPut));
    }
    // A device that joins from the compacted export sees the same caps.
    e[0].add_device(record_for(4), &admin(), T0 + 300).unwrap();
    let j = Engine::join(
        V,
        common::anchor(IDS[0], keys(1).dpk()),
        keys(4),
        vk0(),
        0,
        &e[0].export(),
        T0 + 310,
    )
    .unwrap();
    assert_eq!(j.device_caps(), &before);
}

/// P2-3: op v2 is never written while an active device lacks caps >= 4 (the gate moved from 3
/// to 4 with the clean cutover, build note 3e-1), and the gate is needed:
/// an old replica fed one v2 record drops it and stalls that author.
#[test]
fn op_v2_waits_for_every_active_device() {
    // Mixed versions: device 3 is a pre-Phase-2 build. Everyone else claims protocol 4.
    let mut e = group(3, &[3]);
    for x in e.iter_mut().take(2) {
        x.override_caps(4, vec![1], vec![1]);
        x.publish_caps(T0 + 100).unwrap().unwrap();
    }
    sync_all(&mut e, T0 + 110);
    for x in &e[..2] {
        assert!(!x.all_active_at_least(4));
        assert_eq!(x.op_write_version(), OP_VERSION);
    }
    let r = put(&mut e[0], 1, "still v1", T0 + 120);
    assert_eq!(version_of(&r), OP_VERSION);

    // Without the old device, the gate opens and v2 is written and read.
    let mut e = group(3, &[]);
    for x in e.iter_mut() {
        x.override_caps(4, vec![1], vec![1]);
        x.publish_caps(T0 + 100).unwrap().unwrap();
    }
    sync_all(&mut e, T0 + 110);
    assert!(e.iter().all(|x| x.op_write_version() == OP_VERSION_2));
    let r = put(&mut e[0], 1, "v2", T0 + 120);
    assert_eq!(version_of(&r), OP_VERSION_2);
    sync_all(&mut e, T0 + 130);
    for x in &e {
        assert_eq!(x.visible_items().len(), 1);
    }

    // Why the gate is needed: an old replica drops a v2 record and stalls its author.
    let mut old = group(2, &[2]);
    let n = old[0].version_vector().get(&IDS[0]) + 1;
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: IDS[0],
        seq: n,
        hlc: Hlc((T0 + 200) << 16),
        body: OpBody::ItemPut {
            item_id: [5; 16],
            writes: vec![(16, keylet_sync::SecretValue::new(Value::Text("t".into())))],
        },
    };
    let v2 = seal_record_v(&olk0(), &keys(1), &op, OP_VERSION_2).unwrap();
    let rep = old[1].receive(&[v2], T0 + 210);
    assert_eq!(
        (rep.accepted, rep.invalid),
        (0, 1),
        "dropped, never counted"
    );
    // The author's next (v1) record now waits behind the gap forever.
    let mut next = op.clone();
    next.seq = n + 1;
    let v1 = seal_record(&olk0(), &keys(1), &next).unwrap();
    let rep = old[1].receive(&[v1], T0 + 220);
    assert_eq!(rep.pending, 1);
    assert_eq!(old[1].version_vector().get(&IDS[0]), n - 1);
}

/// The suite and signature algorithm a writer uses come only from the signed caps table, never
/// from a field an attacker could edit (an op's own version byte, an unsigned or misattributed
/// caps record).
#[test]
fn writer_choices_come_only_from_signed_caps() {
    let mut e = group(3, &[]);
    assert_eq!(e[0].write_suite(), 0x01);
    assert_eq!(e[0].write_sig_alg(SigObject::Op), Some(SigAlg::Ed25519));
    // Every reader claims a newer suite and the hybrid: this build still writes what it has.
    for x in e.iter_mut() {
        x.override_caps(2, vec![1, 2], vec![1, 2, 3]);
        x.publish_caps(T0 + 100).unwrap();
    }
    sync_all(&mut e, T0 + 110);
    assert_eq!(e[0].write_suite(), 0x01);
    assert_eq!(e[0].write_sig_alg(SigObject::Op), Some(SigAlg::Ed25519));
    assert_eq!(
        e[0].write_sig_alg(SigObject::AdminOp),
        Some(SigAlg::Ed25519)
    );

    // A peer's v2 record does not open the gate for us: only the caps table does.
    let mut e = group(3, &[]);
    e[1].override_caps(3, vec![1], vec![1]);
    e[1].publish_caps(T0 + 100).unwrap();
    let n = e[1].version_vector().get(&IDS[1]) + 1;
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: IDS[1],
        seq: n,
        hlc: Hlc((T0 + 120) << 16),
        body: OpBody::ItemPurge { item_id: [9; 16] },
    };
    let v2 = seal_record_v(&olk0(), &keys(2), &op, OP_VERSION_2).unwrap();
    sync_all(&mut e, T0 + 110);
    let rep = e[0].receive(&[v2], T0 + 130);
    assert_eq!(
        rep.accepted, 1,
        "a Phase 2 build reads v2 with an Ed25519 block"
    );
    assert_eq!(e[0].op_write_version(), OP_VERSION);
    // A caps record for device 1 signed by device 2 doesn't count for device 1.
    let mis = caps_record(&keys(2), IDS[0], e[0].version_vector().get(&IDS[0]) + 1, 3);
    assert_eq!(e[2].receive(&[mis], T0 + 140).invalid, 1);
    assert!(!e[2].supports(&IDS[0], Capability::HybridOps));
}

/// P2-2: algorithm-tagged keys and newer keys in a device record survive a Phase 2 replica
/// unchanged (and are covered by the admin signature); a build from before Phase 2 can't decode
/// such an add at all, so writing them must wait until every active device publishes >= 2.
#[test]
fn record_keys_round_trip_and_old_builds_need_the_gate() {
    let mut rec = record_for(4);
    rec.ext = RecordExt {
        keys: vec![
            AlgKey::new(KeyAlg::XWing, keys(4).dkpk().as_bytes()).unwrap(),
            AlgKey::parse(&[0x7e, 1, 2, 3]).unwrap(),
        ],
        unknown: vec![(Value::Int(9), Value::Text("newer".into()))],
    };
    assert_eq!(DeviceRecord::decode(&rec.encode()).unwrap(), rec);
    let mut e = group(3, &[3]);
    e[0].add_device(rec.clone(), &admin(), T0 + 100).unwrap();
    sync_all(&mut e, T0 + 110);
    assert_eq!(
        e[1].registry().get(&IDS[3]).unwrap().record.as_ref(),
        Some(&rec),
        "a Phase 2 replica keeps every key"
    );
    assert!(e[1].registry().is_active(&IDS[3]));
    assert!(
        !e[2].registry().is_known(&IDS[3]),
        "a pre-Phase-2 build drops the add: the reason for the gate"
    );
    // The old build still forwards the record byte for byte.
    let fwd = e[2].records_missing_from(&VersionVector::new());
    assert!(
        e[0].records_missing_from(&VersionVector::new())
            .iter()
            .all(|r| fwd.contains(r))
    );
}
