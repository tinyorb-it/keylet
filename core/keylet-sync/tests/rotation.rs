//! VK rotation behaviour (ADR 0003 §12): removal + rotation, batching, restarts, concurrent
//! removals, joiners, concurrent add vs rotation, invalid rotations and bad deliveries.

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{
    DeviceId, DeviceKeys, ItemId, Olk, VaultId, VaultKey, aad, peek_header, seal_vk_delivery,
};
use keylet_sync::op::{Op, OpBody, open_record_ring, seal_record};
use keylet_sync::{DeviceRecord, Engine, Error, Hlc, KeyId, OpenError, VersionVector};
use proptest::prelude::*;

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];

fn keys(n: u8) -> DeviceKeys {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    DeviceKeys::from_secret_bytes(&b)
}

fn vk0() -> VaultKey {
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

fn write_vk(e: &Engine) -> VaultKey {
    VaultKey::from_bytes(*e.write_vk().expose())
}

fn join(n: u8, ex: &keylet_sync::Export, now: u64) -> Engine {
    Engine::join(
        V,
        common::anchor(IDS[0], keys(1).dpk()),
        keys(n),
        vk0(),
        0,
        ex,
        now,
    )
    .unwrap()
}

/// G (index 0) creates the vault at epoch 0 and adds devices 2..=n, who join from its export.
fn group(n: u8) -> Vec<Engine> {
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
        out.push(join(i, &ex, T0 + 10));
    }
    out
}

fn item(n: u8) -> ItemId {
    [n; 16]
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
    e.put(
        item(id),
        vec![(0, Value::Int(0)), (16, Value::Text(title.into()))],
        now,
    )
    .unwrap()
}

fn epoch_of(rec: &[u8]) -> u32 {
    peek_header(&rec[24..]).unwrap().1
}

fn two(e: &mut [Engine], i: usize, j: usize) -> (&mut Engine, &mut Engine) {
    assert!(i < j);
    let (x, y) = e.split_at_mut(j);
    (&mut x[i], &mut y[0])
}

fn push(from: &Engine, to: &mut Engine, now: u64) -> keylet_sync::ReceiveReport {
    let recs = from.records_missing_from(to.version_vector());
    let rep = to.receive(&recs, now);
    let vv = to.version_vector().clone();
    let vf = from.version_vector().clone();
    to.record_ack(*from.device_id(), &vf);
    let _ = vv;
    rep
}

fn sync(a: &mut Engine, b: &mut Engine, now: u64) {
    push(a, b, now);
    push(b, a, now);
    let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
    a.record_ack(*b.device_id(), &vb);
    b.record_ack(*a.device_id(), &va);
}

fn sync_all(e: &mut [Engine], now: u64) {
    for _ in 0..3 {
        for j in 1..e.len() {
            for i in 0..j {
                let (a, b) = two(e, i, j);
                sync(a, b, now);
            }
        }
    }
}

/// Sync every pair then run key maintenance on every device until a round authors nothing.
/// Returns `(rounds, rotations)`.
fn settle(e: &mut [Engine], mut now: u64) -> (usize, usize) {
    let mut rotations = 0;
    for round in 1..=20 {
        sync_all(e, now);
        now += 10;
        let mut authored = 0;
        for d in e.iter_mut() {
            let a = d.maintain_keys(now).unwrap();
            authored += a.records.len();
            rotations += usize::from(a.rotated);
        }
        if authored == 0 {
            return (round, rotations);
        }
    }
    panic!("key maintenance did not settle");
}

fn assert_converged(e: &[Engine]) {
    for d in &e[1..] {
        assert_eq!(*d.state_bytes(), *e[0].state_bytes());
        assert_eq!(d.version_vector(), e[0].version_vector());
    }
}

// a ------------------------------------------------------------------------------------

#[test]
fn removal_and_rotation_cut_the_removed_device_off() {
    let mut e = group(3);
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    let rot = e[0].rotate(T0 + 31).unwrap();
    assert_eq!(
        epoch_of(&rot),
        0,
        "the rotation is sealed under the old key"
    );
    assert_eq!(e[0].epoch(), 1);
    let after = put(&mut e[0], 1, "after", T0 + 32);
    assert_eq!(epoch_of(&after), 1);

    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 40);
    }
    {
        let (g, c) = two(&mut e, 0, 2);
        push(g, c, T0 + 40);
    }
    let (g, b, c) = (&e[0], &e[1], &e[2]);
    assert_eq!(g.write_key(), b.write_key());
    assert_eq!(g.epoch(), 1);
    assert!(!g.key_view().tainted);
    assert!(!b.key_view().tainted);
    assert_eq!(c.epoch(), 0);
    assert_eq!(c.key_ring().at_epoch(1).count(), 0);
    let all = g.records_missing_from(&VersionVector::new());
    let epoch1: Vec<_> = all.iter().filter(|r| epoch_of(r) == 1).collect();
    assert!(!epoch1.is_empty());
    for r in epoch1 {
        assert!(matches!(
            open_record_ring(c.key_ring(), &V, r),
            Err(OpenError::NoKey)
        ));
    }
    // A later edit by B reaches G.
    put(&mut e[1], 2, "from b", T0 + 50);
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 60);
    }
    assert!(e[0].item(&item(2)).is_some_and(|i| i.visible()));
    assert_eq!(*e[0].state_bytes(), *e[1].state_bytes());
    assert_eq!(e[0].version_vector(), e[1].version_vector());
    assert_eq!(e[0].write_key(), e[1].write_key());
}

// b ------------------------------------------------------------------------------------

#[test]
fn rotation_and_new_epoch_records_in_one_batch() {
    let mut e = group(3);
    sync_all(&mut e, T0 + 20);
    e[0].rotate(T0 + 30).unwrap();
    for i in 0..3u8 {
        put(&mut e[0], 10 + i, "x", T0 + 31 + u64::from(i));
    }
    let mut recs = e[0].records_missing_from(e[1].version_vector());
    assert_eq!(recs.len(), 4);
    // Epoch-1 records first, the rotation last.
    recs.sort_by_key(|r| std::cmp::Reverse(epoch_of(r)));
    assert_eq!(epoch_of(&recs[0]), 1);
    assert_eq!(epoch_of(&recs[3]), 0);
    let rep = e[1].receive(&recs, T0 + 50);
    assert_eq!(rep.accepted, 4);
    assert_eq!(rep.no_key, 0);
    assert_eq!(rep.invalid, 0);
    assert_eq!(rep.pending, 0);
    assert_eq!(rep.keys_added, 1);
    assert_eq!(e[1].epoch(), 1);
    assert_eq!(e[1].write_key(), e[0].write_key());
    assert_eq!(e[1].version_vector(), e[0].version_vector());
}

// c ------------------------------------------------------------------------------------

#[test]
fn restart_across_a_rotation() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    e[0].rotate(T0 + 30).unwrap();
    put(&mut e[0], 1, "one", T0 + 31);
    sync_all(&mut e, T0 + 40);
    let mut disks = [Disk::default(), Disk::default()];
    let mut restored = Vec::new();
    for (i, d) in e.iter_mut().enumerate() {
        disks[i].save(d);
        let r = disks[i].restore_input(d);
        let back = Engine::restore(r, keys(i as u8 + 1), write_vk(d), T0 + 50).unwrap();
        assert_eq!(back.write_key(), d.write_key());
        assert_eq!(back.key_ring().len(), d.key_ring().len());
        assert_eq!(*back.state_bytes(), *d.state_bytes());
        assert_eq!(back.version_vector(), d.version_vector());
        restored.push(back);
    }
    // Both can still read new epoch-1 records from each other.
    put(&mut restored[0], 2, "two", T0 + 60);
    put(&mut restored[1], 3, "three", T0 + 61);
    sync_all(&mut restored, T0 + 70);
    assert_eq!(restored[0].visible_items().len(), 3);
    assert_converged(&restored);
}

// d ------------------------------------------------------------------------------------

#[test]
fn concurrent_removals_with_rotations_end_clean() {
    let mut e = group(4); // G B C D
    sync_all(&mut e, T0 + 20);
    let mut rotations = 0;
    // Partition: G removes C, B removes D, each rotating, neither seeing the other.
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    rotations += 1;
    e[1].remove_device(IDS[3], false, &admin(), T0 + 32)
        .unwrap();
    e[1].rotate(T0 + 33).unwrap();
    rotations += 1;
    assert_eq!(e[0].epoch(), 1);
    assert_eq!(e[1].epoch(), 1);
    assert_ne!(e[0].write_key(), e[1].write_key());
    let (rounds, more) = settle(&mut e, T0 + 100);
    rotations += more;
    assert!(rounds <= 20);
    assert_eq!(e[0].write_key(), e[1].write_key());
    let epoch = e[0].epoch();
    assert!(epoch >= 2, "epoch {epoch}");
    assert!(!e[0].key_view().tainted);
    assert!(!e[1].key_view().tainted);
    for removed in [2, 3] {
        assert_eq!(
            e[removed].key_ring().at_epoch(epoch).count(),
            0,
            "device {removed} must not hold a final-epoch key"
        );
    }
    assert!(rotations <= 4, "{rotations} rotations");
    put(&mut e[0], 1, "after", T0 + 200);
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 210);
    }
    assert_eq!(*e[0].state_bytes(), *e[1].state_bytes());
}

// e ------------------------------------------------------------------------------------

#[test]
fn joiner_after_a_rotation_gets_every_key() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[1], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    put(&mut e[0], 1, "old", T0 + 32);
    e[0].add_device(record_for(4), &admin(), T0 + 33).unwrap();
    let acts = e[0].maintain_keys(T0 + 34).unwrap();
    assert_eq!(acts.grants, 1, "one grant to the joiner");
    assert!(!acts.rotated);
    assert_eq!(acts.records.len(), 1);

    let g = &e[0];
    let sealed = g.seal_export().unwrap();
    let d = Engine::join_sealed(
        V,
        common::anchor(IDS[0], keys(1).dpk()),
        keys(4),
        write_vk(g),
        g.epoch(),
        &sealed.wire,
        T0 + 40,
    )
    .unwrap();
    let ids: Vec<KeyId> = d.key_ring().ids().copied().collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0].0, 0);
    assert_eq!(ids[1].0, 1);
    assert_eq!(d.write_key(), g.write_key());
    // Everything in the bootstrap opened: nothing is missing or waiting.
    assert_eq!(d.version_vector(), g.version_vector());
    assert_eq!(d.pending_len(), 0);
    assert_eq!(*d.state_bytes(), *g.state_bytes());
    let mut d = d;
    let rep = d.receive(&g.records_missing_from(&VersionVector::new()), T0 + 41);
    assert_eq!((rep.invalid, rep.no_key, rep.accepted), (0, 0, 0));
    assert!(d.maintain_keys(T0 + 42).unwrap().records.is_empty());
    assert!(e[0].maintain_keys(T0 + 43).unwrap().records.is_empty());
}

// f ------------------------------------------------------------------------------------

#[test]
fn add_concurrent_with_a_rotation() {
    let mut e = group(2); // G B
    sync_all(&mut e, T0 + 20);
    // Partition: G adds D; B rotates (B doesn't know D).
    e[0].add_device(record_for(4), &admin(), T0 + 30).unwrap();
    let ex = e[0].export();
    e[1].rotate(T0 + 31).unwrap();
    let d = join(4, &ex, T0 + 32);
    e.push(d);
    assert_eq!(e[2].epoch(), 0);
    let (rounds, rotations) = settle(&mut e, T0 + 100);
    assert!(rounds <= 20);
    assert_eq!(rotations, 0, "nothing is tainted");
    let wk = e[1].write_key();
    assert_eq!(wk.0, 1);
    for d in &e {
        assert_eq!(d.write_key(), wk);
        assert!(!d.key_view().tainted);
    }
    put(&mut e[2], 5, "from d", T0 + 200);
    sync_all(&mut e, T0 + 210);
    assert_converged(&e);
    assert!(e[0].item(&item(5)).is_some());
}

// g ------------------------------------------------------------------------------------

#[test]
fn a_rotation_after_the_cutoff_is_never_a_write_key() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[1], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    let kg = e[0].write_key();
    // B doesn't know it was removed and rotates, with a later clock so it would win by HLC.
    let rb = e[1].rotate(T0 + 50_000).unwrap();
    let kb = e[1].write_key();
    assert_ne!(kg, kb);
    assert_eq!(kg.0, kb.0);
    let rep = e[0].receive(&[rb], T0 + 60_000);
    assert_eq!(rep.accepted, 1);
    assert_eq!(rep.keys_added, 1, "the delivery still opens");
    assert!(e[0].key_ring().contains(&kb));
    let view = e[0].key_view();
    assert!(!view.candidates[&kb].valid);
    assert!(view.candidates[&kg].valid);
    assert_eq!(e[0].write_key(), kg);
    assert!(!view.tainted);
}

#[test]
fn a_cut_off_rotation_key_reaches_peers_through_grants() {
    let mut e = group(3); // G B H
    sync_all(&mut e, T0 + 20);
    // G removes B and rotates to Kg; H doesn't see this yet.
    e[0].remove_device(IDS[1], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    let kg = e[0].write_key();
    // B, unaware, rotates to Kb and delivers it to G and H.
    let rb = e[1].rotate(T0 + 50_000).unwrap();
    let kb = e[1].write_key();
    assert_ne!(kg, kb);
    let rep = e[0].receive(std::slice::from_ref(&rb), T0 + 50_001);
    assert_eq!((rep.accepted, rep.keys_added), (1, 1));
    // H receives only B's records; its write key becomes Kb and it writes under it.
    {
        let (b, h) = two(&mut e, 1, 2);
        let rep = push(b, h, T0 + 50_002);
        assert!(rep.keys_added >= 1);
    }
    assert_eq!(e[2].write_key(), kb);
    put(&mut e[2], 7, "under kb", T0 + 50_003);
    // H then receives G's records: B is removed and Kb invalid, so H writes under Kg.
    {
        let (g, h) = two(&mut e, 0, 2);
        push(g, h, T0 + 50_004);
    }
    assert!(!e[2].key_view().candidates[&kb].valid);
    assert_eq!(e[2].write_key(), kg);
    // H grants Kb to G.
    let acts = e[2].maintain_keys(T0 + 50_005).unwrap();
    assert!(acts.grants >= 1);
    // G receives H's whole missing range in one batch.
    {
        let (g, h) = two(&mut e, 0, 2);
        let rep = push(h, g, T0 + 50_006);
        assert_eq!(rep.no_key, 0);
        assert_eq!(rep.invalid, 0);
    }
    assert!(e[0].item(&item(7)).is_some_and(|i| i.visible()));
    assert!(e[0].key_ring().contains(&kb));
    e.remove(1);
    settle(&mut e, T0 + 60_000);
    assert_eq!(e[0].write_key(), e[1].write_key());
    assert_converged(&e);
}

#[test]
fn junk_grant_keys_never_enter_the_ring() {
    let mut e = group(3); // G B H
    sync_all(&mut e, T0 + 20);
    let junk: Vec<(u32, VaultKey)> = (1..=50u32)
        .map(|i| (i, VaultKey::from_bytes([i as u8 + 100; 32])))
        .collect();
    let ids: Vec<KeyId> = junk
        .iter()
        .map(|(ep, vk)| (*ep, keylet_crypto::vk_commit(vk, &V, *ep)))
        .collect();
    let seq = e[2].version_vector().get(&IDS[2]) + 1;
    let entries: Vec<(u32, &VaultKey)> = junk.iter().map(|(ep, vk)| (*ep, vk)).collect();
    let delivery = seal_vk_delivery(
        keys(2).dkpk(),
        &entries,
        &aad::vk_delivery(&V, &IDS[1], &IDS[2], seq),
    )
    .unwrap();
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: IDS[2],
        seq,
        hlc: Hlc(e[2].last_hlc().0 + 10),
        body: OpBody::VkGrant {
            device_id: IDS[1],
            keys: ids,
            delivery,
        },
    };
    let rec = seal_record(&Olk::derive(&vk0(), &V, 0), &keys(3), &op).unwrap();
    let before = e[1].key_ring().len();
    let rep = e[1].receive(&[rec], T0 + 30);
    assert_eq!(rep.accepted, 1);
    assert_eq!(rep.keys_added, 0);
    assert_eq!(e[1].key_ring().len(), before);
    // A later real rotation by G still reaches B.
    let wk = e[1].write_key();
    e[0].rotate(T0 + 40).unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        push(g, b, T0 + 50);
    }
    assert_ne!(e[1].write_key(), wk);
    assert_eq!(e[1].write_key(), e[0].write_key());
    assert_eq!(e[1].key_ring().len(), before + 1);
}

/// `n` post-cutoff `vk_rotate`s from `author` (key number `n_author`, 1-based), each delivering
/// a distinct junk key at epoch 1 to device `to` (index).
fn junk_rotations(author: &Engine, n_author: u8, to: usize, n: u32) -> Vec<Vec<u8>> {
    let a = usize::from(n_author) - 1;
    let olk = Olk::derive(&vk0(), &V, 0);
    let base_seq = author.version_vector().get(&IDS[a]);
    let base_hlc = author.last_hlc().0;
    (0..n)
        .map(|i| {
            let mut kb = [0u8; 32];
            kb[..4].copy_from_slice(&(i + 1).to_be_bytes());
            kb[4] = n_author;
            let vk = VaultKey::from_bytes(kb);
            let seq = base_seq + 1 + u64::from(i);
            let delivery = seal_vk_delivery(
                keys(to as u8 + 1).dkpk(),
                &[(1, &vk)],
                &aad::vk_delivery(&V, &IDS[to], &IDS[a], seq),
            )
            .unwrap();
            let op = Op {
                vault_id: V,
                epoch: 0,
                device_id: IDS[a],
                seq,
                hlc: Hlc(base_hlc + 10 + u64::from(i)),
                body: OpBody::VkRotate {
                    epoch: 1,
                    commit: keylet_crypto::vk_commit(&vk, &V, 1),
                    deliveries: vec![(IDS[to], delivery)],
                },
            };
            seal_record(&olk, &keys(n_author), &op).unwrap()
        })
        .collect()
}

#[test]
fn junk_from_one_device_does_not_block_another_devices_unsure_key() {
    let mut e = group(4); // G B E X
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    e[0].remove_device(IDS[3], false, &admin(), T0 + 31)
        .unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 32);
    }
    // E exhausts its own budget at B.
    let junk = junk_rotations(&e[2], 3, 1, 100);
    e[1].receive(&junk, T0 + 40);
    let taken = e[1].key_ring().len() - 1;
    assert_eq!(taken, 64);
    // X, unaware of its removal, rotates: its candidate is invalid in B's view.
    let rx = e[3].rotate(T0 + 50).unwrap();
    let kx = e[3].write_key();
    let rep = e[1].receive(&[rx], T0 + 60);
    assert_eq!(rep.accepted, 1);
    assert_eq!(rep.keys_added, 1);
    assert!(e[1].key_ring().contains(&kx));
    assert!(!e[1].key_view().candidates[&kx].valid);
}

#[test]
fn junk_rotations_cannot_block_a_real_rotation() {
    let mut e = group(3); // G B C
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 31);
    }
    // C, removed, sends more than 64 post-cutoff rotations, each delivering a junk key to B.
    let junk = junk_rotations(&e[2], 3, 1, 100);
    let rep = e[1].receive(&junk, T0 + 40);
    assert_eq!(rep.accepted, 100);
    let taken = e[1].key_ring().len() - 1;
    assert!(taken <= 64, "took {taken} junk keys");
    // G's real rotation still reaches B.
    e[0].rotate(T0 + 50).unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        push(g, b, T0 + 60);
    }
    assert_eq!(e[1].write_key(), e[0].write_key());
    assert!(e[1].key_ring().contains(&e[0].write_key()));
}

#[test]
fn a_grant_before_its_rotation_is_taken_later() {
    let mut e = group(3); // G B H
    sync_all(&mut e, T0 + 20);
    let k = VaultKey::from_bytes([0x77; 32]);
    let id: KeyId = (1, keylet_crypto::vk_commit(&k, &V, 1));
    let olk = Olk::derive(&vk0(), &V, 0);
    // H's grant of K to B, hand-built.
    let hseq = e[2].version_vector().get(&IDS[2]) + 1;
    let delivery = seal_vk_delivery(
        keys(2).dkpk(),
        &[(1, &k)],
        &aad::vk_delivery(&V, &IDS[1], &IDS[2], hseq),
    )
    .unwrap();
    let grant = seal_record(
        &olk,
        &keys(3),
        &Op {
            vault_id: V,
            epoch: 0,
            device_id: IDS[2],
            seq: hseq,
            hlc: Hlc(e[2].last_hlc().0 + 10),
            body: OpBody::VkGrant {
                device_id: IDS[1],
                keys: vec![id],
                delivery,
            },
        },
    )
    .unwrap();
    // G's rotation naming K, delivering to nobody.
    let gseq = e[0].version_vector().get(&IDS[0]) + 1;
    let rot = seal_record(
        &olk,
        &keys(1),
        &Op {
            vault_id: V,
            epoch: 0,
            device_id: IDS[0],
            seq: gseq,
            hlc: Hlc(e[0].last_hlc().0 + 10),
            body: OpBody::VkRotate {
                epoch: 1,
                commit: id.1,
                deliveries: vec![],
            },
        },
    )
    .unwrap();
    let before = e[1].key_ring().len();
    let rep = e[1].receive(&[grant], T0 + 30);
    assert_eq!((rep.accepted, rep.keys_added), (1, 0));
    assert_eq!(e[1].key_ring().len(), before);
    let rep = e[1].receive(&[rot], T0 + 40);
    assert_eq!((rep.accepted, rep.keys_added), (1, 1));
    assert!(e[1].key_ring().contains(&id));
    assert_eq!(e[1].write_key(), id);
}

#[test]
fn removed_device_cannot_fake_taint_or_holders() {
    let mut e = group(3); // G B C
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    e[0].rotate(T0 + 31).unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 40);
    }
    let kg = e[0].write_key();
    assert!(!e[0].key_view().tainted);
    let holders = e[0].key_view().candidates[&kg].holders.clone();
    // C copies G's live (epoch, commit) into a post-cutoff rotation listing everyone.
    let seq = e[2].version_vector().get(&IDS[2]) + 1;
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: IDS[2],
        seq,
        hlc: Hlc(e[2].last_hlc().0 + 10),
        body: OpBody::VkRotate {
            epoch: kg.0,
            commit: kg.1,
            deliveries: IDS[..3].iter().map(|d| (*d, vec![0xAB; 64])).collect(),
        },
    };
    let rec = seal_record(&Olk::derive(&vk0(), &V, 0), &keys(3), &op).unwrap();
    for d in e.iter_mut().take(2) {
        let rep = d.receive(std::slice::from_ref(&rec), T0 + 50);
        assert_eq!(rep.accepted, 1);
    }
    for d in e.iter().take(2) {
        let view = d.key_view();
        assert!(!view.tainted);
        assert_eq!(view.candidates[&kg].holders, holders);
    }
    assert!(e[0].maintain_keys(T0 + 60).unwrap().records.is_empty());
}

#[test]
fn device_add_with_bad_dkpk_is_refused() {
    let mut e = group(1);
    let mut r = record_for(4);
    r.dkpk = vec![0xFF; 1216];
    assert!(
        keylet_crypto::XWingPublicKey::from_bytes(&r.dkpk).is_err(),
        "pick bytes that fail the modulus check"
    );
    assert!(matches!(
        e[0].add_device(r, &admin(), T0 + 5),
        Err(Error::Malformed("dkpk"))
    ));
}

// h ------------------------------------------------------------------------------------

#[test]
fn a_delivery_that_does_not_match_its_commit_is_ignored() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    let wk0 = e[1].write_key();
    let other = VaultKey::from_bytes([0x55; 32]);
    let g = &e[0];
    let seq = g.version_vector().get(&IDS[0]) + 1;
    let olk = Olk::derive(&vk0(), &V, 0);
    let mk = |seq: u64, commit: [u8; 32], bound_seq: u64, hlc: u64| {
        let delivery = seal_vk_delivery(
            keys(2).dkpk(),
            &[(1, &other)],
            &aad::vk_delivery(&V, &IDS[1], &IDS[0], bound_seq),
        )
        .unwrap();
        let op = Op {
            vault_id: V,
            epoch: 0,
            device_id: IDS[0],
            seq,
            hlc: Hlc(hlc),
            body: OpBody::VkRotate {
                epoch: 1,
                commit,
                deliveries: vec![(IDS[1], delivery)],
            },
        };
        seal_record(&olk, &keys(1), &op).unwrap()
    };
    let hlc = g.last_hlc().0 + 10;
    // Wrong commit.
    let bad_commit = mk(seq, [5; 32], seq, hlc);
    // Right commit but the delivery is bound to another seq.
    let good_commit = keylet_crypto::vk_commit(&other, &V, 1);
    let bad_bind = mk(seq + 1, good_commit, seq, hlc + 1);
    let b = &mut e[1];
    let rep = b.receive(&[bad_commit, bad_bind], T0 + 30);
    assert_eq!(rep.accepted, 2, "both are verified and logged");
    assert_eq!(rep.keys_added, 0);
    assert_eq!(rep.no_key, 0);
    assert_eq!(b.write_key(), wk0);
    assert_eq!(b.key_ring().len(), 1);
    assert_eq!(b.version_vector().get(&IDS[0]), seq + 1);
}

// i ------------------------------------------------------------------------------------

#[test]
fn a_device_cannot_remove_itself() {
    let mut e = group(2);
    let me = *e[0].device_id();
    assert_eq!(
        e[0].remove_device(me, false, &admin(), T0 + 30)
            .unwrap_err(),
        Error::SelfRemoval
    );
    assert!(e[0].registry().is_active(&me));
}

// j ------------------------------------------------------------------------------------

#[test]
fn concurrent_joiner_unblocks_from_one_stream() {
    let mut e = group(2); // G B
    sync_all(&mut e, T0 + 20);
    e[0].add_device(record_for(4), &admin(), T0 + 30).unwrap();
    let ex = e[0].export();
    let d = join(4, &ex, T0 + 31);
    // Partitioned from G, B rotates and writes at epoch 1, not knowing D.
    e[1].rotate(T0 + 32).unwrap();
    put(&mut e[1], 1, "a", T0 + 33);
    put(&mut e[1], 2, "b", T0 + 34);
    {
        let (g, b) = two(&mut e, 0, 1);
        push(g, b, T0 + 40);
    }
    let acts = e[1].maintain_keys(T0 + 41).unwrap();
    assert_eq!(acts.grants, 1);
    assert!(!acts.rotated);
    let mut d = d;
    let recs = e[1].records_missing_from(d.version_vector());
    assert_eq!(recs.len(), 4);
    let rep = d.receive(&recs, T0 + 50);
    assert_eq!(rep.accepted, 4);
    assert_eq!(rep.no_key, 0);
    assert_eq!(rep.invalid, 0);
    assert_eq!(rep.pending, 0);
    assert_eq!(rep.keys_added, 1);
    assert_eq!(d.write_key(), e[1].write_key());
    assert_eq!(d.visible_items().len(), 2);
}

// k ------------------------------------------------------------------------------------

#[test]
fn epoch_jump_is_not_a_candidate() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    let wk0 = e[1].write_key();
    let jumped = VaultKey::from_bytes([0x66; 32]);
    let commit = keylet_crypto::vk_commit(&jumped, &V, 5);
    let g = &e[0];
    let seq = g.version_vector().get(&IDS[0]) + 1;
    let delivery = seal_vk_delivery(
        keys(2).dkpk(),
        &[(5, &jumped)],
        &aad::vk_delivery(&V, &IDS[1], &IDS[0], seq),
    )
    .unwrap();
    let op = Op {
        vault_id: V,
        epoch: 0,
        device_id: IDS[0],
        seq,
        hlc: Hlc(g.last_hlc().0 + 10),
        body: OpBody::VkRotate {
            epoch: 5,
            commit,
            deliveries: vec![(IDS[1], delivery)],
        },
    };
    let rec = seal_record(&Olk::derive(&vk0(), &V, 0), &keys(1), &op).unwrap();
    let b = &mut e[1];
    let rep = b.receive(&[rec], T0 + 30);
    assert_eq!(rep.accepted, 1);
    assert_eq!(rep.no_key, 0);
    let view = b.key_view();
    assert!(!view.candidates[&(5, commit)].valid);
    assert!(!view.tainted);
    assert_eq!(b.write_key(), wk0);
}

// l ------------------------------------------------------------------------------------

#[test]
fn key_op_sealed_under_a_later_key_has_no_effect() {
    let mut e = group(2);
    sync_all(&mut e, T0 + 20);
    e[0].rotate(T0 + 30).unwrap();
    sync_all(&mut e, T0 + 40);
    assert_eq!(e[1].epoch(), 1);
    let extra = VaultKey::from_bytes([0x77; 32]);
    let commit = keylet_crypto::vk_commit(&extra, &V, 2);
    let g = &e[0];
    let seq = g.version_vector().get(&IDS[0]) + 1;
    let delivery = seal_vk_delivery(
        keys(2).dkpk(),
        &[(2, &extra)],
        &aad::vk_delivery(&V, &IDS[1], &IDS[0], seq),
    )
    .unwrap();
    let op = Op {
        vault_id: V,
        epoch: 1,
        device_id: IDS[0],
        seq,
        hlc: Hlc(g.last_hlc().0 + 10),
        body: OpBody::VkGrant {
            device_id: IDS[1],
            keys: vec![(2, commit)],
            delivery,
        },
    };
    let olk = Olk::derive(&write_vk(g), &V, 1);
    let rec = seal_record(&olk, &keys(1), &op).unwrap();
    let before = e[1].key_view();
    let ring_len = e[1].key_ring().len();
    let rep = e[1].receive(&[rec], T0 + 50);
    assert_eq!(rep.accepted, 1);
    assert_eq!(rep.keys_added, 0);
    assert_eq!(e[1].key_ring().len(), ring_len);
    assert_eq!(e[1].key_view(), before);
}

// m ------------------------------------------------------------------------------------

#[test]
fn removal_at_the_genesis_epoch_taints_and_maintenance_rotates() {
    let mut e = group(3);
    sync_all(&mut e, T0 + 20);
    e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
        .unwrap();
    {
        let (g, b) = two(&mut e, 0, 1);
        sync(g, b, T0 + 40);
    }
    assert!(e[0].key_view().tainted);
    assert!(e[1].key_view().tainted);
    let (rounds, rotations) = settle(&mut e, T0 + 100);
    assert!(rounds <= 20);
    assert!((1..=2).contains(&rotations), "{rotations} rotations");
    assert_eq!(e[0].write_key(), e[1].write_key());
    let epoch = e[0].epoch();
    assert!(epoch >= 1);
    assert_eq!(e[2].key_ring().at_epoch(epoch).count(), 0);
    assert!(!e[0].key_view().tainted);
    assert!(!e[1].key_view().tainted);
}

// n (property) -------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Act {
    Put { dev: u8, item: u8, purge: bool },
    Sync { from: u8, to: u8 },
    RemoveRotate { by: u8, target: u8 },
    Rotate { dev: u8 },
    Maintain { dev: u8 },
    Compact { dev: u8 },
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        4 => (0u8..4, 0u8..5, any::<bool>())
            .prop_map(|(dev, item, purge)| Act::Put { dev, item, purge }),
        6 => (0u8..4, 0u8..4).prop_map(|(from, to)| Act::Sync { from, to }),
        2 => (0u8..4, 1u8..4).prop_map(|(by, target)| Act::RemoveRotate { by, target }),
        1 => (0u8..4).prop_map(|dev| Act::Rotate { dev }),
        2 => (0u8..4).prop_map(|dev| Act::Maintain { dev }),
        1 => (0u8..4).prop_map(|dev| Act::Compact { dev }),
    ]
}

fn push_idx(e: &mut [Engine], from: usize, to: usize, now: u64) {
    if from == to {
        return;
    }
    let recs = e[from].records_missing_from(e[to].version_vector());
    e[to].receive(&recs, now);
    let (id, vv) = (*e[from].device_id(), e[from].version_vector().clone());
    e[to].record_ack(id, &vv);
}

/// Liveness: if any device active in the final registry holds a candidate, all of them do.
fn live_keys_agree(e: &[Engine], live: &[usize]) -> bool {
    let ids: std::collections::BTreeSet<KeyId> = live
        .iter()
        .flat_map(|&i| e[i].key_view().candidates.into_keys())
        .collect();
    ids.iter().all(|k| {
        let n = live
            .iter()
            .filter(|&&i| e[i].key_ring().contains(k))
            .count();
        n == 0 || n == live.len()
    })
}

fn check(acts: &[Act]) -> Result<(), TestCaseError> {
    let mut e = group(4);
    sync_all(&mut e, T0 + 20);
    let mut now = T0 + 100;
    for a in acts {
        now += 10;
        match *a {
            Act::Put {
                dev,
                item: i,
                purge,
            } => {
                let d = &mut e[usize::from(dev)];
                let _ = if purge {
                    d.purge(item(i), now)
                } else {
                    d.put(
                        item(i),
                        vec![(0, Value::Int(0)), (16, Value::Text(format!("t{now}")))],
                        now,
                    )
                };
            }
            Act::Sync { from, to } => push_idx(&mut e, usize::from(from), usize::from(to), now),
            Act::RemoveRotate { by, target } => {
                let d = &mut e[usize::from(by)];
                if d.remove_device(IDS[usize::from(target)], false, &admin(), now)
                    .is_ok()
                {
                    let _ = d.rotate(now);
                }
            }
            Act::Rotate { dev } => {
                let _ = e[usize::from(dev)].rotate(now);
            }
            Act::Maintain { dev } => {
                let _ = e[usize::from(dev)].maintain_keys(now);
            }
            Act::Compact { dev } => {
                e[usize::from(dev)].compact();
            }
        }
    }
    let (rounds, _) = settle(&mut e, now + 1000);
    prop_assert!(rounds <= 20);
    // Concurrent admin-signed removals can remove every device (ADR 0003 §5); then there is
    // nothing more to agree on than that gossip settled.
    let active = e[0].registry().active();
    let live: Vec<usize> = (0..e.len()).filter(|&i| active.contains(&IDS[i])).collect();
    let Some(&first) = live.first() else {
        return Ok(());
    };
    let wk = e[first].write_key();
    for (i, d) in e.iter().enumerate() {
        if !live.contains(&i) {
            prop_assert!(
                !d.key_ring().contains(&wk),
                "removed device {i} holds the final key"
            );
        }
    }
    for &i in &live {
        prop_assert_eq!(&*e[i].state_bytes(), &*e[first].state_bytes());
        prop_assert_eq!(e[i].version_vector(), e[first].version_vector());
        prop_assert_eq!(e[i].write_key(), wk);
        let view = e[i].key_view();
        prop_assert!(!view.tainted);
    }
    prop_assert!(live_keys_agree(&e, &live));
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 200,
        ..ProptestConfig::default()
    })]

    #[test]
    fn random_rotations_and_removals_converge(acts in prop::collection::vec(act(), 0..=40)) {
        check(&acts)?;
    }
}

#[test]
fn mutual_removals_then_a_removal_converge() {
    let r = check(&[
        Act::RemoveRotate { by: 1, target: 2 },
        Act::RemoveRotate { by: 2, target: 1 },
        Act::Sync { from: 2, to: 0 },
        Act::RemoveRotate { by: 0, target: 2 },
    ]);
    assert!(r.is_ok(), "{r:?}");
}
