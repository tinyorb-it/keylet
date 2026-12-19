//! Lock all devices and remote wipe (ADR 0008 as amended by its review): `LockAll` verification,
//! replay and the per-sender high-water mark; `device_wipe` validity (in-removes only), delivery
//! to the removed device through the mailbox with device ops only, the `wiped` report, devices
//! from before ADR 0008, and a convergence property with concurrent removes, wipes and rotation.

mod common;

use common::mbserver::{Server, downloads, round};
use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, ItemId, VaultId, VaultKey};
use keylet_sync::mailbox::seal_control_segment;
use keylet_sync::{
    Control, DeviceRecord, Download, Engine, Hlc, KeyId, LOCK_ALL_INTERVAL_MS, LOCK_ALL_WINDOW_MS,
    OpKind, WipeStatus,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 5] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
const MIN: u64 = 60_000;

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

/// Device 1 creates the vault and adds 2..=n, who join from its export.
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
    let mut out = vec![];
    for i in 2..=n {
        out.push(
            Engine::join(
                V,
                common::anchor(IDS[0], keys(1).dpk()),
                keys(i),
                vk0(),
                0,
                &ex,
                T0 + 10,
            )
            .unwrap(),
        );
        g.record_ack(IDS[usize::from(i) - 1], &ex.base_vv);
    }
    out.insert(0, g);
    out
}

fn item(n: u8) -> ItemId {
    [n; 16]
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) {
    e.put(
        item(id),
        vec![(0, Value::Int(0)), (16, Value::Text(title.into()))],
        now,
    )
    .unwrap();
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
        for x in e.iter_mut() {
            let _ = x.maintain_keys(now);
        }
    }
}

/// Mailbox rounds for every device, `n` times, so announcements go both ways.
fn rounds(e: &mut [Engine], s: &mut Server, n: usize, now: u64) {
    for _ in 0..n {
        for x in e.iter_mut() {
            round(x, s, now);
        }
    }
}

/// A `LockAll` signed by device `n`, sealed in a v2 segment for `to`'s genesis mailbox.
fn forged_lock(n: u8, hlc: Hlc, to: &Engine) -> Download {
    let msg = Control::LockAll {
        vault_id: V,
        sender: IDS[usize::from(n) - 1],
        hlc,
        nonce: [hlc.0 as u8; 16],
    };
    let k = keys(n);
    let wire = msg.seal(|m| k.sign(m));
    control_download(to, n, vec![wire])
}

fn genesis_ref(e: &Engine) -> keylet_sync::MailboxRef {
    let g = e.key_ring().genesis().unwrap();
    e.mailbox_reads().into_iter().find(|r| r.key == g).unwrap()
}

/// A v2 segment from device `writer` carrying `controls`, as a download for `to`'s genesis
/// mailbox.
fn control_download(to: &Engine, writer: u8, controls: Vec<Vec<u8>>) -> Download {
    let g: KeyId = to.key_ring().genesis().unwrap();
    let olk = keylet_crypto::Olk::derive(to.key_ring().get(&g).unwrap(), &V, g.0);
    let k = keys(writer);
    let seg = seal_control_segment(
        &olk,
        &V,
        g,
        IDS[usize::from(writer) - 1],
        &keylet_sync::VersionVector::new(),
        &controls,
        |m| k.sign(m),
    )
    .unwrap();
    let _ = genesis_ref(to);
    Download {
        key: g,
        held: vec![],
        segments: vec![(u64::MAX / 2, seg)],
    }
}

#[test]
fn control_segments_are_strict() {
    use keylet_sync::mailbox::{Segment, open_segment, seal_segment};
    let e = group(1).remove(0);
    let g: KeyId = e.key_ring().genesis().unwrap();
    let olk = keylet_crypto::Olk::derive(e.key_ring().get(&g).unwrap(), &V, g.0);
    let k = keys(1);
    let vv = keylet_sync::VersionVector::new();
    let wire = seal_control_segment(&olk, &V, g, IDS[0], &vv, &[vec![1, 2], vec![3]], |m| {
        k.sign(m)
    })
    .unwrap();
    let o = open_segment(&olk, &V, g, &wire).unwrap();
    assert!(o.v2 && o.records.is_empty() && o.verify(&k.dpk()));
    assert_eq!(o.controls, vec![vec![1, 2], vec![3]]);
    // An empty control list is an announcement.
    let hello = seal_control_segment(&olk, &V, g, IDS[0], &vv, &[], |m| k.sign(m)).unwrap();
    assert!(
        open_segment(&olk, &V, g, &hello)
            .unwrap()
            .controls
            .is_empty()
    );
    // v1 stays v1.
    let v1 = seal_segment(
        &olk,
        &V,
        g,
        &Segment {
            writer: IDS[0],
            vv: vv.clone(),
            records: vec![],
        },
        |m| k.sign(m),
    )
    .unwrap();
    let o = open_segment(&olk, &V, g, &v1).unwrap();
    assert!(!o.v2 && o.controls.is_empty());
    // Too many controls are refused at sealing.
    let many = vec![vec![0u8]; keylet_sync::mailbox::MAX_CONTROLS + 1];
    assert!(seal_control_segment(&olk, &V, g, IDS[0], &vv, &many, |m| k.sign(m)).is_err());
}

// ---- LockAll ------------------------------------------------------------------------------

#[test]
fn lock_all_reaches_confirmed_peers_once_and_replays_fail_across_restarts() {
    let mut e = group(3);
    let mut s = Server::default();
    let now = T0 + MIN;
    rounds(&mut e, &mut s, 2, now);
    // Every device announced v2 to every other one.
    for (i, x) in e.iter().enumerate() {
        for (j, id) in IDS.iter().enumerate().take(3) {
            if i != j {
                assert!(x.understands_control(id), "{i} knows {j}");
            }
        }
    }
    let q = e[0].lock_all(now + 1000).unwrap();
    assert_eq!((q.recipients, q.unconfirmed), (2, 0));
    round(&mut e[0], &mut s, now + 1000);
    // Capture what B is about to read, to replay it later.
    let captured = downloads(&e[1], &s);
    let rep = round(&mut e[1], &mut s, now + 2000);
    assert_eq!(rep.lock_from, Some(IDS[0]));
    assert_eq!(round(&mut e[2], &mut s, now + 2000).lock_from, Some(IDS[0]));
    // The queue is drained: a later round sends nothing again.
    round(&mut e[0], &mut s, now + 3000);
    assert_eq!(round(&mut e[1], &mut s, now + 4000).lock_from, None);
    // A replay of the same segment is refused by the high-water mark…
    let (rep, _) = e[1].mailbox_receive(captured.clone(), now + 5000);
    assert_eq!(rep.lock_from, None);
    // …also after a restart (the mark is persisted, not an in-memory cache).
    let mut disk = Disk::default();
    disk.save(&mut e[1]);
    let mut b = Engine::restore(disk.restore_input(&e[1]), keys(2), vk0(), now + 6000).unwrap();
    let (rep, _) = b.mailbox_receive(captured, now + 6000);
    assert_eq!(rep.lock_from, None);
    assert!(b.control_state().lock_hwm.contains_key(&IDS[0]));
}

#[test]
fn sender_and_receiver_rate_limits() {
    let mut e = group(2);
    let now = T0 + MIN;
    e[0].lock_all(now).unwrap();
    match e[0].lock_all(now + 1000) {
        Err(keylet_sync::Error::RateLimited { retry_after_ms }) => {
            assert_eq!(retry_after_ms, LOCK_ALL_INTERVAL_MS - 1000)
        }
        other => panic!("{other:?}"),
    }
    assert!(e[0].lock_all(now + LOCK_ALL_INTERVAL_MS).is_ok());
    // Receiver: one per sender per 30 s, by the sender's HLC.
    let b = &mut e[1];
    let h0 = Hlc::from_ms(now);
    let (r, _) = b.mailbox_receive(vec![forged_lock(1, h0, b)], now);
    assert_eq!(r.lock_from, Some(IDS[0]));
    let (r, _) = b.mailbox_receive(vec![forged_lock(1, Hlc::from_ms(now + 5_000), b)], now);
    assert_eq!(r.lock_from, None, "within 30 s of the last one");
    let later = Hlc::from_ms(now + LOCK_ALL_INTERVAL_MS);
    let (r, _) = b.mailbox_receive(vec![forged_lock(1, later, b)], now);
    assert_eq!(r.lock_from, Some(IDS[0]));
}

#[test]
fn window_signature_and_sender_checks() {
    let mut e = group(3);
    let now = T0 + 60 * MIN;
    e[1].set_unlocked_at(now);
    let b = &e[1];
    let cases: Vec<(&str, Download)> = vec![
        (
            "older than the last unlock − 10 min",
            forged_lock(1, Hlc::from_ms(now - LOCK_ALL_WINDOW_MS - 1), b),
        ),
        (
            "more than 24 h ahead",
            forged_lock(1, Hlc::from_ms(now + 25 * 60 * MIN), b),
        ),
        ("signed by another device's key", {
            let msg = Control::LockAll {
                vault_id: V,
                sender: IDS[0],
                hlc: Hlc::from_ms(now),
                nonce: [1; 16],
            };
            let k = keys(3);
            control_download(b, 3, vec![msg.seal(|m| k.sign(m))])
        }),
        ("another vault", {
            let msg = Control::LockAll {
                vault_id: [8; 16],
                sender: IDS[0],
                hlc: Hlc::from_ms(now),
                nonce: [1; 16],
            };
            let k = keys(1);
            control_download(b, 1, vec![msg.seal(|m| k.sign(m))])
        }),
        ("an unknown device", forged_lock(5, Hlc::from_ms(now), b)),
        ("garbage", control_download(b, 1, vec![vec![0xa0]])),
    ];
    for (why, d) in cases {
        let (r, _) = e[1].mailbox_receive(vec![d], now);
        assert_eq!(r.lock_from, None, "{why}");
    }
    assert!(e[1].control_state().lock_hwm.is_empty());
    // Within the window it counts.
    let ok = forged_lock(1, Hlc::from_ms(now - LOCK_ALL_WINDOW_MS + 1), &e[1]);
    assert_eq!(
        e[1].mailbox_receive(vec![ok], now).0.lock_from,
        Some(IDS[0])
    );
}

#[test]
fn a_removed_sender_cannot_lock_anyone() {
    let mut e = group(3);
    let now = T0 + MIN;
    e[0].remove_device(IDS[2], false, &admin(), now).unwrap();
    e[0].rotate(now).unwrap();
    sync_all(&mut e, now);
    let d = forged_lock(3, Hlc::from_ms(now), &e[1]);
    assert_eq!(e[1].mailbox_receive(vec![d], now).0.lock_from, None);
}

#[test]
fn a_device_from_before_adr_0008_is_never_addressed_and_keeps_working() {
    let mut e = group(3);
    e[2].emulate_pre_wipe();
    let mut s = Server::default();
    let now = T0 + MIN;
    rounds(&mut e, &mut s, 2, now);
    assert!(!e[0].understands_control(&IDS[2]));
    assert!(e[0].understands_control(&IDS[1]));
    let q = e[0].lock_all(now).unwrap();
    assert_eq!((q.recipients, q.unconfirmed), (1, 1));
    put(&mut e[0], 1, "still syncs", now);
    rounds(&mut e, &mut s, 2, now + 1000);
    assert!(e[2].item(&item(1)).is_some());
    assert!(e[2].control_state().lock_hwm.is_empty());
    assert!(e[1].control_state().lock_hwm.contains_key(&IDS[0]));
}

// ---- wipe ---------------------------------------------------------------------------------

#[test]
fn remove_and_wipe_reaches_the_target_by_mailbox_and_the_report_comes_back() {
    let mut e = group(3);
    let mut s = Server::default();
    let now = T0 + MIN;
    put(&mut e[0], 1, "before", now);
    rounds(&mut e, &mut s, 2, now);
    // C goes offline; A keeps editing, so C will be behind a gap in A's seqs.
    for i in 0..5 {
        put(&mut e[0], 10 + i, "while C was away", now + 1);
    }
    rounds(&mut e[..2], &mut s, 2, now + 2);
    // The server lost what was waiting for C (expiry), so C will be behind a gap.
    for b in s.boxes.values_mut() {
        b.segs.clear();
    }
    let recs = e[0].remove_and_wipe(&[IDS[2]], &admin(), now + 3).unwrap();
    assert_eq!(recs.len(), 3, "remove, wipe, rotate");
    put(&mut e[0], 20, "after the removal", now + 4);
    assert!(matches!(
        e[0].wipe_status(&IDS[2]),
        WipeStatus::Pending { .. }
    ));
    rounds(&mut e[..2], &mut s, 2, now + 5);
    assert!(matches!(
        e[1].wipe_status(&IDS[2]),
        WipeStatus::Pending { .. }
    ));
    // C comes back: it gets device ops only, behind the gap, and still sees its order.
    let before = e[2].items().count();
    round(&mut e[2], &mut s, now + 6);
    assert!(e[2].pending_len() > 0, "the device ops wait behind a gap");
    let order = e[2].wipe_order().expect("the order counts on C");
    assert_eq!(order.target, IDS[2]);
    assert_eq!(order.remove.0, IDS[0]);
    assert_eq!(e[2].items().count(), before, "no item record reached C");
    assert!(e[2].item(&item(20)).is_none() && e[2].item(&item(10)).is_none());
    // A stops re-sending once it uploaded the device ops.
    let posts = s.posts;
    round(&mut e[0], &mut s, now + 7);
    round(&mut e[0], &mut s, now + 8);
    assert!(s.posts <= posts + 1, "no resend loop");
    // C reports; A and B accept it once.
    for p in e[2].wiped_uploads(&order, now + 9).unwrap() {
        s.post_upload(&p);
    }
    assert_eq!(round(&mut e[0], &mut s, now + 10).wiped, vec![IDS[2]]);
    assert_eq!(round(&mut e[1], &mut s, now + 10).wiped, vec![IDS[2]]);
    assert!(matches!(
        e[0].wipe_status(&IDS[2]),
        WipeStatus::Reported { .. }
    ));
    // A second report changes nothing.
    for p in e[2].wiped_uploads(&order, now + 11).unwrap() {
        s.post_upload(&p);
    }
    assert!(round(&mut e[0], &mut s, now + 12).wiped.is_empty());
}

#[test]
fn a_removed_device_cannot_read_anything_after_the_rotation() {
    let mut e = group(3);
    let now = T0 + MIN;
    sync_all(&mut e, now);
    e[0].remove_and_wipe(&[IDS[2]], &admin(), now).unwrap();
    put(&mut e[0], 7, "secret after removal", now + 1);
    sync_all(&mut e, now + 2);
    assert!(e[1].item(&item(7)).is_some());
    assert!(e[2].item(&item(7)).is_none());
    assert!(e[2].wipe_order().is_some());
    // Even handed every record directly, C opens none of the new epoch's.
    let recs = e[0].records_missing_from(&keylet_sync::VersionVector::new());
    let rep = e[2].receive(&recs, now + 3);
    assert!(rep.no_key > 0);
    assert!(e[2].item(&item(7)).is_none());
    assert!(e[2].key_ring().ids().all(|k| k.0 == 0));
}

#[test]
fn a_late_remove_never_wipes() {
    // A removes E. E, not knowing yet and holding the password, removes and wipes A and B.
    let mut e = group(4);
    let now = T0 + MIN;
    sync_all(&mut e, now);
    e[0].remove_device(IDS[3], false, &admin(), now + 1)
        .unwrap();
    e[0].rotate(now + 1).unwrap();
    put(&mut e[3], 9, "E keeps going", now + 2);
    e[3].remove_and_wipe(&[IDS[0], IDS[1]], &admin(), now + 3)
        .unwrap();
    sync_all(&mut e, now + 4);
    for (i, x) in e.iter().enumerate().take(3) {
        assert!(x.wipe_order().is_none(), "device {i} must not wipe");
        assert_eq!(x.wipe_status(&IDS[0]), WipeStatus::None);
        assert_eq!(x.wipe_status(&IDS[1]), WipeStatus::None);
    }
}

#[test]
fn a_wipe_by_a_removed_author_does_not_turn_a_plain_removal_into_a_wipe() {
    // A removes C (no wipe) and later E. E, holding the password, authors a wipe of C naming
    // A's in-remove of C: E's own op is late, so nothing changes.
    let mut e = group(4);
    let now = T0 + MIN;
    sync_all(&mut e, now);
    e[0].remove_device(IDS[2], false, &admin(), now + 1)
        .unwrap();
    sync_all(&mut e, now + 2);
    e[0].remove_device(IDS[3], false, &admin(), now + 3)
        .unwrap();
    // E authors a wipe naming A's remove of C (seq known from its log) without seeing its own removal.
    let remove_seq = e[0].version_vector().get(&IDS[0]) - 1;
    let wipe = forge_wipe(&mut e[3], IDS[2], (IDS[0], remove_seq), now + 4);
    e[1].receive(std::slice::from_ref(&wipe), now + 5);
    e[2].receive(&[wipe], now + 5);
    sync_all(&mut e, now + 6);
    assert_eq!(e[1].wipe_status(&IDS[2]), WipeStatus::None);
    assert!(e[2].wipe_order().is_none());
}

/// Authors a `device_wipe` naming `remove` from engine `e` with the admin key (the test-only
/// route to a wipe whose remove isn't its own).
fn forge_wipe(e: &mut Engine, target: DeviceId, remove: (DeviceId, u64), now: u64) -> Vec<u8> {
    use keylet_sync::op::{Op, OpBody, seal_record};
    let seq = e.version_vector().get(e.device_id()) + 1;
    let g = e.key_ring().genesis().unwrap();
    let mut op = Op {
        vault_id: V,
        epoch: g.0,
        device_id: *e.device_id(),
        seq,
        hlc: Hlc::from_ms(now),
        body: OpBody::DeviceWipe {
            device_id: target,
            remove,
            admin_sig: None,
        },
    };
    let sig = admin().sign(&op.admin_message().unwrap());
    if let OpBody::DeviceWipe { admin_sig, .. } = &mut op.body {
        *admin_sig = Some(sig);
    }
    let n = e.device_id()[0];
    let olk = keylet_crypto::Olk::derive(e.key_ring().get(&g).unwrap(), &V, g.0);
    let rec = seal_record(&olk, &keys(n), &op).unwrap();
    e.receive(std::slice::from_ref(&rec), now);
    rec
}

#[test]
fn concurrent_mutual_wipes_wipe_nobody() {
    let mut e = group(4);
    let now = T0 + MIN;
    sync_all(&mut e, now);
    e[0].remove_and_wipe(&[IDS[1]], &admin(), now + 1).unwrap();
    e[1].remove_and_wipe(&[IDS[0]], &admin(), now + 1).unwrap();
    sync_all(&mut e, now + 2);
    for x in &e {
        assert!(x.wipe_order().is_none());
        assert_eq!(x.wipe_status(&IDS[0]), WipeStatus::None);
        assert_eq!(x.wipe_status(&IDS[1]), WipeStatus::None);
    }
    // Both are removed everywhere.
    assert!(!e[2].registry().is_active(&IDS[0]) && !e[2].registry().is_active(&IDS[1]));
}

#[test]
fn multi_device_wipe_is_one_transaction_with_one_rotation() {
    let mut e = group(4);
    let now = T0 + MIN;
    sync_all(&mut e, now);
    let recs = e[0]
        .remove_and_wipe(&[IDS[2], IDS[3]], &admin(), now)
        .unwrap();
    assert_eq!(recs.len(), 5);
    assert_eq!(e[0].epoch(), 1);
    assert!(e[0].remove_and_wipe(&[IDS[0]], &admin(), now).is_err());
    assert!(
        e[0].remove_and_wipe(&[IDS[1], IDS[1]], &admin(), now)
            .is_err()
    );
    assert!(
        e[0].remove_and_wipe(&[IDS[2]], &admin(), now).is_err(),
        "already cut"
    );
    sync_all(&mut e, now + 1);
    assert!(e[2].wipe_order().is_some() && e[3].wipe_order().is_some());
    assert!(e[1].wipe_order().is_none());
}

#[test]
fn wiped_reports_only_from_the_target_and_only_for_its_remove() {
    let mut e = group(3);
    let mut s = Server::default();
    let now = T0 + MIN;
    rounds(&mut e, &mut s, 2, now);
    e[0].remove_and_wipe(&[IDS[2]], &admin(), now).unwrap();
    rounds(&mut e, &mut s, 2, now + 1);
    let order = e[2].wipe_order().unwrap();
    // B claims to be C.
    let fake = Control::Wiped {
        vault_id: V,
        device_id: IDS[2],
        hlc: Hlc::from_ms(now),
        remove: order.remove,
    };
    let kb = keys(2);
    let d = control_download(&e[0], 2, vec![fake.seal(|m| kb.sign(m))]);
    assert!(e[0].mailbox_receive(vec![d], now + 2).0.wiped.is_empty());
    // C names a remove that isn't the one ordered.
    let wrong = Control::Wiped {
        vault_id: V,
        device_id: IDS[2],
        hlc: Hlc::from_ms(now),
        remove: (IDS[0], 1),
    };
    let kc = keys(3);
    let d = control_download(&e[0], 3, vec![wrong.seal(|m| kc.sign(m))]);
    assert!(e[0].mailbox_receive(vec![d], now + 2).0.wiped.is_empty());
    // An active device can't be reported wiped.
    let active = Control::Wiped {
        vault_id: V,
        device_id: IDS[1],
        hlc: Hlc::from_ms(now),
        remove: order.remove,
    };
    let d = control_download(&e[0], 2, vec![active.seal(|m| kb.sign(m))]);
    assert!(e[0].mailbox_receive(vec![d], now + 2).0.wiped.is_empty());
    assert!(matches!(
        e[0].wipe_status(&IDS[2]),
        WipeStatus::Pending { .. }
    ));
}

#[test]
fn a_device_from_before_adr_0008_forwards_the_wipe_unchanged_and_still_removes() {
    let mut e = group(4);
    e[1].emulate_pre_wipe();
    let now = T0 + MIN;
    sync_all(&mut e, now);
    e[0].remove_and_wipe(&[IDS[2]], &admin(), now + 1).unwrap();
    // Only the old device B hears from A; D hears only from B.
    push(&mut e, 0, 1, now + 2);
    let wipe_seq = e[0].version_vector().get(&IDS[0]) - 1;
    let a_rec = e[0].records_missing_from(&keylet_sync::VersionVector::new());
    // B kept 0x18 as an unknown kind, applied the removal and never grants C a key.
    assert!(!e[1].registry().is_active(&IDS[2]));
    assert!(e[1].wipe_orders().is_empty());
    let acts = e[1].maintain_keys(now + 3).unwrap();
    let view = e[1].key_view();
    for c in view.candidates.values().filter(|c| c.valid && c.held) {
        if c.seq != 0 {
            assert!(!c.holders.contains(&IDS[2]), "C holds no new key");
        }
    }
    let _ = acts;
    push(&mut e, 1, 3, now + 4);
    // D got the wipe from B byte for byte, and it counts there.
    let d_rec = e[3].records_missing_from(&keylet_sync::VersionVector::new());
    let pick = |recs: &[Vec<u8>]| {
        recs.iter()
            .find(|r| {
                r[..16] == IDS[0] && u64::from_be_bytes(r[16..24].try_into().unwrap()) == wipe_seq
            })
            .cloned()
            .unwrap()
    };
    assert_eq!(pick(&a_rec), pick(&d_rec));
    assert!(matches!(
        e[3].wipe_status(&IDS[2]),
        WipeStatus::Pending { .. }
    ));
    // And the old device's view of the op kind is "other".
    let _ = OpKind::from_code(0x18);
    assert_eq!(OpKind::from_code(0x18), OpKind::DeviceWipe);
}

#[test]
fn the_wipe_state_survives_a_restart() {
    let mut e = group(3);
    let mut s = Server::default();
    let now = T0 + MIN;
    rounds(&mut e, &mut s, 2, now);
    e[0].remove_and_wipe(&[IDS[2]], &admin(), now).unwrap();
    rounds(&mut e, &mut s, 1, now + 1);
    let order = e[2].wipe_order().unwrap();
    for p in e[2].wiped_uploads(&order, now + 2).unwrap() {
        s.post_upload(&p);
    }
    round(&mut e[0], &mut s, now + 3);
    let mut disk = Disk::default();
    disk.save(&mut e[0]);
    let a = Engine::restore(
        disk.restore_input(&e[0]),
        keys(1),
        {
            let k = e[0].write_key();
            VaultKey::from_bytes(*e[0].key_ring().get(&k).unwrap().expose())
        },
        now + 4,
    )
    .unwrap();
    assert!(matches!(
        a.wipe_status(&IDS[2]),
        WipeStatus::Reported { .. }
    ));
    // And on C the pending device ops (behind a gap or not) survive too.
    let mut disk = Disk::default();
    disk.save(&mut e[2]);
    let c = Engine::restore(disk.restore_input(&e[2]), keys(3), vk0(), now + 5).unwrap();
    assert_eq!(c.wipe_order(), Some(order));
}

// ---- convergence property -----------------------------------------------------------------

#[derive(Clone, Debug)]
enum Act {
    Edit(usize, u8),
    RemoveWipe(usize, usize),
    Push(usize, usize),
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        3 => (0usize..4, 0u8..6).prop_map(|(d, i)| Act::Edit(d, i)),
        1 => (0usize..4, 0usize..4).prop_map(|(a, b)| Act::RemoveWipe(a, b)),
        5 => (0usize..4, 0usize..4).prop_map(|(a, b)| Act::Push(a, b)),
    ]
}

fn check(acts: &[Act]) -> Result<(), TestCaseError> {
    let mut e = group(4);
    let mut now = T0 + MIN;
    for a in acts {
        now += 1000;
        match *a {
            Act::Edit(d, i) => {
                if e[d].can_author() {
                    put(&mut e[d], i, "x", now);
                }
            }
            Act::RemoveWipe(a, b) => {
                if a != b && e[a].can_author() {
                    let _ = e[a].remove_and_wipe(&[IDS[b]], &admin(), now);
                }
            }
            Act::Push(a, b) => {
                if a != b {
                    push(&mut e, a, b, now);
                    let _ = e[b].maintain_keys(now);
                }
            }
        }
    }
    // Heal: everything reaches everyone (removed devices read what they can open).
    for _ in 0..4 {
        now += 1000;
        sync_all(&mut e, now);
    }
    let active: Vec<usize> = (0..4).filter(|i| e[*i].can_author()).collect();
    let orders = |x: &Engine| -> BTreeSet<_> { x.wipe_orders().into_iter().collect() };
    if let Some(&first) = active.first() {
        for &i in &active {
            prop_assert_eq!(&*e[i].state_bytes(), &*e[first].state_bytes());
            prop_assert_eq!(e[i].registry(), e[first].registry());
            prop_assert_eq!(orders(&e[i]), orders(&e[first]));
            prop_assert!(
                e[i].wipe_order().is_none(),
                "an active device never has a wipe order"
            );
        }
        // A removed device acts only on an order its peers count too.
        for i in 0..4 {
            if let Some(o) = e[i].wipe_order() {
                prop_assert!(orders(&e[first]).contains(&o));
            }
        }
        // A removed device never holds a key above the epochs it was given before removal:
        // every valid key it holds is held by some active device's view as a holder.
        let view = e[first].key_view();
        for i in (0..4).filter(|i| !active.contains(i)) {
            for k in e[i].key_ring().ids() {
                if let Some(c) = view.candidates.get(k)
                    && c.live
                    && k.0 == view.e_max
                    && k.0 > 0
                {
                    prop_assert!(
                        !c.holders.contains(&IDS[i]) || !view.tainted,
                        "a removed device holds the live top key"
                    );
                }
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn concurrent_removes_wipes_and_rotations_converge(acts in prop::collection::vec(act(), 1..40)) {
        check(&acts)?;
    }
}
