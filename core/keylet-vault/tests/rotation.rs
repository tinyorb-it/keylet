//! VK rotation on the vault: remove + rotate, the epoch switch, locked devices, joiners, the
//! Recovery Kit and password changes across a rotation (ADR 0003 §12).

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_store::Store;
use keylet_sync::op::{OpBody, open_record_ring};
use keylet_sync::{DeviceRecord, ReceiveReport, VersionVector};
use keylet_vault::{
    DeviceKeys, Error, ItemData, LockedVault, Login, Sponsored, UnlockedVault, Vault, Welcome,
};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
}

fn record(k: &DeviceKeys) -> DeviceRecord {
    DeviceRecord {
        device_id: random_bytes().unwrap(),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn login(title: &str) -> Login {
    let mut l = Login::new(title, "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l
}

fn lo(v: &UnlockedVault, id: &[u8; 16]) -> Login {
    let ItemData::Login(l) = &v.get(id).unwrap().data else {
        panic!("not a login");
    };
    l.clone()
}

fn same_items(a: &UnlockedVault, b: &UnlockedVault) {
    assert_eq!(a.list(), b.list());
    for s in a.list() {
        assert_eq!(lo(a, &s.id), lo(b, &s.id));
    }
}

/// A creates the vault; `n - 1` more devices (seeds 2..) are sponsored by A and join.
struct Net {
    dir: tempfile::TempDir,
    kit: String,
    devices: Vec<UnlockedVault>,
}

fn join(dir: &Path, name: &str, s: &Sponsored, k: DeviceKeys) -> Result<UnlockedVault, Error> {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(&dir.join(name), &w, PW, params(), k, &s.export.wire)
}

fn net(n: u8) -> Net {
    let dir = tempfile::tempdir().unwrap();
    let c =
        Vault::create_with_params(&dir.path().join("d1.db"), PW, params(), keys(1), None).unwrap();
    let mut devices = vec![c.vault];
    for i in 2..=n {
        let s = devices[0].sponsor(PW, record(&keys(i))).unwrap();
        let v = join(dir.path(), &format!("d{i}.db"), &s, keys(i)).unwrap();
        devices.push(v);
    }
    Net {
        dir,
        kit: c.recovery_kit.to_string(),
        devices,
    }
}

fn id_of(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

/// Sends everything `from` has that `to` lacks.
fn push(from: &UnlockedVault, to: &mut UnlockedVault) -> ReceiveReport {
    let recs = from.records_missing_from(to.version_vector());
    to.receive(&recs).unwrap()
}

fn acks(a: &mut UnlockedVault, b: &mut UnlockedVault) {
    let (ia, ib) = (id_of(a), id_of(b));
    let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
    a.record_ack(ib, &vb).unwrap();
    a.record_ack(ia, &va).unwrap();
    b.record_ack(ia, &va).unwrap();
    b.record_ack(ib, &vb).unwrap();
}

/// A full exchange between two vaults, both ways, twice.
fn sync(a: &mut UnlockedVault, b: &mut UnlockedVault) {
    for _ in 0..2 {
        push(a, b);
        push(b, a);
        acks(a, b);
    }
}

fn sync_all(devs: &mut [UnlockedVault]) {
    for _ in 0..2 {
        for i in 0..devs.len() {
            for j in (i + 1)..devs.len() {
                let (l, r) = devs.split_at_mut(j);
                sync(&mut l[i], &mut r[0]);
            }
        }
    }
}

fn populate(v: &mut UnlockedVault) {
    let id = v.add(login("One")).unwrap();
    let mut l = lo(v, &id);
    l.password = "changed".into();
    v.update(&id, l).unwrap();
    v.add(login("Two")).unwrap();
    let t = v.add(login("Three")).unwrap();
    v.trash(&t).unwrap();
}

/// (header epoch, epochs of every item row) read straight from the file.
fn disk(path: &Path) -> (u32, Vec<u32>) {
    let s = Store::open(path).unwrap();
    let rows = s.all_items().unwrap();
    (
        s.meta().unwrap().epoch,
        rows.iter().map(|r| r.epoch).collect(),
    )
}

fn assert_disk_epoch(path: &Path, epoch: u32) {
    let (h, rows) = disk(path);
    assert_eq!(h, epoch, "header epoch");
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|e| *e == epoch), "row epochs {rows:?}");
}

fn reopen(v: UnlockedVault, k: DeviceKeys) -> UnlockedVault {
    v.lock().unlock(PW, k).unwrap()
}

#[test]
fn remove_device_rotates_and_switches_epoch() {
    let mut n = net(3);
    populate(&mut n.devices[0]);
    sync_all(&mut n.devices);
    let mut c = n.devices.pop().unwrap();
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    let (pa, pb, pc) = (
        a.path().to_owned(),
        b.path().to_owned(),
        c.path().to_owned(),
    );
    assert_disk_epoch(&pc, 0);

    a.remove_device(PW, id_of(&c), false).unwrap();
    assert_eq!(a.engine().epoch(), 1);
    assert_disk_epoch(&pa, 1);
    let a = reopen(a, keys(1));
    assert_eq!(a.engine().epoch(), 1);

    // B follows.
    let mut a = a;
    push(&a, &mut b);
    assert_eq!(b.engine().epoch(), 1);
    assert_disk_epoch(&pb, 1);
    let mut b = reopen(b, keys(2));
    assert_eq!(b.engine().epoch(), 1);
    same_items(&a, &b);
    acks(&mut a, &mut b);

    // C does not.
    push(&a, &mut c);
    assert_eq!(c.engine().epoch(), 0);
    assert_disk_epoch(&pc, 0);
    let id = a.add(login("After removal")).unwrap();
    let report = push(&a, &mut c);
    assert!(report.no_key >= 1, "{report:?}");
    assert!(c.get(&id).is_err());
    assert!(c.list().iter().all(|s| s.title != "After removal"));
    push(&a, &mut b);
    assert!(b.get(&id).is_ok());
}

#[test]
fn wrong_password_changes_nothing() {
    let mut n = net(3);
    populate(&mut n.devices[0]);
    sync_all(&mut n.devices);
    let c = id_of(&n.devices[2]);
    let a = &mut n.devices[0];
    let vv = a.version_vector().clone();
    let state = a.engine().state_bytes();
    let e = a.remove_device("nope", c, false).unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    let e = a.rotate_vault_key("nope").unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    assert!(a.engine().registry().is_active(&c));
    assert_eq!(a.engine().epoch(), 0);
    assert_eq!(*a.version_vector(), vv);
    assert_eq!(*a.engine().state_bytes(), *state);
    assert_disk_epoch(a.path(), 0);
}

#[test]
fn locked_device_switches_after_unlock() {
    let mut n = net(3);
    populate(&mut n.devices[0]);
    sync_all(&mut n.devices);
    let c = n.devices.pop().unwrap();
    let b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    let pb = b.path().to_owned();
    let locked_b: LockedVault = b.lock();

    a.remove_device(PW, id_of(&c), false).unwrap();

    let mut b = locked_b.unlock(PW, keys(2)).unwrap();
    assert_eq!(b.engine().epoch(), 0);
    assert_disk_epoch(&pb, 0);
    push(&a, &mut b);
    assert_eq!(b.engine().epoch(), 1);
    assert_disk_epoch(&pb, 1);
    let b = reopen(b, keys(2));
    assert_eq!(b.engine().epoch(), 1);
    same_items(&a, &b);
}

#[test]
fn recovery_kit_works_after_rotation() {
    let mut n = net(1);
    let mut a = n.devices.pop().unwrap();
    populate(&mut a);
    a.rotate_vault_key(PW).unwrap();
    assert_eq!(a.engine().epoch(), 1);
    let path = a.path().to_owned();
    let items = a.list();
    let locked = a.lock();
    let r = locked.recover(&n.kit, "new pw", keys(1)).unwrap();
    assert_eq!(r.engine().epoch(), 1);
    assert_eq!(r.list(), items);
    drop(r);
    let u = LockedVault::open(&path)
        .unwrap()
        .unlock("new pw", keys(1))
        .unwrap();
    assert_eq!(u.list(), items);
    assert_disk_epoch(&path, 1);
}

#[test]
fn change_password_after_rotation() {
    let mut n = net(1);
    let mut a = n.devices.pop().unwrap();
    populate(&mut a);
    a.rotate_vault_key(PW).unwrap();
    a.change_password(PW, "second").unwrap();
    let items = a.list();
    let locked = a.lock();
    assert!(matches!(
        locked.unlock(PW, keys(1)),
        Err(Error::WrongPassword)
    ));
    let u = locked.unlock("second", keys(1)).unwrap();
    assert_eq!(u.engine().epoch(), 1);
    assert_eq!(u.list(), items);

    // A later switch re-wraps under the NEW password's LUK.
    let mut u = u;
    u.rotate_vault_key("second").unwrap();
    assert_eq!(u.engine().epoch(), 2);
    let items = u.list();
    let u = u.lock().unlock("second", keys(1)).unwrap();
    assert_eq!(u.list(), items);
}

fn grants_to(a: &UnlockedVault, d: [u8; 16]) -> usize {
    let vid = a.vault_id();
    a.records_missing_from(&VersionVector::default())
        .iter()
        .filter(|r| {
            open_record_ring(a.engine().key_ring(), &vid, r)
                .ok()
                .and_then(|o| o.decode_op(&vid).ok())
                .is_some_and(
                    |op| matches!(op.body, OpBody::VkGrant { device_id, .. } if device_id == d),
                )
        })
        .count()
}

#[test]
fn joiner_after_rotation_reads_everything() {
    let mut n = net(2);
    populate(&mut n.devices[0]);
    sync_all(&mut n.devices);
    let b_id = id_of(&n.devices[1]);
    let mut a = n.devices.swap_remove(0);
    a.remove_device(PW, b_id, true).unwrap();
    assert_eq!(a.engine().epoch(), 1);
    a.add(login("Later one")).unwrap();
    a.add(login("Later two")).unwrap();

    let s = a.sponsor(PW, record(&keys(4))).unwrap();
    let d = join(n.dir.path(), "d4.db", &s, keys(4)).unwrap();
    same_items(&a, &d);
    assert_eq!(d.list().len(), a.list().len());
    assert_eq!(d.engine().key_ring().len(), 2);
    assert_eq!(d.engine().epoch(), 1);
    let d_id = id_of(&d);
    assert_eq!(grants_to(&a, d_id), 1);

    // Maintenance has nothing left to author.
    let before = a.version_vector().get(&id_of(&a));
    a.add(login("Another")).unwrap();
    assert_eq!(a.version_vector().get(&id_of(&a)), before + 1);
    assert_eq!(grants_to(&a, d_id), 1);
}

#[test]
fn cannot_remove_self() {
    let mut n = net(2);
    let a = &mut n.devices[0];
    let me = id_of(a);
    let vv = a.version_vector().clone();
    let e = a.remove_device(PW, me, false).unwrap_err();
    assert!(matches!(e, Error::SelfRemoval), "{e:?}");
    assert_eq!(a.engine().epoch(), 0);
    assert_eq!(*a.version_vector(), vv);
    assert!(a.engine().registry().is_active(&me));
}

#[test]
fn pending_recovery_rotation_survives_a_switch() {
    let mut n = net(1);
    let mut a = n.devices.pop().unwrap();
    populate(&mut a);
    let kit2 = a.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    a.rotate_vault_key(PW).unwrap();
    a.commit_recovery_rotation().unwrap();
    let path: PathBuf = a.path().to_owned();
    let items = a.list();
    let locked = a.lock();
    assert!(matches!(
        locked.recover(&n.kit, "x", keys(1)),
        Err(Error::WrongRecoveryKey)
    ));
    let r = locked.recover(&kit2, "new pw", keys(1)).unwrap();
    assert_eq!(r.engine().epoch(), 1);
    assert_eq!(r.list(), items);
    drop(r);
    assert_disk_epoch(&path, 1);
}
