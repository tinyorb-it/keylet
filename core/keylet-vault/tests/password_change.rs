//! Password change across devices (ADR 0003 §13): the vault half.

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_sync::{DeviceRecord, ReceiveReport, VersionVector};
use keylet_vault::{
    DeviceKeys, Error, LockedVault, Login, Sponsored, UnlockedVault, Vault, Welcome, device_record,
};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";
const NEW: &str = "brand-new-password-one";
const NEW2: &str = "brand-new-password-two";
const NEW3: &str = "third-brand-new-password";
const NEW4: &str = "fourth-brand-new-password";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
}

fn rec(n: u8) -> DeviceRecord {
    device_record(&keys(n), random_bytes().unwrap(), params())
}

fn login(title: &str) -> Login {
    let mut l = Login::new(title, "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l
}

fn join(dir: &Path, name: &str, s: &Sponsored, k: DeviceKeys) -> Result<UnlockedVault, Error> {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(&dir.join(name), &w, PW, params(), k, &s.export.wire)
}

struct Net {
    _dir: tempfile::TempDir,
    kit: String,
    devices: Vec<UnlockedVault>,
}

/// Device `i` (1-based) uses `keys(i)`; A creates, the rest are sponsored by A.
fn net_with(n: u8, records: impl Fn(u8) -> DeviceRecord) -> Net {
    let dir = tempfile::tempdir().unwrap();
    let c =
        Vault::create_with_params(&dir.path().join("d1.db"), PW, params(), keys(1), None).unwrap();
    let mut devices = vec![c.vault];
    for i in 2..=n {
        let s = devices[0].sponsor(PW, records(i)).unwrap();
        devices.push(join(dir.path(), &format!("d{i}.db"), &s, keys(i)).unwrap());
    }
    Net {
        _dir: dir,
        kit: c.recovery_kit.to_string(),
        devices,
    }
}

fn net(n: u8) -> Net {
    net_with(n, rec)
}

fn id_of(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

fn push(from: &UnlockedVault, to: &mut UnlockedVault) -> ReceiveReport {
    let recs = from.records_missing_from(to.version_vector());
    to.receive(&recs).unwrap()
}

fn acks(a: &mut UnlockedVault, b: &mut UnlockedVault) {
    let (ia, ib) = (id_of(a), id_of(b));
    let (va, vb): (VersionVector, VersionVector) =
        (a.version_vector().clone(), b.version_vector().clone());
    a.record_ack(ib, &vb).unwrap();
    a.record_ack(ia, &va).unwrap();
    b.record_ack(ia, &va).unwrap();
    b.record_ack(ib, &vb).unwrap();
}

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

fn opens(path: &Path, pw: &str, k: DeviceKeys) -> bool {
    LockedVault::open(path).unwrap().unlock(pw, k).is_ok()
}

fn wrong(path: &Path, pw: &str, k: DeviceKeys) -> bool {
    matches!(
        LockedVault::open(path).unwrap().unlock(pw, k),
        Err(Error::WrongPassword)
    )
}

fn sorted(mut v: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
    v.sort();
    v
}

#[test]
fn change_reaches_every_device() {
    let mut n = net(3);
    n.devices[0].add(login("One")).unwrap();
    sync_all(&mut n.devices);
    let ids = sorted(vec![id_of(&n.devices[1]), id_of(&n.devices[2])]);
    let report = n.devices[0].change_password(PW, NEW).unwrap();
    assert!(report.sent);
    assert_eq!(sorted(report.delivered.clone()), ids);
    assert!(report.skipped.is_empty());
    sync_all(&mut n.devices);
    let paths: Vec<PathBuf> = n.devices.iter().map(|d| d.path().to_owned()).collect();
    drop(n.devices);
    for (i, p) in paths.iter().enumerate() {
        let k = u8::try_from(i + 1).unwrap();
        assert!(opens(p, NEW, keys(k)), "device {k} opens with new");
        assert!(wrong(p, PW, keys(k)), "device {k} rejects old");
    }
}

#[test]
fn locked_device_applies_at_next_unlock_and_sync() {
    let mut n = net(2);
    sync_all(&mut n.devices);
    let b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    let pb = b.path().to_owned();
    let locked_b = b.lock();
    a.change_password(PW, NEW).unwrap();
    // B is locked: only the old password opens it, and it has not seen the op yet.
    assert!(wrong(&pb, NEW, keys(2)));
    let mut b = locked_b.unlock(PW, keys(2)).unwrap();
    sync(&mut a, &mut b);
    drop(b);
    assert!(opens(&pb, NEW, keys(2)));
    assert!(wrong(&pb, PW, keys(2)));
}

#[test]
fn concurrent_changes_converge_on_the_winner() {
    let mut n = net(3);
    sync_all(&mut n.devices);
    n.devices[0].change_password(PW, NEW).unwrap();
    n.devices[2].change_password(PW, NEW2).unwrap();
    sync_all(&mut n.devices);
    let paths: Vec<PathBuf> = n.devices.iter().map(|d| d.path().to_owned()).collect();
    drop(n.devices);
    let winner = if opens(&paths[0], NEW, keys(1)) {
        (NEW, NEW2, 0usize)
    } else {
        (NEW2, NEW, 2usize)
    };
    for (i, p) in paths.iter().enumerate() {
        let k = u8::try_from(i + 1).unwrap();
        assert!(opens(p, winner.0, keys(k)), "device {k} opens with winner");
    }
    // The loser's own new password no longer opens its author.
    let loser = 2 - winner.2;
    assert!(wrong(
        &paths[loser],
        winner.1,
        keys(u8::try_from(loser + 1).unwrap())
    ));
}

#[test]
fn change_then_rotation() {
    let mut n = net(3);
    sync_all(&mut n.devices);
    let c = n.devices.pop().unwrap();
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.change_password(PW, NEW).unwrap();
    a.remove_device(NEW, id_of(&c), false).unwrap();
    sync(&mut a, &mut b);
    assert_eq!(b.engine().epoch(), 1);
    let pb = b.path().to_owned();
    drop(b);
    drop(c);
    assert!(opens(&pb, NEW, keys(2)));
    assert!(wrong(&pb, PW, keys(2)));
    let b = LockedVault::open(&pb)
        .unwrap()
        .unlock(NEW, keys(2))
        .unwrap();
    assert_eq!(b.engine().epoch(), 1);
}

#[test]
fn rotation_then_change() {
    let mut n = net(3);
    sync_all(&mut n.devices);
    let c = n.devices.pop().unwrap();
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.remove_device(PW, id_of(&c), false).unwrap();
    let report = a.change_password(PW, NEW).unwrap();
    assert_eq!(report.delivered, vec![id_of(&b)]);
    sync(&mut a, &mut b);
    assert_eq!(b.engine().epoch(), 1);
    let pb = b.path().to_owned();
    drop(b);
    let b = LockedVault::open(&pb)
        .unwrap()
        .unlock(NEW, keys(2))
        .unwrap();
    assert_eq!(b.engine().epoch(), 1);
    assert!(wrong(&pb, PW, keys(2)));
}

#[test]
fn recovery_kit_still_works_and_recovery_propagates() {
    let mut n = net(2);
    sync_all(&mut n.devices);
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.change_password(PW, NEW).unwrap();
    sync(&mut a, &mut b);
    let pb = b.path().to_owned();
    let locked = b.lock();
    let mut b = locked.recover(&n.kit, NEW3, keys(2)).unwrap();
    sync(&mut a, &mut b);
    let pa = a.path().to_owned();
    drop((a, b));
    assert!(opens(&pb, NEW3, keys(2)));
    assert!(opens(&pa, NEW3, keys(1)));
    assert!(wrong(&pa, NEW, keys(1)));
}

#[test]
fn admin_actions_use_the_new_password() {
    let mut n = net(2);
    sync_all(&mut n.devices);
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.change_password(PW, NEW).unwrap();
    sync(&mut a, &mut b);
    assert!(matches!(
        b.begin_recovery_rotation(Some(PW)),
        Err(Error::WrongPassword)
    ));
    b.begin_recovery_rotation(Some(NEW)).unwrap();
    b.commit_recovery_rotation().unwrap();
}

#[test]
fn recipient_without_params_is_skipped_and_keeps_its_password() {
    let mut n = net_with(3, |i| {
        let mut r = rec(i);
        if i == 2 {
            r.kdf = Value::Map(vec![]);
        }
        r
    });
    sync_all(&mut n.devices);
    let (b_id, c_id) = (id_of(&n.devices[1]), id_of(&n.devices[2]));
    let report = n.devices[0].change_password(PW, NEW).unwrap();
    assert_eq!(report.skipped, vec![b_id]);
    assert_eq!(report.delivered, vec![c_id]);
    sync_all(&mut n.devices);
    let paths: Vec<PathBuf> = n.devices.iter().map(|d| d.path().to_owned()).collect();
    drop(n.devices);
    assert!(opens(&paths[1], PW, keys(2)));
    assert!(wrong(&paths[1], NEW, keys(2)));
    assert!(opens(&paths[2], NEW, keys(3)));
}

#[test]
fn marker_survives_restart() {
    let mut n = net(2);
    sync_all(&mut n.devices);
    let mut b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.change_password(PW, NEW).unwrap();
    sync(&mut a, &mut b);
    b.change_password(NEW, NEW4).unwrap();
    let pb = b.path().to_owned();
    drop(b);
    for _ in 0..2 {
        assert!(opens(&pb, NEW4, keys(2)));
    }
    assert!(wrong(&pb, NEW, keys(2)));
}

#[test]
fn join_with_other_params_is_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let c =
        Vault::create_with_params(&dir.path().join("a.db"), PW, params(), keys(1), None).unwrap();
    let mut a = c.vault;
    let other = KdfParams {
        m_kib: 16,
        ..params()
    };
    let s = a
        .sponsor(PW, device_record(&keys(2), random_bytes().unwrap(), other))
        .unwrap();
    let e = join(dir.path(), "b.db", &s, keys(2)).unwrap_err();
    assert!(matches!(e, Error::KdfMismatch), "{e:?}");
    assert!(!dir.path().join("b.db").exists());
}

#[test]
fn single_device_reports_sent_with_empty_lists() {
    let dir = tempfile::tempdir().unwrap();
    let c =
        Vault::create_with_params(&dir.path().join("a.db"), PW, params(), keys(1), None).unwrap();
    let mut a = c.vault;
    let report = a.change_password(PW, NEW).unwrap();
    assert!(report.sent);
    assert!(report.delivered.is_empty() && report.skipped.is_empty());
}

#[test]
fn removed_device_changes_only_itself() {
    let mut n = net(3);
    sync_all(&mut n.devices);
    let mut c = n.devices.pop().unwrap();
    let _b = n.devices.pop().unwrap();
    let mut a = n.devices.pop().unwrap();
    a.remove_device(PW, id_of(&c), false).unwrap();
    let recs = a.records_missing_from(c.version_vector());
    c.receive(&recs).unwrap();
    let report = c.change_password(PW, NEW).unwrap();
    assert!(!report.sent);
    assert!(report.delivered.is_empty() && report.skipped.is_empty());
}
