//! The admin key on the vault: who may add and remove devices, and how it survives a password
//! change, a recovery and a Recovery Kit rotation (ADR 0003 §5, §8).

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_store::Store;
use keylet_sync::DeviceRecord;
use keylet_vault::{DeviceKeys, Error, LockedVault, Sponsored, UnlockedVault, Vault, Welcome};
use std::path::Path;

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

fn join(dir: &Path, name: &str, s: &Sponsored, k: DeviceKeys) -> UnlockedVault {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(&dir.join(name), &w, PW, params(), k, &s.export.wire).unwrap()
}

struct Net {
    _dir: tempfile::TempDir,
    kit: String,
    devices: Vec<UnlockedVault>,
}

/// A creates the vault; devices with seeds 2.. are sponsored by A and join.
fn net(n: u8) -> Net {
    let dir = tempfile::tempdir().unwrap();
    let c =
        Vault::create_with_params(&dir.path().join("d1.db"), PW, params(), keys(1), None).unwrap();
    let mut devices = vec![c.vault];
    for i in 2..=n {
        let s = devices[0].sponsor(PW, record(&keys(i))).unwrap();
        devices.push(join(dir.path(), &format!("d{i}.db"), &s, keys(i)));
    }
    Net {
        _dir: dir,
        kit: c.recovery_kit.to_string(),
        devices,
    }
}

fn id_of(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

fn meta(v: &UnlockedVault) -> keylet_store::Meta {
    Store::open(v.path()).unwrap().meta().unwrap()
}

#[test]
fn remove_device_needs_the_right_password_and_authors_nothing_otherwise() {
    let mut n = net(2);
    let b = id_of(&n.devices[1]);
    let a = &mut n.devices[0];
    let (vv, state) = (a.version_vector().clone(), a.engine().state_bytes());
    let e = a.remove_device("nope", b, false).unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    assert_eq!(*a.version_vector(), vv);
    assert_eq!(a.engine().state_bytes(), state);
    assert!(a.engine().registry().is_active(&b));
    a.remove_device(PW, b, false).unwrap();
    assert!(!a.engine().registry().is_active(&b));
}

#[test]
fn a_joiner_can_remove_a_device_with_the_password() {
    let mut n = net(3);
    let c = id_of(&n.devices[2]);
    // B (a joiner) removes C. Bring B up to date with A's adds first.
    let recs = n.devices[0].records_missing_from(n.devices[1].version_vector());
    n.devices[1].receive(&recs).unwrap();
    let b = &mut n.devices[1];
    let e = b.remove_device("nope", c, false).unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    b.remove_device(PW, c, false).unwrap();
    assert!(!b.engine().registry().is_active(&c));
    // A learns of it.
    let recs = n.devices[1].records_missing_from(n.devices[0].version_vector());
    n.devices[0].receive(&recs).unwrap();
    assert!(!n.devices[0].engine().registry().is_active(&c));
}

#[test]
fn change_password_moves_the_admin_key_to_the_new_password() {
    let mut n = net(2);
    let b = id_of(&n.devices[1]);
    let a = &mut n.devices[0];
    let before = meta(a);
    a.change_password(PW, "new pw").unwrap();
    assert_eq!(meta(a).admin_pk, before.admin_pk);
    assert_ne!(meta(a).admin_wrap, before.admin_wrap);
    let e = a.remove_device(PW, b, false).unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    assert!(a.sponsor(PW, record(&keys(9))).is_err());
    a.remove_device("new pw", b, false).unwrap();
    // After a lock and unlock with the new password the admin key is still there.
    let path = a.path().to_owned();
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock("new pw", keys(1))
        .unwrap();
    v.sponsor("new pw", record(&keys(9))).unwrap();
}

#[test]
fn wrong_old_password_leaves_the_admin_wrap_alone() {
    let mut n = net(1);
    let a = &mut n.devices[0];
    let before = meta(a);
    let e = a.change_password("bad", "new pw").unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    assert_eq!(meta(a), before);
}

#[test]
fn after_recover_the_new_password_works_for_admin() {
    let mut n = net(2);
    let b = id_of(&n.devices[1]);
    let path = n.devices[0].path().to_owned();
    let a = n.devices.remove(0);
    let mut r = a.lock().recover(&n.kit, "fresh pw", keys(1)).unwrap();
    let e = r.remove_device(PW, b, false).unwrap_err();
    assert!(matches!(e, Error::WrongPassword), "{e:?}");
    r.remove_device("fresh pw", b, false).unwrap();
    // And the same after a plain unlock with the new password.
    let mut r = r.lock().unlock("fresh pw", keys(1)).unwrap();
    r.sponsor("fresh pw", record(&keys(9))).unwrap();
    assert_eq!(r.path(), path);
}

#[test]
fn after_a_kit_rotation_the_new_kit_restores_admin_and_the_old_does_not() {
    let mut n = net(2);
    let b = id_of(&n.devices[1]);
    let mut a = n.devices.remove(0);
    let kit2 = a.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    a.commit_recovery_rotation().unwrap();
    let locked = a.lock();
    // The old kit no longer opens anything.
    assert!(matches!(
        locked.recover(&n.kit, "x", keys(1)),
        Err(Error::WrongRecoveryKey)
    ));
    let mut r = locked.recover(&kit2, "fresh pw", keys(1)).unwrap();
    r.remove_device("fresh pw", b, false).unwrap();
}

#[test]
fn begin_recovery_rotation_password_rules() {
    let mut n = net(1);
    let a = &mut n.devices[0];
    // No recovery has just happened: the password is required.
    assert!(matches!(
        a.begin_recovery_rotation(None),
        Err(Error::PasswordRequired)
    ));
    assert!(matches!(
        a.begin_recovery_rotation(Some("nope")),
        Err(Error::WrongPassword)
    ));
    // Nothing became pending.
    assert!(matches!(
        a.commit_recovery_rotation(),
        Err(Error::NoPendingRecovery)
    ));
    a.begin_recovery_rotation(Some(PW)).unwrap();
    a.commit_recovery_rotation().unwrap();
}

#[test]
fn recovered_admin_is_consumed_once_and_cancel_drops_it() {
    let mut n = net(1);
    let a = n.devices.remove(0);
    let locked = a.lock();
    let mut r = locked.recover(&n.kit, "fresh pw", keys(1)).unwrap();
    // None works right after a recovery, once.
    r.begin_recovery_rotation(None).unwrap();
    r.cancel_recovery_rotation();
    assert!(matches!(
        r.begin_recovery_rotation(None),
        Err(Error::PasswordRequired)
    ));
    // Recover again: begin(None) then commit; the next None needs the password.
    let mut r = r.lock().recover(&n.kit, "fresh pw", keys(1)).unwrap();
    let kit2 = r.begin_recovery_rotation(None).unwrap().to_string();
    r.commit_recovery_rotation().unwrap();
    assert!(matches!(
        r.begin_recovery_rotation(None),
        Err(Error::PasswordRequired)
    ));
    // The rotation kept admin: the new kit restores it.
    let mut r = r.lock().recover(&kit2, "third pw", keys(1)).unwrap();
    r.sponsor("third pw", record(&keys(5))).unwrap();
}

#[test]
fn lock_drops_the_recovered_admin() {
    let mut n = net(1);
    let a = n.devices.remove(0);
    let r = a.lock().recover(&n.kit, "fresh pw", keys(1)).unwrap();
    let mut r = r.lock().unlock("fresh pw", keys(1)).unwrap();
    assert!(matches!(
        r.begin_recovery_rotation(None),
        Err(Error::PasswordRequired)
    ));
}

/// Rewrites the header as a vault from before the admin key.
fn strip_admin(path: &Path, keep_rk_wrap: bool) {
    let s = Store::open(path).unwrap();
    let mut m = s.meta().unwrap();
    m.admin_pk = if keep_rk_wrap { m.admin_pk } else { None };
    if !keep_rk_wrap {
        m.admin_wrap = None;
    }
    m.admin_rk_wrap = None;
    s.update_meta(&m).unwrap();
}

#[test]
fn a_vault_without_an_admin_key_gets_one_at_unlock() {
    let mut n = net(1);
    let a = n.devices.remove(0);
    let path = a.path().to_owned();
    drop(a.lock());
    strip_admin(&path, false);
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert!(m.admin_pk.is_none() && m.admin_wrap.is_none() && m.admin_rk_wrap.is_none());
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    let apk = v.engine().admin_pk().unwrap();
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(m.admin_pk, Some(apk));
    assert!(m.admin_wrap.is_some() && m.admin_rk_wrap.is_some());
    // It works, now and after a relock.
    let s = v.sponsor(PW, record(&keys(2))).unwrap();
    let _b = join(path.parent().unwrap(), "b.db", &s, keys(2));
    let mut v = v.lock().unlock(PW, keys(1)).unwrap();
    v.sponsor(PW, record(&keys(3))).unwrap();
    // The Kit restores the new admin key too.
    drop(v);
    let mut r = LockedVault::open(&path)
        .unwrap()
        .recover(&n.kit, "fresh pw", keys(1))
        .unwrap();
    r.sponsor("fresh pw", record(&keys(4))).unwrap();
}

#[test]
fn unlock_reseals_a_missing_admin_rk_wrap() {
    let mut n = net(1);
    let a = n.devices.remove(0);
    let path = a.path().to_owned();
    drop(a.lock());
    strip_admin(&path, true);
    assert!(
        Store::open(&path)
            .unwrap()
            .meta()
            .unwrap()
            .admin_rk_wrap
            .is_none()
    );
    let v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    assert!(meta(&v).admin_rk_wrap.is_some());
    let mut r = v.lock().recover(&n.kit, "fresh pw", keys(1)).unwrap();
    r.sponsor("fresh pw", record(&keys(2))).unwrap();
}

#[test]
fn recover_without_admin_rk_wrap_never_fails_and_leaves_no_usable_admin_wrap() {
    let mut n = net(1);
    let a = n.devices.remove(0);
    let path = a.path().to_owned();
    drop(a.lock());
    strip_admin(&path, true);
    let mut r = LockedVault::open(&path)
        .unwrap()
        .recover(&n.kit, "fresh pw", keys(1))
        .unwrap();
    let e = r.sponsor("fresh pw", record(&keys(2))).unwrap_err();
    assert!(
        matches!(e, Error::Sync(keylet_sync::Error::NoAdminKey)),
        "{e:?}"
    );
}

#[test]
fn an_admin_wrap_for_another_key_is_corrupt() {
    let mut n = net(2);
    let b = id_of(&n.devices[1]);
    let a = n.devices.remove(0);
    let path = a.path().to_owned();
    drop(a.lock());
    let s = Store::open(&path).unwrap();
    let mut m = s.meta().unwrap();
    m.admin_pk = Some([9; 32]);
    s.update_meta(&m).unwrap();
    drop(s);
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    let vv = v.version_vector().clone();
    let e = v.remove_device(PW, b, false).unwrap_err();
    assert!(matches!(e, Error::Corrupt), "{e:?}");
    let e = v.sponsor(PW, record(&keys(3))).unwrap_err();
    assert!(matches!(e, Error::Corrupt), "{e:?}");
    assert_eq!(*v.version_vector(), vv);
}
