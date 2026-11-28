//! Bulk import and the password-gated export read.

use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;
use tuck_crypto::KdfParams;
use tuck_vault::tuck_passkey::{Caller, CreateRequest};
use tuck_vault::{DeviceKeys, Error, LockedVault, Login, UnlockedVault, Vault};

#[path = "fixtures/milestone_a_expected.rs"]
#[allow(dead_code)]
mod expected;

const PW: &str = "correct horse battery staple";

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn new_vault() -> (tempfile::TempDir, PathBuf, UnlockedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(), None)
        .unwrap()
        .vault;
    (dir, path, v)
}

fn unlock(path: &Path) -> UnlockedVault {
    LockedVault::open(path).unwrap().unlock(PW, keys()).unwrap()
}

/// A login holding a real passkey for `(rp, handle)`, made in a scratch vault.
fn passkey_login(rp: &str, handle: u8) -> Login {
    let (_d, _p, mut v) = new_vault();
    let h = [handle];
    let req = CreateRequest {
        rp_id: rp,
        user_handle: &h,
        user_name: "user",
        user_display_name: "User",
        algorithms: &[],
        client_data_hash: [9; 32],
        user_verified: true,
        user_verification_required: false,
    };
    let (id, _) = v
        .passkey_register(&Caller::OsVerified, &req, "Site", &[], None)
        .unwrap();
    v.get(&id).unwrap().as_login().unwrap().clone()
}

fn plain(n: usize) -> Vec<Login> {
    (0..n)
        .map(|i| Login::new(&format!("site {i}"), "u", "p"))
        .collect()
}

fn passkey_count(v: &UnlockedVault) -> usize {
    v.list()
        .iter()
        .filter(|s| v.get(&s.id).unwrap().as_login().unwrap().passkey.is_some())
        .count()
}

#[test]
fn import_adds_and_survives_lock_unlock() {
    let (_d, path, mut v) = new_vault();
    let out = v.import_logins(plain(5)).unwrap();
    assert_eq!((out.added, out.passkeys_already_present), (5, 0));
    assert_eq!(v.list().len(), 5);
    drop(v.lock());
    assert_eq!(unlock(&path).list().len(), 5);
}

#[test]
fn empty_import_is_a_no_op() {
    let (_d, _p, mut v) = new_vault();
    let out = v.import_logins(Vec::new()).unwrap();
    assert_eq!((out.added, out.passkeys_already_present), (0, 0));
    assert!(v.list().is_empty());
}

#[test]
fn trashed_flag_cleared_favorite_kept_dates_clamped() {
    let (_d, _p, mut v) = new_vault();
    let mut a = Login::new("a", "u", "p");
    a.trashed_ms = Some(5);
    a.favorite = true;
    a.created_ms = 1_000;
    let mut b = Login::new("b", "u", "p");
    b.created_ms = i64::MAX;
    let mut c = Login::new("c", "u", "p");
    c.created_ms = -4;
    v.import_logins(vec![a, b, c]).unwrap();
    let get = |t: &str| {
        let s = v.list().into_iter().find(|s| s.title == t).unwrap();
        v.get(&s.id).unwrap().as_login().unwrap().clone()
    };
    let (a, b, c) = (get("a"), get("b"), get("c"));
    assert_eq!(a.trashed_ms, None);
    assert!(a.favorite);
    assert_eq!(a.created_ms, 1_000);
    assert!(a.modified_ms > 1_000);
    assert_eq!(b.created_ms, b.modified_ms);
    assert!(b.created_ms < i64::MAX);
    assert_eq!(c.created_ms, c.modified_ms);
    assert!(c.created_ms > 0);
}

#[test]
fn duplicate_passkey_accounts_are_dropped_and_counted() {
    let (_d, path, mut v) = new_vault();
    let existing = passkey_login("example.com", 1);
    v.import_logins(vec![existing]).unwrap();
    assert_eq!(passkey_count(&v), 1);

    // Same account as the vault's, a new account twice in one batch, and a distinct one.
    let batch = vec![
        passkey_login("example.com", 1),
        passkey_login("example.com", 2),
        passkey_login("example.com", 2),
        passkey_login("other.org", 1),
    ];
    let out = v.import_logins(batch).unwrap();
    // The two whose passkey is already present are otherwise exact copies, so they are skipped
    // rather than added as empty duplicates.
    assert_eq!(out.added, 2);
    assert_eq!(out.passkeys_already_present, 2);
    assert_eq!(out.duplicates_skipped, 2);
    assert_eq!(v.list().len(), 3);
    assert_eq!(passkey_count(&v), 3);
    drop(v.lock());
    assert_eq!(passkey_count(&unlock(&path)), 3);
}

#[test]
fn trashed_passkey_account_still_counts_as_present() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(passkey_login("example.com", 1)).unwrap();
    v.trash(&id).unwrap();
    let out = v
        .import_logins(vec![passkey_login("example.com", 1)])
        .unwrap();
    assert_eq!((out.added, out.passkeys_already_present), (1, 1));
    assert_eq!(passkey_count(&v), 1);
}

#[test]
fn read_only_device_refuses_import_but_can_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.tuckdb");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/milestone-a.tuckdb");
    std::fs::copy(src, &path).unwrap();
    drop(
        LockedVault::open(&path)
            .unwrap()
            .unlock(expected::PASSWORD, keys())
            .unwrap()
            .lock(),
    );
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(
            expected::PASSWORD,
            DeviceKeys::from_secret_bytes(&[9u8; 96]),
        )
        .unwrap();
    assert!(!v.can_edit());
    assert!(matches!(v.import_logins(plain(1)), Err(Error::ReadOnly)));
    let n = v.list().iter().filter(|s| !s.trashed).count();
    assert_eq!(v.logins_for_export(expected::PASSWORD).unwrap().len(), n);
}

#[test]
fn export_checks_the_password_with_the_shared_throttle() {
    let (_d, _p, mut v) = new_vault();
    v.import_logins(plain(2)).unwrap();
    for _ in 0..5 {
        assert!(matches!(
            v.logins_for_export("nope"),
            Err(Error::WrongPassword)
        ));
    }
    assert!(matches!(
        v.logins_for_export("nope"),
        Err(Error::TooManyAttempts { .. })
    ));
    sleep(Duration::from_millis(1100));
    assert_eq!(v.logins_for_export(PW).unwrap().len(), 2);
}

#[test]
fn export_excludes_trashed_and_is_sorted() {
    let (_d, _p, mut v) = new_vault();
    v.add(Login::new("b", "u", "p")).unwrap();
    v.add(Login::new("a", "u", "p")).unwrap();
    let c = v.add(Login::new("c", "u", "p")).unwrap();
    v.trash(&c).unwrap();
    let out = v.logins_for_export(PW).unwrap();
    let titles: Vec<&str> = out.iter().map(|l| l.title.as_str()).collect();
    assert_eq!(titles, ["a", "b"]);
}

#[test]
fn importing_the_same_logins_twice_adds_them_once() {
    let (_d, _p, mut v) = new_vault();
    let mut a = Login::new("Mail", "sam", "pw-1");
    a.urls = vec!["https://mail.example".into()];
    a.totp = Some("JBSWY3DPEHPK3PXP".into());
    let b = Login::new("Bank", "sam", "pw-2");
    let first = v.import_logins(vec![a.clone(), b.clone()]).unwrap();
    assert_eq!((first.added, first.duplicates_skipped), (2, 0));
    let again = v.import_logins(vec![a.clone(), b.clone()]).unwrap();
    assert_eq!((again.added, again.duplicates_skipped), (0, 2));
    assert_eq!(v.list().len(), 2);

    // Any visible difference is a different login; a copy inside one batch counts too.
    let mut changed = a.clone();
    changed.password = "pw-1b".into();
    let out = v.import_logins(vec![changed.clone(), changed]).unwrap();
    assert_eq!((out.added, out.duplicates_skipped), (1, 1));

    // A trashed copy doesn't count: the import brings it back as a live login.
    let id = v.list().into_iter().find(|s| s.title == "Bank").unwrap().id;
    v.trash(&id).unwrap();
    let out = v.import_logins(vec![b]).unwrap();
    assert_eq!((out.added, out.duplicates_skipped), (1, 0));
}
