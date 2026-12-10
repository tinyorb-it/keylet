//! ADR 0013 step 3c: the cutover state in the vault database. A vault that never saw a cutover
//! has none and edits as before; a saved state comes back sealed and bound to this vault.

use keylet_crypto::KdfParams;
use keylet_vault::keylet_sync::engine::Archive;
use keylet_vault::keylet_sync::qsync::QSync;
use keylet_vault::{DeviceKeys, LockedVault, Login, UnlockedVault, Vault};
use std::path::{Path, PathBuf};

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

#[test]
fn a_vault_without_a_cutover_is_unchanged_and_a_saved_state_comes_back() {
    let (_d, path, mut v) = new_vault();
    assert!(v.load_cutover().unwrap().is_none());
    assert_eq!(v.engine().archive(), Archive::default());
    v.add(Login::new("a", "me", "pw")).unwrap();
    let vid = v.vault_id();
    let me = *v.engine().device_id();
    let mut q = QSync::new(vid, me);
    v.save_cutover(&mut q).unwrap();
    drop(v);
    let mut v = unlock(&path);
    let back = v.load_cutover().unwrap().expect("saved");
    assert!(back.is_idle());
    assert_eq!(*back.encode(), *q.encode());
    // An idle state changes nothing: still editable, nothing archived.
    assert_eq!(v.engine().archive(), Archive::default());
    v.add(Login::new("b", "me", "pw")).unwrap();
    assert_eq!(v.list().len(), 2);
    assert!(v.q_keys().unwrap().is_empty());
}

#[test]
fn a_cutover_state_from_another_vault_does_not_open() {
    let (_d1, p1, mut v1) = new_vault();
    let (_d2, p2, v2) = new_vault();
    let mut q = QSync::new(v1.vault_id(), *v1.engine().device_id());
    v1.save_cutover(&mut q).unwrap();
    drop((v1, v2));
    let a = rusqlite_copy(&p1);
    set_state(&p2, &a);
    // The vault still opens (step 3e); the cutover is off and the state is left alone.
    let mut u = unlock(&p2);
    assert_eq!(
        u.cutover_status(0).phase,
        keylet_vault::CutoverPhase::Unreadable
    );
    assert!(u.load_cutover().is_err());
}

fn rusqlite_copy(p: &Path) -> Vec<u8> {
    keylet_store::Store::open(p)
        .unwrap()
        .cutover_state()
        .unwrap()
        .unwrap()
}

fn set_state(p: &Path, b: &[u8]) {
    keylet_store::Store::open(p)
        .unwrap()
        .set_cutover_state(b)
        .unwrap();
}
