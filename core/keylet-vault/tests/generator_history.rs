//! The generator history: the last 50 generated values, encrypted, local to the device, never
//! synced (CRYPTO §5.7).

use keylet_crypto::KdfParams;
use keylet_vault::{
    DeviceKeys, GENERATOR_HISTORY_CAP, GeneratorKind, LockedVault, UnlockedVault, Vault,
};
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

fn values(v: &UnlockedVault) -> Vec<String> {
    v.generator_history()
        .unwrap()
        .into_iter()
        .map(|e| e.value.clone())
        .collect()
}

#[test]
fn starts_empty_and_lists_newest_first_with_kind_and_time() {
    let (_d, _p, mut v) = new_vault();
    assert!(v.generator_history().unwrap().is_empty());
    v.record_generated("first", GeneratorKind::Password)
        .unwrap();
    v.record_generated("second words here", GeneratorKind::Passphrase)
        .unwrap();
    let h = v.generator_history().unwrap();
    assert_eq!(values(&v), ["second words here", "first"]);
    assert_eq!(h[0].kind, GeneratorKind::Passphrase);
    assert_eq!(h[1].kind, GeneratorKind::Password);
    assert!(h[0].at_ms >= h[1].at_ms && h[1].at_ms > 1_700_000_000_000);
}

#[test]
fn keeps_only_the_last_50() {
    let (_d, _p, mut v) = new_vault();
    assert_eq!(GENERATOR_HISTORY_CAP, 50);
    for i in 1..=60 {
        v.record_generated(&format!("pw-{i}"), GeneratorKind::Password)
            .unwrap();
    }
    let got = values(&v);
    assert_eq!(got.len(), 50);
    assert_eq!(got[0], "pw-60");
    assert_eq!(got[49], "pw-11");
}

#[test]
fn recording_a_value_again_moves_it_to_the_top_without_a_duplicate() {
    let (_d, _p, mut v) = new_vault();
    for s in ["a", "b", "c"] {
        v.record_generated(s, GeneratorKind::Password).unwrap();
    }
    v.record_generated("a", GeneratorKind::Password).unwrap();
    assert_eq!(values(&v), ["a", "c", "b"]);
    // An empty value is never recorded.
    v.record_generated("", GeneratorKind::Password).unwrap();
    assert_eq!(values(&v).len(), 3);
}

#[test]
fn survives_lock_unlock_and_clear_removes_it() {
    let (_d, path, mut v) = new_vault();
    v.record_generated("kept", GeneratorKind::Password).unwrap();
    drop(v);
    let mut v = unlock(&path);
    assert_eq!(values(&v), ["kept"]);
    v.clear_generator_history().unwrap();
    assert!(values(&v).is_empty());
    drop(v);
    assert!(values(&unlock(&path)).is_empty());
}

#[test]
fn is_encrypted_at_rest_and_never_synced() {
    let (_d, path, mut v) = new_vault();
    let item = v.add(keylet_vault::Login::new("Site", "me", "pw")).unwrap();
    let vv_before = v.engine().version_vector().clone();
    let items_before = v.list().len();
    let secret = "Zq7-needle-8Vk#unique-secret-value";
    v.record_generated(secret, GeneratorKind::Password).unwrap();
    // No op was authored, so nothing reaches another device; no item appears either.
    assert_eq!(*v.engine().version_vector(), vv_before);
    assert_eq!(v.list().len(), items_before);
    assert!(v.get(&item).is_ok());
    // The database never holds the value in the clear (the WAL is checkpointed on close).
    drop(v);
    for entry in std::fs::read_dir(path.parent().unwrap()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "plaintext found on disk"
        );
    }
}

#[test]
fn a_damaged_record_reads_as_empty_and_is_replaced_by_the_next_write() {
    let (_d, path, mut v) = new_vault();
    v.record_generated("old", GeneratorKind::Password).unwrap();
    drop(v);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute(
        "UPDATE local_records SET record = zeroblob(80) WHERE name = 'generator_history'",
        [],
    )
    .unwrap();
    drop(c);
    let mut v = unlock(&path);
    assert!(values(&v).is_empty());
    v.record_generated("new", GeneratorKind::Password).unwrap();
    assert_eq!(values(&v), ["new"]);
}

#[test]
fn stays_readable_after_a_vault_key_rotation() {
    let (_d, path, mut v) = new_vault();
    v.record_generated("before", GeneratorKind::Password)
        .unwrap();
    v.rotate_vault_key(PW).unwrap();
    assert_eq!(values(&v), ["before"]);
    v.record_generated("after", GeneratorKind::Password)
        .unwrap();
    drop(v);
    assert_eq!(values(&unlock(&path)), ["after", "before"]);
}

#[test]
fn debug_output_never_shows_values() {
    let (_d, _p, mut v) = new_vault();
    v.record_generated("very-secret-gen", GeneratorKind::Password)
        .unwrap();
    let printed = format!("{:?}", v.generator_history().unwrap());
    assert!(!printed.contains("very-secret-gen"), "{printed}");
}
