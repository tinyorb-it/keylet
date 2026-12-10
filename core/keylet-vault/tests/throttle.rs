//! Wrong-password throttle on an unlocked vault.

use keylet_crypto::KdfParams;
use keylet_vault::{DeviceKeys, Error, UnlockedVault, Vault};
use std::thread::sleep;
use std::time::Duration;

const PW: &str = "correct horse battery staple";

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn new_vault() -> (tempfile::TempDir, std::path::PathBuf, UnlockedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(), None)
        .unwrap()
        .vault;
    (dir, path, v)
}

fn fail_five(v: &UnlockedVault) {
    for _ in 0..5 {
        assert!(!v.verify_password("nope").unwrap());
    }
}

#[test]
fn five_failures_lock_out_the_right_password() {
    let (_d, _p, v) = new_vault();
    fail_five(&v);
    match v.verify_password(PW) {
        Err(Error::TooManyAttempts { retry_after_ms }) => {
            assert!(retry_after_ms > 0 && retry_after_ms <= 1000)
        }
        other => panic!("expected TooManyAttempts, got {other:?}"),
    }
    sleep(Duration::from_millis(1100));
    assert!(v.verify_password(PW).unwrap());
    // Counter reset: failures are free again.
    fail_five(&v);
}

#[test]
fn admin_actions_share_the_throttle() {
    let (_d, _p, mut v) = new_vault();
    fail_five(&v);
    assert!(matches!(
        v.remove_device(PW, [9u8; 16], false),
        Err(Error::TooManyAttempts { .. })
    ));
    assert!(matches!(
        v.change_password(PW, "new"),
        Err(Error::TooManyAttempts { .. })
    ));
}

#[test]
fn success_before_the_fifth_failure_resets_the_count() {
    let (_d, _p, v) = new_vault();
    for _ in 0..4 {
        assert!(!v.verify_password("nope").unwrap());
    }
    assert!(v.verify_password(PW).unwrap());
    for _ in 0..4 {
        assert!(!v.verify_password("nope").unwrap());
    }
    // Still not locked out: only 4 failures since the reset.
    assert!(v.verify_password(PW).unwrap());
}

#[test]
fn lock_and_unlock_gives_a_fresh_throttle() {
    let (_d, _p, v) = new_vault();
    fail_five(&v);
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert!(v.verify_password(PW).unwrap());
}
