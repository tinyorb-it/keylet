//! Bitwarden password-protected JSON: fixtures made by the independent Node generator
//! (`tools/bitwarden-fixtures/gen.mjs`), tampering, hostile parameters and detection.

use data_encoding::BASE64;
use keylet_import::{Format, ImportError, detect, import, import_with_password};
use serde_json::{Value, json};
use std::time::Instant;

const PLAIN: &[u8] = include_bytes!("fixtures/bitwarden.json");
const PBKDF2: &[u8] = include_bytes!("fixtures/bitwarden_protected_pbkdf2.json");
const ARGON2: &[u8] = include_bytes!("fixtures/bitwarden_protected_argon2.json");
const PASSWORD: &str = "correct horse battery staple";

fn doc(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// Flips one ciphertext byte of the EncString in `field` (the MAC then no longer matches).
fn flip_ciphertext(v: &mut Value, field: &str) {
    let s = v[field].as_str().unwrap().to_owned();
    let mut parts: Vec<String> = s.split('|').map(str::to_owned).collect();
    let mut ct = BASE64.decode(parts[1].as_bytes()).unwrap();
    ct[0] ^= 1;
    parts[1] = BASE64.encode(&ct);
    v[field] = Value::String(parts.join("|"));
}

/// Flips one bit of the MAC of the EncString in `field`.
fn flip_mac(v: &mut Value, field: &str) {
    let s = v[field].as_str().unwrap().to_owned();
    let mut parts: Vec<String> = s.split('|').map(str::to_owned).collect();
    let mut mac = BASE64.decode(parts[2].as_bytes()).unwrap();
    mac[0] ^= 1;
    parts[2] = BASE64.encode(&mac);
    v[field] = Value::String(parts.join("|"));
}

#[test]
fn detects_and_requires_a_password() {
    for f in [PBKDF2, ARGON2] {
        assert_eq!(detect(f), Ok(Format::BitwardenJsonProtected));
        assert_eq!(import(f).unwrap_err(), ImportError::PasswordRequired);
    }
}

#[test]
fn right_password_matches_the_plain_import() {
    let plain = import(PLAIN).unwrap();
    for f in [PBKDF2, ARGON2] {
        let got = import_with_password(f, PASSWORD).unwrap();
        assert_eq!(got.format, Format::BitwardenJsonProtected);
        assert_eq!(got.skipped, plain.skipped);
        assert_eq!(got.logins.len(), plain.logins.len());
        assert!(!got.logins.is_empty());
        for (a, b) in got.logins.iter().zip(&plain.logins) {
            assert_eq!(a.title, b.title);
            assert_eq!(a.username, b.username);
            assert_eq!(a.password, b.password);
            assert_eq!(a.urls, b.urls);
            assert_eq!(a.totp, b.totp);
            assert_eq!(a.passkey.is_some(), b.passkey.is_some());
        }
    }
}

#[test]
fn wrong_password_is_rejected() {
    for f in [PBKDF2, ARGON2] {
        assert_eq!(
            import_with_password(f, "wrong").unwrap_err(),
            ImportError::WrongPassword
        );
        assert_eq!(
            import_with_password(f, "").unwrap_err(),
            ImportError::WrongPassword
        );
    }
}

#[test]
fn tampered_data_is_malformed_and_tampered_validation_is_wrong_password() {
    for f in [PBKDF2, ARGON2] {
        let mut v = doc(f);
        flip_ciphertext(&mut v, "data");
        assert!(matches!(
            import_with_password(&bytes(&v), PASSWORD).unwrap_err(),
            ImportError::Malformed(_)
        ));

        let mut v = doc(f);
        flip_mac(&mut v, "data");
        assert!(matches!(
            import_with_password(&bytes(&v), PASSWORD).unwrap_err(),
            ImportError::Malformed(_)
        ));

        let mut v = doc(f);
        flip_mac(&mut v, "encKeyValidation_DO_NOT_EDIT");
        assert_eq!(
            import_with_password(&bytes(&v), PASSWORD).unwrap_err(),
            ImportError::WrongPassword
        );
    }
}

#[test]
fn over_limit_parameters_fail_fast_without_running_the_kdf() {
    let cases = [
        ("kdfType", json!(0), "kdfIterations", json!(10_000_000)),
        ("kdfType", json!(0), "kdfIterations", json!(4_999)),
        ("kdfType", json!(0), "kdfIterations", json!(null)),
        ("kdfType", json!(1), "kdfMemory", json!(4096)),
        ("kdfType", json!(1), "kdfMemory", json!(15)),
        ("kdfType", json!(1), "kdfIterations", json!(11)),
        ("kdfType", json!(1), "kdfIterations", json!(1)),
        ("kdfType", json!(1), "kdfParallelism", json!(17)),
        ("kdfType", json!(1), "kdfParallelism", json!(0)),
        ("kdfType", json!(7), "kdfIterations", json!(5000)),
    ];
    for (k, kv, field, fv) in cases {
        let base = if kv == json!(1) { ARGON2 } else { PBKDF2 };
        let mut v = doc(base);
        v[k] = kv;
        v[field] = fv;
        let t = Instant::now();
        let err = import_with_password(&bytes(&v), PASSWORD).unwrap_err();
        assert_eq!(err, ImportError::Malformed("unsupported key settings"));
        assert!(t.elapsed().as_secs_f32() < 1.0);
    }
}

#[test]
fn account_restricted_export_is_still_unsupported() {
    let want = Err(ImportError::EncryptedBitwarden {
        password_protected: false,
    });
    let mut v = doc(PBKDF2);
    v["passwordProtected"] = json!(false);
    assert_eq!(detect(&bytes(&v)), want);
    assert_eq!(
        import_with_password(&bytes(&v), PASSWORD).unwrap_err(),
        ImportError::EncryptedBitwarden {
            password_protected: false
        }
    );
    v.as_object_mut().unwrap().remove("passwordProtected");
    assert_eq!(detect(&bytes(&v)), want);
}

#[test]
fn password_is_ignored_for_other_formats() {
    let got = import_with_password(PLAIN, "anything").unwrap();
    assert_eq!(got.format, Format::BitwardenJson);
}

#[test]
fn dummy_encrypted_fixture_is_malformed() {
    let dummy = include_bytes!("fixtures/bitwarden_encrypted_password.json");
    assert_eq!(detect(dummy), Ok(Format::BitwardenJsonProtected));
    assert!(matches!(
        import_with_password(dummy, PASSWORD).unwrap_err(),
        ImportError::Malformed(_)
    ));
}
