//! Passkeys in the vault: field 22 and the vault-level operations (PLAN 1.4b).

use keylet_cbor::Value;
use keylet_crypto::KdfParams;
use keylet_vault::keylet_passkey::{Caller, CreateRequest, Error as PkError, Registration};
use keylet_vault::{DeviceKeys, Error, LockedVault, Login, UnlockedVault, Vault};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";
const OS: Caller<'static> = Caller::OsVerified;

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

fn req<'a>(rp: &'a str, handle: &'a [u8], user: &'a str, algs: &'a [i64]) -> CreateRequest<'a> {
    CreateRequest {
        rp_id: rp,
        user_handle: handle,
        user_name: user,
        user_display_name: "Display",
        algorithms: algs,
        client_data_hash: [9; 32],
        user_verified: true,
        user_verification_required: false,
    }
}

fn lo(v: &UnlockedVault, id: &[u8; 16]) -> Login {
    v.get(id).unwrap().as_login().unwrap().clone()
}

fn pk(v: &UnlockedVault, id: &[u8; 16]) -> Option<keylet_vault::keylet_passkey::Passkey> {
    lo(v, id).passkey.clone()
}

fn writes(v: &UnlockedVault, id: &[u8; 16], f: u64) -> usize {
    v.engine()
        .item(id)
        .and_then(|s| s.field(f))
        .map_or(0, |r| r.writes().len())
}

fn verify(reg: &Registration, auth: &[u8], cdh: &[u8; 32], sig: &[u8]) {
    let mut msg = auth.to_vec();
    msg.extend_from_slice(cdh);
    match reg.algorithm {
        -7 => {
            use p256::ecdsa::signature::Verifier;
            use p256::pkcs8::DecodePublicKey;
            let k =
                p256::ecdsa::VerifyingKey::from_public_key_der(&reg.public_key_spki_der).unwrap();
            let s = p256::ecdsa::Signature::from_der(sig).unwrap();
            k.verify(&msg, &s).unwrap();
        }
        -8 => {
            use ed25519_dalek::Verifier;
            use ed25519_dalek::pkcs8::DecodePublicKey;
            let k =
                ed25519_dalek::VerifyingKey::from_public_key_der(&reg.public_key_spki_der).unwrap();
            let s = ed25519_dalek::Signature::from_slice(sig).unwrap();
            k.verify(&msg, &s).unwrap();
        }
        other => panic!("alg {other}"),
    }
}

#[test]
fn register_candidates_assert_both_algorithms() {
    for alg in [-7i64, -8] {
        let (_d, _p, mut v) = new_vault();
        let algs = [alg];
        let (id, reg) = v
            .passkey_register(
                &OS,
                &req("Example.com", &[1, 2], "alice", &algs),
                "Example",
                &[],
                None,
            )
            .unwrap();
        assert_eq!(reg.algorithm, alg);
        let l = lo(&v, &id);
        assert_eq!(
            (l.title.as_str(), l.username.as_str(), l.password.as_str()),
            ("Example", "alice", "")
        );
        assert_eq!(l.urls, ["https://example.com"]);
        assert_eq!(l.passkey.as_ref().unwrap().rp_id, "example.com");

        let c = v.passkey_candidates(&OS, "example.com", &[]).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].item_id, id);
        assert_eq!(c[0].credential_id, reg.credential_id);
        assert_eq!(
            (c[0].title.as_str(), c[0].user_name.as_str()),
            ("Example", "alice")
        );
        assert_eq!(c[0].user_display_name, "Display");
        // allow list filters by credential id
        assert_eq!(
            v.passkey_candidates(&OS, "example.com", std::slice::from_ref(&reg.credential_id))
                .unwrap()
                .len(),
            1
        );
        assert!(
            v.passkey_candidates(&OS, "example.com", &[vec![0xee; 16]])
                .unwrap()
                .is_empty()
        );
        assert!(
            v.passkey_candidates(&OS, "other.com", &[])
                .unwrap()
                .is_empty()
        );

        let cdh = [5u8; 32];
        let a = v
            .passkey_assert(&OS, "example.com", &id, cdh, true, true)
            .unwrap();
        assert_eq!(a.credential_id, reg.credential_id);
        assert_eq!(a.user_handle, [1, 2]);
        verify(&reg, &a.authenticator_data, &cdh, &a.signature);
        // wrong RP and unverified user are refused
        assert!(matches!(
            v.passkey_assert(&OS, "other.com", &id, cdh, true, false),
            Err(Error::Passkey(PkError::WrongRelyingParty))
        ));
        assert!(matches!(
            v.passkey_assert(&OS, "example.com", &id, cdh, false, true),
            Err(Error::Passkey(PkError::UserVerificationRequired))
        ));
    }
}

#[test]
fn web_caller_from_another_origin_cannot_list() {
    let (_d, _p, mut v) = new_vault();
    v.passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "", &[], None)
        .unwrap();
    let evil = Caller::Web {
        origin: "https://evil.test",
        top_origin: None,
        cross_origin_allowed: false,
    };
    assert!(matches!(
        v.passkey_candidates(&evil, "example.com", &[]),
        Err(Error::Passkey(PkError::RpIdNotAllowed))
    ));
    let ok = Caller::Web {
        origin: "https://login.example.com",
        top_origin: None,
        cross_origin_allowed: false,
    };
    assert_eq!(
        v.passkey_candidates(&ok, "example.com", &[]).unwrap().len(),
        1
    );
}

#[test]
fn blank_rp_name_falls_back_to_rp_id() {
    let (_d, _p, mut v) = new_vault();
    let (id, _) = v
        .passkey_register(&OS, &req("example.com", &[1], "a", &[]), "  ", &[], None)
        .unwrap();
    assert_eq!(lo(&v, &id).title, "example.com");
}

#[test]
fn exclude_list_blocks_registration() {
    let (_d, _p, mut v) = new_vault();
    let (_, reg) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    let r = v.passkey_register(
        &OS,
        &req("example.com", &[2], "bob", &[]),
        "E",
        std::slice::from_ref(&reg.credential_id),
        None,
    );
    assert!(matches!(r, Err(Error::PasskeyExcluded)));
    assert_eq!(v.list().len(), 1);
    // An excluded id stored for another RP does not count.
    let r = v.passkey_register(
        &OS,
        &req("other.com", &[2], "bob", &[]),
        "O",
        &[reg.credential_id],
        None,
    );
    assert!(r.is_ok());
}

#[test]
fn same_account_overwrites_in_place() {
    let (_d, _p, mut v) = new_vault();
    let (id1, r1) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    let (id2, r2) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    assert_eq!(id1, id2);
    assert_ne!(r1.credential_id, r2.credential_id);
    assert_eq!(v.list().len(), 1);
    assert_eq!(pk(&v, &id1).unwrap().credential_id, r2.credential_id);
    // A different account on the same site gets its own login.
    let (id3, _) = v
        .passkey_register(&OS, &req("example.com", &[2], "bob", &[]), "E", &[], None)
        .unwrap();
    assert_ne!(id3, id1);
    assert_eq!(
        v.passkey_candidates(&OS, "example.com", &[]).unwrap().len(),
        2
    );
}

#[test]
fn attach_keeps_login_and_moves_the_account() {
    let (_d, _p, mut v) = new_vault();
    let mut l = Login::new("Mine", "alice", "secret");
    l.urls = vec!["https://example.com/login".into()];
    let existing = v.add(l).unwrap();
    // The same account already has a passkey on another login.
    let (other, _) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    assert_ne!(other, existing);
    let (id, reg) = v
        .passkey_register(
            &OS,
            &req("example.com", &[1], "alice", &[]),
            "E",
            &[],
            Some(existing),
        )
        .unwrap();
    assert_eq!(id, existing);
    let l = lo(&v, &existing);
    assert_eq!(l.password, "secret");
    assert_eq!(l.urls, ["https://example.com/login"]);
    assert_eq!(l.passkey.clone().unwrap().credential_id, reg.credential_id);
    // One account, one passkey: the other login lost it but stays.
    assert!(lo(&v, &other).passkey.is_none());
    assert_eq!(
        v.passkey_candidates(&OS, "example.com", &[]).unwrap().len(),
        1
    );
}

#[test]
fn attach_to_occupied_or_missing_login_fails() {
    let (_d, _p, mut v) = new_vault();
    let (alice, ra) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    let r = v.passkey_register(
        &OS,
        &req("example.com", &[2], "bob", &[]),
        "E",
        &[],
        Some(alice),
    );
    assert!(matches!(r, Err(Error::PasskeyOccupied)));
    assert_eq!(pk(&v, &alice).unwrap().credential_id, ra.credential_id);
    let r = v.passkey_register(
        &OS,
        &req("example.com", &[2], "bob", &[]),
        "E",
        &[],
        Some([3; 16]),
    );
    assert!(matches!(r, Err(Error::NotFound)));
    // A trashed login is not a valid target.
    let t = v.add(Login::new("T", "t", "p")).unwrap();
    v.trash(&t).unwrap();
    let r = v.passkey_register(
        &OS,
        &req("example.com", &[2], "bob", &[]),
        "E",
        &[],
        Some(t),
    );
    assert!(matches!(r, Err(Error::NotFound)));
    assert_eq!(v.list().len(), 2);
}

#[test]
fn trashed_login_is_not_offered_or_asserted() {
    let (_d, _p, mut v) = new_vault();
    let (id, _) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    v.trash(&id).unwrap();
    assert!(
        v.passkey_candidates(&OS, "example.com", &[])
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        v.passkey_assert(&OS, "example.com", &id, [0; 32], true, false),
        Err(Error::NotFound)
    ));
    v.restore(&id).unwrap();
    assert_eq!(
        v.passkey_candidates(&OS, "example.com", &[]).unwrap().len(),
        1
    );
}

#[test]
fn remove_clears_only_the_passkey() {
    let (_d, _p, mut v) = new_vault();
    let (id, _) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    v.passkey_remove(&id).unwrap();
    let l = lo(&v, &id);
    assert!(l.passkey.is_none() && l.title == "E");
    assert!(matches!(v.passkey_remove(&id), Err(Error::NotFound)));
    assert!(matches!(v.passkey_remove(&[1; 16]), Err(Error::NotFound)));
    assert!(matches!(
        v.passkey_assert(&OS, "example.com", &id, [0; 32], true, false),
        Err(Error::NotFound)
    ));
    assert_eq!(writes(&v, &id, 22), 2);
    assert_eq!(v.engine().item(&id).unwrap().value(22), Some(&Value::Null));
}

#[test]
fn update_with_unchanged_passkey_keeps_it_and_writes_no_field_22() {
    let (_d, _p, mut v) = new_vault();
    let (id, reg) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    assert_eq!(writes(&v, &id, 22), 1);
    let mut l = lo(&v, &id);
    l.title = "Renamed".into();
    v.update(&id, l).unwrap();
    assert_eq!(writes(&v, &id, 22), 1);
    assert_eq!(writes(&v, &id, 16), 2);
    let l = lo(&v, &id);
    assert_eq!(l.title, "Renamed");
    assert_eq!(l.passkey.as_ref().unwrap().credential_id, reg.credential_id);
    // Updating with a login that carries no passkey (a fresh edit form) is the only way to drop it.
    let mut bare = Login::new("Renamed", "alice", "");
    bare.urls = lo(&v, &id).urls.clone();
    v.update(&id, bare).unwrap();
    assert!(lo(&v, &id).passkey.is_none());
}

#[test]
fn passkey_survives_lock_and_unlock() {
    let (_d, path, mut v) = new_vault();
    let (id, reg) = v
        .passkey_register(&OS, &req("example.com", &[1], "alice", &[]), "E", &[], None)
        .unwrap();
    let before = pk(&v, &id).unwrap();
    drop(v);
    let v = unlock(&path);
    assert_eq!(pk(&v, &id).unwrap(), before);
    let a = v
        .passkey_assert(&OS, "example.com", &id, [4; 32], true, false)
        .unwrap();
    verify(&reg, &a.authenticator_data, &[4; 32], &a.signature);
}

#[test]
fn undecodable_field_22_round_trips_through_extra() {
    let (_d, path, mut v) = new_vault();
    // A record a newer version wrote: algorithm -257 is unknown here.
    let raw = Value::Map(vec![
        (Value::Int(0), Value::Bytes(vec![1; 16])),
        (Value::Int(5), Value::Int(-257)),
    ]);
    let mut l = Login::new("Future", "u", "p");
    l.extra = vec![(22, raw.clone())];
    let id = v.add(l).unwrap();
    assert_eq!(v.engine().item(&id).unwrap().value(22), Some(&raw));
    let back = lo(&v, &id);
    assert!(back.passkey.is_none());
    assert_eq!(back.extra, [(22, raw.clone())]);
    // An unrelated edit leaves the raw value alone (no field-22 write).
    let mut e = back.clone();
    e.title = "Future 2".into();
    v.update(&id, e).unwrap();
    assert_eq!(writes(&v, &id, 22), 1);
    let mut v = {
        drop(v);
        unlock(&path)
    };
    assert_eq!(lo(&v, &id).extra, [(22, raw.clone())]);
    assert!(
        v.passkey_candidates(&OS, "example.com", &[])
            .unwrap()
            .is_empty()
    );
    // The unknown record is someone's passkey: attaching a new one there is refused.
    let r = v.passkey_register(
        &OS,
        &req("example.com", &[9], "zed", &[]),
        "E",
        &[],
        Some(id),
    );
    assert!(matches!(r, Err(Error::PasskeyOccupied)));
    assert_eq!(writes(&v, &id, 22), 1);
    assert_eq!(lo(&v, &id).extra, [(22, raw.clone())]);
}

#[test]
fn directory_lists_live_passkeys_with_user_handles() {
    let (_d, _p, mut v) = new_vault();
    let (_, a) = v
        .passkey_register(
            &OS,
            &req("example.com", &[1, 2], "alice", &[]),
            "",
            &[],
            None,
        )
        .unwrap();
    let (b_id, _) = v
        .passkey_register(&OS, &req("other.test", &[3], "bob", &[]), "", &[], None)
        .unwrap();
    let mut dir = v.passkey_directory();
    dir.sort_by(|x, y| x.rp_id.cmp(&y.rp_id));
    assert_eq!(dir.len(), 2);
    assert_eq!(dir[0].rp_id, "example.com");
    assert_eq!(dir[0].user_handle, vec![1, 2]);
    assert_eq!(dir[0].user_name, "alice");
    assert_eq!(dir[0].credential_id, a.credential_id);
    assert_eq!(dir[1].user_handle, vec![3]);
    v.trash(&b_id).unwrap();
    let dir = v.passkey_directory();
    assert_eq!(dir.len(), 1);
    assert_eq!(dir[0].rp_id, "example.com");
}
