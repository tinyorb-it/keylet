use keylet_crypto::KdfParams;
use keylet_store::Store;
use keylet_vault::{DeviceKeys, Error, ItemData, LockedVault, Login, Luk, UnlockedVault, Vault};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
}

fn new_vault() -> (tempfile::TempDir, PathBuf, UnlockedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = Vault::create_with_params(&path, PW, params(), keys(), None)
        .unwrap()
        .vault;
    (dir, path, v)
}

fn login(title: &str, user: &str, urls: &[&str]) -> Login {
    let mut l = Login::new(title, user, "pw-secret");
    l.urls = urls.iter().map(|s| s.to_string()).collect();
    l
}

fn titles(v: &[keylet_vault::ItemSummary]) -> Vec<String> {
    v.iter().map(|s| s.title.clone()).collect()
}

#[test]
fn create_lock_unlock_roundtrip() {
    let (_d, path, mut v) = new_vault();
    let mut l = login("GitHub", "octocat", &["https://github.com/login"]);
    l.notes = "some notes".into();
    l.totp = Some("JBSWY3DPEHPK3PXP".into());
    l.favorite = true;
    let id = v.add(l).unwrap();
    let locked = v.lock();
    let v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys())
        .unwrap();
    let item = v.get(&id).unwrap();
    let ItemData::Login(l) = &item.data else {
        panic!("not a login");
    };
    assert_eq!(
        (
            l.title.as_str(),
            l.username.as_str(),
            l.password.as_str(),
            l.notes.as_str()
        ),
        ("GitHub", "octocat", "pw-secret", "some notes")
    );
    assert_eq!(l.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert!(l.favorite && l.created_ms > 0 && l.created_ms == l.modified_ms);
    let s = &v.list()[0];
    assert_eq!(
        (s.primary_host.as_deref(), s.has_totp, s.trashed),
        (Some("github.com"), true, false)
    );
    drop((locked, v));
}

#[test]
fn wrong_password() {
    let (_d, path, v) = new_vault();
    let locked = v.lock();
    assert!(matches!(
        locked.unlock("nope", keys()),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        locked.unlock("", keys()),
        Err(Error::WrongPassword)
    ));
    assert!(locked.unlock(PW, keys()).is_ok());
    assert!(LockedVault::open(&path.with_extension("missing")).is_err());
}

#[test]
fn create_refuses_to_overwrite() {
    let (_d, path, _v) = new_vault();
    assert!(Vault::create_with_params(&path, PW, params(), keys(), None).is_err());
}

#[test]
fn change_password() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login("A", "u", &[])).unwrap();
    assert!(matches!(
        v.change_password("bad", "new pw"),
        Err(Error::WrongPassword)
    ));
    v.change_password(PW, "new pw").unwrap();
    let locked = v.lock();
    assert!(matches!(
        locked.unlock(PW, keys()),
        Err(Error::WrongPassword)
    ));
    assert!(locked.unlock("new pw", keys()).unwrap().get(&id).is_ok());
}

#[test]
fn unlock_with_luk_round_trip_and_wrong_luk() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login("A", "u", &[])).unwrap();
    let secret = *v.unlock_secret();
    let locked = v.lock();
    let u = locked
        .unlock_with_luk(Luk::from_bytes(secret), keys())
        .unwrap();
    assert!(u.get(&id).is_ok());
    assert!(u.can_edit());
    assert!(matches!(
        locked.unlock_with_luk(Luk::from_bytes([1u8; 32]), keys()),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn unlock_with_luk_goes_stale_after_password_change() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login("A", "u", &[])).unwrap();
    let old = *v.unlock_secret();
    v.change_password(PW, "new pw").unwrap();
    let fresh = *v.unlock_secret();
    let locked = v.lock();
    assert!(matches!(
        locked.unlock_with_luk(Luk::from_bytes(old), keys()),
        Err(Error::WrongPassword)
    ));
    let u = locked
        .unlock_with_luk(Luk::from_bytes(fresh), keys())
        .unwrap();
    assert!(u.get(&id).is_ok());
}

#[test]
fn update_trash_restore_delete() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login("Old", "u", &["example.com"])).unwrap();
    let created = v.get(&id).unwrap().as_login().unwrap().created_ms;
    v.update(&id, login("New", "u2", &["example.com"])).unwrap();
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().title, "New");
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().created_ms, created);

    v.trash(&id).unwrap();
    assert!(v.list()[0].trashed);
    assert!(v.search("new").is_empty() && v.matches_for_host("example.com").is_empty());
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert!(v.list()[0].trashed);
    let mut v = v;
    v.restore(&id).unwrap();
    assert_eq!(v.search("new").len(), 1);
    v.trash(&id).unwrap();
    // "Delete forever" needs the master password (ADR 0010 R2): a wrong one deletes nothing.
    assert!(matches!(
        v.delete_forever(&id, "not the password"),
        Err(Error::WrongPassword)
    ));
    assert!(v.get(&id).is_ok());
    v.delete_forever(&id, PW).unwrap();
    assert!(matches!(v.get(&id), Err(Error::NotFound)));
    assert!(matches!(v.delete_forever(&id, PW), Err(Error::NotFound)));
    assert!(matches!(v.trash(&id), Err(Error::NotFound)));
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert!(v.list().is_empty());
    drop(path);
}

#[test]
fn search_ranking() {
    let (_d, _p, mut v) = new_vault();
    v.add(login("Notes about github", "x", &[])).unwrap(); // substring? word prefix
    v.add(login("My Github", "x", &["https://example.org"]))
        .unwrap(); // word prefix
    v.add(login("GitHub Enterprise", "x", &["https://ghe.corp"]))
        .unwrap(); // title prefix
    v.add(login("Code", "x", &["https://www.github.com/login"]))
        .unwrap(); // host match
    v.add(login("Other", "x", &["https://mygithub.dev"]))
        .unwrap(); // substring of host
    let mut fav = login("GitHub Favourite", "x", &[]);
    fav.favorite = true;
    v.add(fav).unwrap();
    let hit = v.search("github.com");
    assert_eq!(titles(&hit), ["Code"]);
    let t = titles(&v.search("github"));
    assert_eq!(
        t,
        [
            "GitHub Favourite",
            "GitHub Enterprise",
            "Code",
            "My Github",
            "Notes about github",
            "Other"
        ]
    );
    assert_eq!(titles(&v.search("GITHUB ent")), ["GitHub Enterprise"]); // whole-string, case-insensitive
    assert_eq!(titles(&v.search("  ghe ")), ["GitHub Enterprise"]); // host word prefix
    assert_eq!(v.search("").len(), 6);
    assert!(v.search("zzz").is_empty());
}

#[test]
fn host_matching() {
    let (_d, _p, mut v) = new_vault();
    v.add(login("exact", "u", &["https://example.com/a"]))
        .unwrap();
    v.add(login("www", "u", &["https://www.example.com"]))
        .unwrap();
    v.add(login("sub", "u", &["https://login.example.com"]))
        .unwrap();
    v.add(login("evil", "u", &["https://example.com.evil.net"]))
        .unwrap();
    // Exact, then `www.`, then the same registrable domain; never a lookalike.
    assert_eq!(
        titles(&v.matches_for_host("example.com")),
        ["exact", "www", "sub"]
    );
    assert_eq!(
        titles(&v.matches_for_host("www.example.com")),
        ["www", "exact", "sub"]
    );
    assert_eq!(
        titles(&v.matches_for_host("https://EXAMPLE.com:8080/x")),
        ["exact", "www", "sub"]
    );
    assert_eq!(
        titles(&v.matches_for_host("login.example.com")),
        ["sub", "exact", "www"]
    );
    assert!(v.matches_for_host("").is_empty());
    // Site candidates: everything matching the host plus logins that mention the label.
    v.add(login(
        "Example Mail (old)",
        "u",
        &["https://mail.other.net"],
    ))
    .unwrap();
    let c = v.site_candidates("login.example.com", "example");
    let mut got: Vec<&str> = c.iter().map(|(s, _, _)| s.title.as_str()).collect();
    got.sort_unstable();
    // "evil" mentions the label in its host, so it is a (Similar) candidate; filling it still needs a host match.
    assert_eq!(got, ["Example Mail (old)", "evil", "exact", "sub", "www"]);
    assert!(
        c.iter()
            .all(|(_, urls, passkey)| !urls.is_empty() && !passkey)
    );
    assert_eq!(v.site_candidates("login.example.com", "").len(), 3);
    // Searching a host puts that host's login first; the rest of the site follows, lookalikes never.
    let hits = titles(&v.search("login.example.com"));
    assert_eq!(hits.first().map(String::as_str), Some("sub"));
    assert!(!hits.iter().any(|t| t == "evil"));
}

#[test]
fn unknown_cbor_keys_survive_edits() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login("A", "u", &[])).unwrap();
    // Inject a payload carrying future keys by re-sealing through the public lifecycle:
    // add via a Login whose `extra` holds them.
    let mut l = login("B", "u", &[]);
    l.extra = vec![
        (
            30,
            keylet_vault::cbor::Value::Text("from the future".into()),
        ),
        (
            77,
            keylet_vault::cbor::Value::Array(vec![keylet_vault::cbor::Value::Int(-3)]),
        ),
    ];
    let id2 = v.add(l.clone()).unwrap();
    v.update(&id, login("A2", "u", &[])).unwrap();
    v.trash(&id2).unwrap();
    v.restore(&id2).unwrap();
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert_eq!(v.get(&id2).unwrap().as_login().unwrap().extra, l.extra);
    drop(path);
}

fn read_all(path: &Path) -> Vec<u8> {
    let mut all = std::fs::read(path).unwrap();
    for ext in ["db-wal", "db-shm"] {
        if let Ok(b) = std::fs::read(path.with_extension(ext)) {
            all.extend(b);
        }
    }
    all
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn raw_files_contain_no_plaintext() {
    let (_d, path, mut v) = new_vault();
    let needles = [
        "Zanzibar-Title",
        "zanzibar-user@x.test",
        "zanzibar-P@ssw0rd!",
        "zanzibar-host.example",
        "zanzibar-notes-body",
    ];
    let mut l = Login::new(needles[0], needles[1], needles[2]);
    l.urls = vec![format!("https://{}/login", needles[3])];
    l.notes = needles[4].into();
    let id = v.add(l.clone()).unwrap();
    v.update(&id, l.clone()).unwrap();
    // Replaced values live on in history: none of them may reach the disk in the clear.
    let history = ["zanzibar-old-1", "zanzibar-old-2", "zanzibar-old-3"];
    for h in history {
        let mut c = l.clone();
        c.password = h.into();
        c.title = format!("{h}-title");
        v.update(&id, c).unwrap();
    }
    v.update(&id, l.clone()).unwrap();
    v.trash(&id).unwrap();
    v.restore(&id).unwrap();
    v.trash(&id).unwrap();
    let wal_present = path.with_extension("db-wal").exists();
    let raw = read_all(&path);
    assert!(wal_present, "expected a -wal file while the vault is open");
    for n in needles.iter().chain(&history) {
        assert!(!contains(&raw, n), "{n} leaked while unlocked");
    }
    assert!(contains(&raw, "TK"), "sanity: envelopes are present");
    let locked = v.lock();
    let v = locked.unlock(PW, keys()).unwrap();
    v.get(&id).unwrap();
    let raw = read_all(&path);
    for n in needles.iter().chain(&history) {
        assert!(!contains(&raw, n), "{n} leaked after lock");
    }
    // Deleted items are not recoverable from free pages either.
    let mut v = v;
    v.delete_forever(&id, PW).unwrap();
    drop(v);
    let raw = read_all(&path);
    assert!(!contains(&raw, "Zanzibar") && !contains(&raw, "zanzibar"));
}

#[test]
fn flipped_bytes_error_never_panic() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login("Tamper", "u", &["example.com"])).unwrap();
    let locked = v.lock();
    let store = Store::open(&path).unwrap();
    let meta = store.meta().unwrap();
    let row = store.get_item(&id).unwrap().unwrap();

    // Every byte of wrap_pw and ik, plus a spread over payload, plus the plaintext columns.
    for i in 0..meta.wrap_pw.len() {
        let mut m = meta.clone();
        m.wrap_pw[i] ^= 0x01;
        store.update_meta(&m).unwrap();
        assert!(locked.unlock(PW, keys()).is_err(), "wrap_pw byte {i}");
    }
    store.update_meta(&meta).unwrap();
    for i in 0..row.ik.len() {
        let mut r = row.clone();
        r.ik[i] ^= 0x80;
        store.put_item(&r).unwrap();
        assert!(locked.unlock(PW, keys()).is_err(), "ik byte {i}");
    }
    let step = (row.payload.len() / 64).max(1);
    for i in (0..row.payload.len())
        .step_by(step)
        .chain([row.payload.len() - 1])
    {
        let mut r = row.clone();
        r.payload[i] ^= 0x10;
        store.put_item(&r).unwrap();
        assert!(locked.unlock(PW, keys()).is_err(), "payload byte {i}");
    }
    // Truncations and a swap of ik/payload.
    for n in [0, 1, 9, 33, 48] {
        let mut r = row.clone();
        r.payload.truncate(n);
        store.put_item(&r).unwrap();
        assert!(locked.unlock(PW, keys()).is_err());
    }
    let r = keylet_store::ItemRow {
        ik: row.payload.clone(),
        payload: row.ik.clone(),
        ..row.clone()
    };
    store.put_item(&r).unwrap();
    assert!(locked.unlock(PW, keys()).is_err());
    // Moving a valid row to another item id must fail (AAD binds the id).
    store.put_item(&row).unwrap();
    store
        .put_item(&keylet_store::ItemRow {
            item_id: [9; 16],
            ..row.clone()
        })
        .unwrap();
    assert!(locked.unlock(PW, keys()).is_err());
    store.delete_item(&[9; 16]).unwrap();
    let r = keylet_store::ItemRow {
        epoch: row.epoch + 1,
        ..row.clone()
    };
    store.put_item(&r).unwrap();
    assert!(locked.unlock(PW, keys()).is_err());
    // Restore: unlock works again.
    store.put_item(&row).unwrap();
    assert!(locked.unlock(PW, keys()).unwrap().get(&id).is_ok());

    // The op log: flip a spread of bytes of every stored record.
    let ops = store.ops().unwrap();
    assert!(!ops.is_empty());
    for op in &ops {
        let step = (op.record.len() / 64).max(1);
        for i in (0..op.record.len())
            .step_by(step)
            .chain([op.record.len() - 1])
        {
            let mut bad = op.record.clone();
            bad[i] ^= 0x04;
            store.delete_log_op(&op.device_id, op.seq).unwrap();
            store.insert_log_op(&op.device_id, op.seq, &bad).unwrap();
            assert!(locked.unlock(PW, keys()).is_err(), "record byte {i}");
        }
        for n in [0, 1, 23, 24, 25, 60] {
            let mut bad = op.record.clone();
            bad.truncate(n);
            store.delete_log_op(&op.device_id, op.seq).unwrap();
            store.insert_log_op(&op.device_id, op.seq, &bad).unwrap();
            assert!(
                locked.unlock(PW, keys()).is_err(),
                "record truncated to {n}"
            );
        }
        store.delete_log_op(&op.device_id, op.seq).unwrap();
        store
            .insert_log_op(&op.device_id, op.seq, &op.record)
            .unwrap();
    }
    // The sync state envelope.
    let blob = store.sync_state().unwrap().unwrap();
    let step = (blob.len() / 64).max(1);
    for i in (0..blob.len()).step_by(step).chain([blob.len() - 1]) {
        let mut bad = blob.clone();
        bad[i] ^= 0x20;
        store.set_sync_state(&bad).unwrap();
        assert!(locked.unlock(PW, keys()).is_err(), "sync_state byte {i}");
    }
    for n in [0, 1, 9, 33] {
        store.set_sync_state(&blob[..n]).unwrap();
        assert!(locked.unlock(PW, keys()).is_err());
    }
    store.set_sync_state(&blob).unwrap();
    assert!(locked.unlock(PW, keys()).unwrap().get(&id).is_ok());
}

#[test]
fn rejects_weak_stored_kdf_params_in_release_semantics() {
    // Params below every class floor are rejected unless the (debug-only) test feature is on;
    // Argon2's own minimums always apply.
    let dir = tempfile::tempdir().unwrap();
    let p = KdfParams {
        m_kib: 1,
        t: 1,
        p: 1,
    };
    assert!(Vault::create_with_params(&dir.path().join("a.db"), PW, p, keys(), None).is_err());
}

// ---- Recovery Key (CRYPTO §7.1) ----

fn created() -> (tempfile::TempDir, PathBuf, UnlockedVault, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let c = Vault::create_with_params(&path, PW, params(), keys(), None).unwrap();
    (dir, path, c.vault, c.recovery_kit.to_string())
}

fn all_db_bytes(dir: &Path) -> Vec<u8> {
    // The main file plus the WAL/SHM side files: data may still sit in the WAL.
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        out.extend(std::fs::read(e.unwrap().path()).unwrap());
    }
    out
}

fn has_bytes(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn recover_with_kit_sets_new_password_and_keeps_items() {
    let (_d, path, mut v, kit) = created();
    assert!(v.has_recovery());
    assert_eq!(kit.len(), 36);
    let id = v
        .add(login("Bank", "me", &["https://bank.example"]))
        .unwrap();
    let locked = v.lock();
    // Typed sloppily: lowercase, no hyphens.
    let typed = kit.replace('-', "").to_lowercase();
    let v = locked
        .recover(&typed, "brand new password", keys())
        .unwrap();
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().title, "Bank");
    drop(v);
    let locked = LockedVault::open(&path).unwrap();
    assert!(matches!(
        locked.unlock(PW, keys()),
        Err(Error::WrongPassword)
    ));
    let v = locked.unlock("brand new password", keys()).unwrap();
    assert!(v.get(&id).is_ok());
    // The kit still works afterwards (recovery does not consume it).
    assert!(v.has_recovery());
    v.lock().recover(&kit, "another one", keys()).unwrap();
}

#[test]
fn recover_rejects_wrong_or_malformed_kits() {
    let (_d, _p, v, kit) = created();
    let locked = v.lock();
    let other = keylet_crypto::RecoveryKey::generate().unwrap().kit_text();
    assert!(matches!(
        locked.recover(&other, "x", keys()).err(),
        Some(Error::WrongRecoveryKey)
    ));
    assert!(matches!(
        locked.recover(&kit[..10], "x", keys()).err(),
        Some(Error::RecoveryKey(
            keylet_crypto::RecoveryKeyError::Incomplete
        ))
    ));
    let mut typo = kit.clone().into_bytes();
    typo[1] = if typo[1] == b'2' { b'3' } else { b'2' };
    assert!(matches!(
        locked
            .recover(&String::from_utf8(typo).unwrap(), "x", keys())
            .err(),
        Some(Error::RecoveryKey(
            keylet_crypto::RecoveryKeyError::BadChecksum
        ))
    ));
    // Nothing changed: the old password still opens the vault.
    assert!(locked.unlock(PW, keys()).is_ok());
}

#[test]
fn rotation_begin_keeps_old_kit_until_commit() {
    let (_d, path, mut v, old_kit) = created();
    let id = v.add(login("A", "u", &[])).unwrap();
    let new_kit = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    assert_ne!(old_kit, new_kit);
    // Nothing is written yet: a second handle on the file still opens with the old kit only.
    let m = Store::open(&path).unwrap().meta().unwrap();
    let old_rpk = m.rpk.clone();
    assert!(
        LockedVault::open(&path)
            .unwrap()
            .recover(&new_kit, "x", keys())
            .is_err()
    );
    v.commit_recovery_rotation().unwrap();
    assert_ne!(Store::open(&path).unwrap().meta().unwrap().rpk, old_rpk);
    assert!(v.has_recovery());
    // The pending key is consumed.
    assert!(matches!(
        v.commit_recovery_rotation(),
        Err(Error::NoPendingRecovery)
    ));
    let locked = v.lock();
    assert!(matches!(
        locked.recover(&old_kit, "x", keys()).err(),
        Some(Error::WrongRecoveryKey)
    ));
    let v = locked.recover(&new_kit, "pw after rotate", keys()).unwrap();
    assert!(v.get(&id).is_ok());
}

#[test]
fn rotation_cancel_keeps_the_old_kit() {
    let (_d, _path, mut v, old_kit) = created();
    v.begin_recovery_rotation(Some(PW)).unwrap();
    v.cancel_recovery_rotation();
    assert!(matches!(
        v.commit_recovery_rotation(),
        Err(Error::NoPendingRecovery)
    ));
    let locked = v.lock();
    assert!(locked.recover(&old_kit, "fresh", keys()).is_ok());
}

#[test]
fn rotation_begin_twice_replaces_the_pending_kit() {
    let (_d, _p, mut v, old_kit) = created();
    let first = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    let second = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    assert_ne!(first, second);
    v.commit_recovery_rotation().unwrap();
    let locked = v.lock();
    assert!(matches!(
        locked.recover(&old_kit, "x", keys()).err(),
        Some(Error::WrongRecoveryKey)
    ));
    assert!(matches!(
        locked.recover(&first, "x", keys()).err(),
        Some(Error::WrongRecoveryKey)
    ));
    assert!(locked.recover(&second, "x", keys()).is_ok());
}

#[test]
fn lock_drops_a_pending_rotation() {
    let (_d, path, mut v, old_kit) = created();
    let pending = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    let locked = v.lock();
    let mut v = locked.unlock(PW, keys()).unwrap();
    assert!(matches!(
        v.commit_recovery_rotation(),
        Err(Error::NoPendingRecovery)
    ));
    let locked = v.lock();
    assert!(locked.recover(&old_kit, "x", keys()).is_ok());
    assert!(matches!(
        LockedVault::open(&path)
            .unwrap()
            .recover(&pending, "x", keys())
            .err(),
        Some(Error::WrongRecoveryKey)
    ));
}

#[test]
fn verify_password_checks_without_changing_anything() {
    let (_d, path, v, kit) = created();
    assert!(v.verify_password(PW).unwrap());
    assert!(!v.verify_password("nope").unwrap());
    assert!(!v.verify_password("").unwrap());
    // Still unlocked, same wraps, same kit.
    let before = Store::open(&path).unwrap().meta().unwrap();
    assert!(v.verify_password(PW).unwrap());
    let after = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(before.wrap_pw, after.wrap_pw);
    assert_eq!(before.salt_pw, after.salt_pw);
    assert!(v.lock().recover(&kit, "x", keys()).is_ok());
}

#[test]
fn vault_without_recovery_can_gain_one() {
    let (_d, path, v, _kit) = created();
    drop(v);
    // Simulate a vault made before the recovery wrap existed.
    let s = Store::open(&path).unwrap();
    let m = s.meta().unwrap();
    s.update_meta(&keylet_store::Meta {
        rpk: None,
        recovery_wrap: None,
        ..m
    })
    .unwrap();
    drop(s);
    let locked = LockedVault::open(&path).unwrap();
    assert!(matches!(
        locked
            .recover("0000-0000-0000-0000-0000-0000-01N0-M", "x", keys())
            .err(),
        Some(Error::NoRecovery)
    ));
    let mut v = locked.unlock(PW, keys()).unwrap();
    assert!(!v.has_recovery());
    let kit = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    assert!(!v.has_recovery());
    v.commit_recovery_rotation().unwrap();
    assert!(v.has_recovery());
    let v = v.lock().recover(&kit, "fresh", keys()).unwrap();
    assert!(v.has_recovery());
}

#[test]
fn recovery_wrap_is_bound_to_vault_and_device() {
    use keylet_crypto::{RecoveryKey, SealedKind, aad_rk_wrap};
    let (_d, path, v, kit) = created();
    drop(v);
    let m = Store::open(&path).unwrap().meta().unwrap();
    let kp = RecoveryKey::parse(&kit).unwrap();
    // ADR 0013 Phase 4: a new vault's Kit has FPK, so its seals are suite 0x02.
    assert_eq!(m.recovery_wrap.as_deref().unwrap()[4], 0x02);
    assert_eq!(m.fpk.as_deref(), Some(kp.frodo_public_key().as_bytes()));
    let wrap = m.recovery_wrap.as_deref().unwrap();
    let pt = kp
        .open(
            SealedKind::RecoveryVk,
            wrap,
            &aad_rk_wrap(&m.vault_id, &m.device_id),
        )
        .unwrap();
    assert_eq!(pt.len(), 36);
    assert_eq!(&pt[32..], &m.epoch.to_be_bytes());
    // The same box does not open for another device or another vault.
    assert!(
        kp.open(
            SealedKind::RecoveryVk,
            wrap,
            &aad_rk_wrap(&m.vault_id, &[0; 16])
        )
        .is_err()
    );
    assert!(
        kp.open(
            SealedKind::RecoveryVk,
            wrap,
            &aad_rk_wrap(&[0; 16], &m.device_id)
        )
        .is_err()
    );
    assert_eq!(m.rpk.as_deref().map(<[u8]>::len), Some(1216));
}

#[test]
fn database_bytes_never_contain_the_kit_or_rk() {
    let (d, _path, mut v, kit) = created();
    v.add(login("A", "u", &[])).unwrap();
    let kit2 = v.begin_recovery_rotation(Some(PW)).unwrap().to_string();
    let rk = keylet_crypto::RecoveryKey::parse(&kit).unwrap();
    let rk2 = keylet_crypto::RecoveryKey::parse(&kit2).unwrap();
    // Checked while the database is open (WAL present) and again after a lock/close.
    let check = |bytes: Vec<u8>| {
        for k in [&kit, &kit2] {
            let compact = k.replace('-', "");
            assert!(!has_bytes(&bytes, k.as_bytes()));
            assert!(!has_bytes(&bytes, compact.as_bytes()));
            assert!(!has_bytes(&bytes, compact.to_lowercase().as_bytes()));
        }
        assert!(!has_bytes(&bytes, rk.expose()));
        assert!(!has_bytes(&bytes, rk2.expose()));
        assert!(!has_bytes(&bytes, PW.as_bytes()));
    };
    // While pending, nothing about kit2 is on disk.
    check(all_db_bytes(d.path()));
    v.commit_recovery_rotation().unwrap();
    check(all_db_bytes(d.path()));
    drop(v.lock());
    check(all_db_bytes(d.path()));
}

#[test]
fn an_item_too_large_to_sync_is_refused_distinctly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = keylet_vault::Vault::create_with_params(
        &path,
        "pw pw pw pw",
        keylet_crypto::KdfParams::INSECURE_TEST,
        keylet_vault::DeviceKeys::from_secret_bytes(&[7u8; 96]),
        None,
    )
    .unwrap()
    .vault;
    let login = |notes: String| keylet_vault::Login {
        title: "t".into(),
        username: String::new(),
        password: String::new(),
        urls: vec![],
        notes,
        totp: None,
        favorite: false,
        created_ms: 0,
        modified_ms: 0,
        trashed_ms: None,
        extra: vec![],
        passkey: None,
    };
    let r = v.add(login("x".repeat(2 << 20)));
    assert!(matches!(r, Err(keylet_vault::Error::ItemTooLarge)), "{r:?}");
    assert!(v.list().is_empty());
    v.add(login("ok".into())).unwrap();
    assert_eq!(v.list().len(), 1);
}

#[test]
fn delete_forever_many_checks_the_password_once_and_is_all_or_nothing() {
    let (_d, path, mut v) = new_vault();
    let a = v.add(login("A", "u", &["a.example"])).unwrap();
    let b = v.add(login("B", "u", &["b.example"])).unwrap();
    assert!(matches!(
        v.delete_forever_many(&[a, b], "not the password"),
        Err(Error::WrongPassword)
    ));
    assert_eq!(v.list().len(), 2);
    // An unknown id stops everything before anything is purged.
    assert!(matches!(
        v.delete_forever_many(&[a, [9; 16]], PW),
        Err(Error::NotFound)
    ));
    assert_eq!(v.list().len(), 2);
    v.delete_forever_many(&[a, b], PW).unwrap();
    assert!(v.list().is_empty());
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert!(v.list().is_empty());
    drop(path);
}

/// ADR 0013 Phase 4 on a vault that never upgraded (no chain): a vault whose Kit predates
/// Phase 4 keeps suite-0x01 seals that its Kit still opens; a new Kit seals with suite 0x02,
/// leaves no suite-0x01 seal behind, and the old Kit opens nothing.
#[test]
fn old_kit_is_suite_1_and_a_new_kit_upgrades_to_suite_2() {
    use keylet_crypto::{RecoveryKey, SealedKind, aad_rk_admin, aad_rk_wrap, seal_to};
    let (_d, path, v, _kit) = created();
    let vk_ep = {
        let m = Store::open(&path).unwrap().meta().unwrap();
        let rk = RecoveryKey::parse(&_kit).unwrap();
        rk.open(
            SealedKind::RecoveryVk,
            m.recovery_wrap.as_deref().unwrap(),
            &aad_rk_wrap(&m.vault_id, &m.device_id),
        )
        .unwrap()
        .to_vec()
    };
    drop(v);
    // Simulate a vault made before Phase 4: a Kit without FPK, both seals suite 0x01.
    let old = RecoveryKey::from_bytes([0x33; 16]);
    let old_kit = old.kit_text().to_string();
    let s = Store::open(&path).unwrap();
    let m = s.meta().unwrap();
    let admin_pt = RecoveryKey::parse(&_kit)
        .unwrap()
        .open(
            SealedKind::RecoveryAdmin,
            m.admin_rk_wrap.as_deref().unwrap(),
            &aad_rk_admin(&m.vault_id, &m.device_id),
        )
        .unwrap()
        .to_vec();
    let rpk = old.public_key();
    s.update_meta(&keylet_store::Meta {
        rpk: Some(rpk.as_bytes().to_vec()),
        fpk: None,
        recovery_wrap: Some(
            seal_to(
                SealedKind::RecoveryVk,
                &rpk,
                &vk_ep,
                &aad_rk_wrap(&m.vault_id, &m.device_id),
            )
            .unwrap(),
        ),
        admin_rk_wrap: Some(
            seal_to(
                SealedKind::RecoveryAdmin,
                &rpk,
                &admin_pt,
                &aad_rk_admin(&m.vault_id, &m.device_id),
            )
            .unwrap(),
        ),
        ..m
    })
    .unwrap();
    drop(s);
    // The old Kit recovers (suite 0x01), and a password change keeps the suite it found.
    let mut v = LockedVault::open(&path)
        .unwrap()
        .recover(&old_kit, "fresh", keys())
        .unwrap();
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(
        (m.recovery_wrap.as_deref().unwrap()[4], m.fpk.clone()),
        (0x01, None)
    );
    // Upgrade: a new Kit.
    let new_kit = v
        .begin_recovery_rotation(Some("fresh"))
        .unwrap()
        .to_string();
    v.commit_recovery_rotation().unwrap();
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(m.recovery_wrap.as_deref().unwrap()[4], 0x02);
    assert_eq!(m.admin_rk_wrap.as_deref().unwrap()[4], 0x02);
    assert!(m.fpk.is_some());
    drop(v);
    // The old Kit no longer opens; the new one does.
    let locked = LockedVault::open(&path).unwrap();
    assert!(matches!(
        locked.recover(&old_kit, "x", keys()).err(),
        Some(Error::WrongRecoveryKey)
    ));
    let v = locked.recover(&new_kit, "again", keys()).unwrap();
    assert!(v.has_recovery());
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(m.recovery_wrap.as_deref().unwrap()[4], 0x02);
    assert_eq!(m.admin_rk_wrap.as_deref().unwrap()[4], 0x02);
}

/// Phase 4 security review, finding S1: a new Kit replaces the header's Recovery seals, and the
/// replaced ones (which the old Kit opens) must not stay at rest in the database file or its
/// WAL while the vault is still open ("the old Kit opens nothing"; ADR 0010 C for rows).
#[test]
fn a_new_kit_leaves_no_old_recovery_seal_in_the_file_or_its_wal() {
    let (d, path, mut v, _kit) = created();
    // Some writes first, so the log holds frames of earlier meta pages too.
    for i in 0..3 {
        v.add(login(&format!("t{i}"), "u", &[])).unwrap();
    }
    let old = Store::open(&path).unwrap().meta().unwrap();
    let old_wraps = [
        old.recovery_wrap.clone().unwrap(),
        old.admin_rk_wrap.clone().unwrap(),
    ];
    v.begin_recovery_rotation(Some(PW)).unwrap();
    v.commit_recovery_rotation().unwrap();
    // Read while the vault is open: closing the last connection would checkpoint on its own.
    let bytes = all_db_bytes(d.path());
    for w in &old_wraps {
        // Any 64-byte window of the old seal (its ct_f or enc) is enough to find it.
        let probe = &w[w.len() / 2..w.len() / 2 + 64];
        assert!(
            !bytes.windows(probe.len()).any(|x| x == probe),
            "a replaced Recovery seal is still in the file or its WAL"
        );
    }
    drop(v);
}
