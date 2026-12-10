//! Milestone A -> sync data model migration (ADR 0003 §8), against a real Milestone A vault.

use keylet_cbor::{Value, encode};
use keylet_store::{Genesis, Store};
use keylet_vault::{DeviceKeys, Error, ItemData, LockedVault, Login, UnlockedVault};
use std::path::{Path, PathBuf};

#[path = "fixtures/milestone_a_expected.rs"]
mod expected;
use expected::{DEVICE_ID, Expected, ITEMS, KIT, PASSWORD, VAULT_ID};

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn other_keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[9u8; 96])
}

fn fixture_copy() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.keyletdb");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/milestone-a.keyletdb");
    std::fs::copy(src, &path).unwrap();
    (dir, path)
}

fn unlock(path: &Path) -> UnlockedVault {
    LockedVault::open(path)
        .unwrap()
        .unlock(PASSWORD, keys())
        .unwrap()
}

fn login<'a>(v: &'a UnlockedVault, id: &[u8; 16]) -> &'a Login {
    let ItemData::Login(l) = &v.get(id).unwrap().data else {
        panic!("not a login");
    };
    l
}

fn extras(l: &Login) -> Vec<(u64, Vec<u8>)> {
    let mut e: Vec<_> = l.extra.iter().map(|(k, v)| (*k, encode(v))).collect();
    e.sort();
    e
}

fn kept_extras(e: &Expected) -> Vec<(u64, Vec<u8>)> {
    e.extra
        .iter()
        .filter(|(k, _)| *k >= 26)
        .map(|(k, b)| (*k, b.to_vec()))
        .collect()
}

fn assert_items_intact(v: &UnlockedVault) {
    assert_eq!(v.list().len(), ITEMS.len());
    for e in ITEMS {
        let l = login(v, &e.id);
        assert_eq!(l.title, e.title);
        assert_eq!(l.username, e.username);
        assert_eq!(l.password, e.password);
        assert_eq!(l.urls, e.urls);
        assert_eq!(l.notes, e.notes);
        assert_eq!(l.totp.as_deref(), e.totp);
        assert_eq!(l.favorite, e.favorite);
        assert_eq!(l.created_ms, e.created_ms);
        assert_eq!(l.modified_ms, e.modified_ms);
        assert_eq!(l.trashed_ms, e.trashed_ms);
        assert_eq!(extras(l), kept_extras(e), "extras of {}", e.title);
    }
}

fn vv(v: &UnlockedVault) -> u64 {
    v.engine().version_vector().get(&DEVICE_ID)
}

#[test]
fn unlock_migrates_and_items_are_intact() {
    let (_d, path) = fixture_copy();
    let store = Store::open(&path).unwrap();
    assert!(store.meta().unwrap().genesis.is_none());
    drop(store);
    assert_eq!(
        LockedVault::open(&path).unwrap().vault_id().unwrap(),
        VAULT_ID
    );
    let v = unlock(&path);
    assert_items_intact(&v);
}

#[test]
fn engine_state_after_migration() {
    let (_d, path) = fixture_copy();
    let v = unlock(&path);
    let eng = v.engine();
    assert_eq!(eng.visible_items().len(), 5);
    for e in ITEMS {
        let st = eng.item(&e.id).expect("item in engine");
        let mut expect: Vec<(u64, Value)> = vec![
            (0, Value::Int(0)),
            (1, Value::Bool(e.favorite)),
            (3, Value::Int(e.created_ms.into())),
            (4, Value::Int(e.modified_ms.into())),
            (16, Value::Text(e.title.into())),
            (17, Value::Text(e.username.into())),
            (18, Value::Text(e.password.into())),
            (
                19,
                Value::Array(e.urls.iter().map(|u| Value::Text((*u).into())).collect()),
            ),
            (20, Value::Text(e.notes.into())),
        ];
        if let Some(t) = e.totp {
            expect.push((21, Value::Text(t.into())));
        }
        if let Some(t) = e.trashed_ms {
            expect.push((2, Value::Int(t.into())));
        }
        let l = login(&v, &e.id);
        for (k, v) in &l.extra {
            expect.push((*k, v.clone()));
        }
        for (f, val) in &expect {
            let reg = st.field(*f).unwrap_or_else(|| panic!("field {f} missing"));
            assert_eq!(reg.writes().len(), 1, "field {f} of {}", e.title);
            let w = reg.winner().unwrap();
            assert_eq!(w.device, DEVICE_ID);
            assert_eq!(w.value.get(), val, "field {f} of {}", e.title);
        }
        let mut have: Vec<u64> = st.fields().map(|(f, _)| f).collect();
        let mut want: Vec<u64> = expect.iter().map(|(f, _)| *f).collect();
        have.sort_unstable();
        want.sort_unstable();
        assert_eq!(have, want, "field set of {}", e.title);
        for f in [5u64, 22, 23, 24, 25] {
            assert!(st.field(f).is_none());
        }
    }
    let reg = eng.registry();
    assert!(reg.is_active(&DEVICE_ID));
    assert_eq!(reg.dpk(&DEVICE_ID), Some(keys().dpk()));
    assert_eq!(vv(&v), 7); // migration ops + the device_caps op (ADR 0013 B3)
    assert_eq!(eng.log_len(), 2); // device_add + device_caps
}

#[test]
fn store_after_migration_and_second_unlock() {
    let (_d, path) = fixture_copy();
    let v = unlock(&path);
    drop(v.lock());
    let store = Store::open(&path).unwrap();
    assert_eq!(
        store.meta().unwrap().genesis,
        Some(Genesis {
            device_id: DEVICE_ID,
            dpk: keys().dpk()
        })
    );
    let ops = store.ops().unwrap();
    assert_eq!(ops.len(), 2); // device_add + device_caps (ADR 0013 B3)
    assert!(!ops[0].pending);
    assert_eq!(ops[0].seq, 1);
    assert!(store.sync_state().unwrap().is_some());
    drop(store);
    let v = unlock(&path);
    assert_items_intact(&v);
    assert_eq!(vv(&v), 7);
    assert_eq!(v.engine().log_len(), 2);
}

#[test]
fn edit_after_migration_keeps_history() {
    let (_d, path) = fixture_copy();
    let mut v = unlock(&path);
    let id = ITEMS[0].id;
    let mut l = login(&v, &id).clone();
    l.password = "hunter4".into();
    v.update(&id, l).unwrap();
    let st = v.engine().item(&id).unwrap();
    let reg = st.field(18).unwrap();
    assert_eq!(
        reg.winner().unwrap().value.get(),
        &Value::Text("hunter4".into())
    );
    assert!(
        reg.history()
            .iter()
            .any(|w| w.value.get() == &Value::Text("hunter3-new".into()))
    );
}

#[test]
fn unlock_migration_creates_the_admin_key() {
    let (_d, path) = fixture_copy();
    assert!(
        Store::open(&path)
            .unwrap()
            .meta()
            .unwrap()
            .admin_pk
            .is_none()
    );
    let v = unlock(&path);
    let apk = v.engine().admin_pk().unwrap();
    let m = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(m.admin_pk, Some(apk));
    assert!(m.admin_wrap.is_some() && m.admin_rk_wrap.is_some());
    // The key works: the password opens it, so a device can be removed or sponsored later.
    assert!(
        v.lock()
            .unlock(PASSWORD, keys())
            .unwrap()
            .engine()
            .admin_pk()
            == Some(apk)
    );
}

#[test]
fn recover_migration_creates_the_admin_key_and_keeps_it_for_rotation() {
    let (_d, path) = fixture_copy();
    let mut v = LockedVault::open(&path)
        .unwrap()
        .recover(KIT, "new pw", keys())
        .unwrap();
    let apk = v.engine().admin_pk().unwrap();
    assert_eq!(
        Store::open(&path).unwrap().meta().unwrap().admin_pk,
        Some(apk)
    );
    v.begin_recovery_rotation(None).unwrap();
    v.commit_recovery_rotation().unwrap();
}

#[test]
fn recover_migrates() {
    let (_d, path) = fixture_copy();
    let v = LockedVault::open(&path)
        .unwrap()
        .recover(KIT, "new pw", keys())
        .unwrap();
    assert_items_intact(&v);
    assert_eq!(vv(&v), 7); // + device_caps (ADR 0013 B3)
    let locked = v.lock();
    let v = locked.unlock("new pw", keys()).unwrap();
    assert_items_intact(&v);
    assert!(matches!(
        locked.unlock(PASSWORD, keys()),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn wrong_password_migrates_nothing() {
    let (_d, path) = fixture_copy();
    assert!(matches!(
        LockedVault::open(&path).unwrap().unlock("nope", keys()),
        Err(Error::WrongPassword)
    ));
    assert!(
        Store::open(&path)
            .unwrap()
            .meta()
            .unwrap()
            .genesis
            .is_none()
    );
}

#[test]
fn other_keys_open_read_only() {
    let (_d, path) = fixture_copy();
    drop(unlock(&path).lock());
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(PASSWORD, other_keys())
        .unwrap();
    assert_items_intact(&v);
    assert!(!v.can_edit());
    let id = ITEMS[0].id;
    let l = login(&v, &id).clone();
    let mut changed = l.clone();
    changed.password = "x".into();
    assert!(matches!(
        v.add(Login::new("a", "b", "c")),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(v.update(&id, changed), Err(Error::ReadOnly)));
    assert!(matches!(v.trash(&id), Err(Error::ReadOnly)));
    assert!(matches!(v.restore(&id), Err(Error::ReadOnly)));
    assert!(matches!(
        v.delete_forever(&id, PASSWORD),
        Err(Error::ReadOnly)
    ));
    assert_eq!(vv(&v), 7); // + device_caps, authored at the first unlock (ADR 0013 B3)
    assert_items_intact(&v);
    drop(v);
    let ops = Store::open(&path).unwrap().ops().unwrap();
    assert_eq!(ops.len(), 2);
}

#[test]
fn unlock_with_luk_on_milestone_a_vault_needs_the_password() {
    let (_d, path) = fixture_copy();
    let meta = Store::open(&path).unwrap().meta().unwrap();
    let params = keylet_crypto::KdfParams {
        m_kib: meta.kdf_m,
        t: meta.kdf_t,
        p: meta.kdf_p,
    };
    let mkey = keylet_crypto::derive_mkey(PASSWORD, &meta.salt_pw, params).unwrap();
    let luk = keylet_crypto::derive_luk(&mkey, &meta.vault_id, &meta.device_id);
    let r = LockedVault::open(&path)
        .unwrap()
        .unlock_with_luk(luk, keys());
    assert!(matches!(r, Err(Error::PasswordRequired)));
    // Nothing was migrated: the password path still works.
    assert_items_intact(&unlock(&path));
}
