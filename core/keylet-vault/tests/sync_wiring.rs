//! The vault on the sync engine: minimal writes, history, persistence (ADR 0003 §10).

use keylet_cbor::Value;
use keylet_crypto::KdfParams;
use keylet_store::{Genesis, Store};
use keylet_vault::{DeviceKeys, ItemData, LockedVault, Login, UnlockedVault, Vault};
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

fn full_login() -> Login {
    let mut l = Login::new("Site", "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l.notes = "n".into();
    l
}

fn current(v: &UnlockedVault, id: &[u8; 16]) -> Login {
    let ItemData::Login(l) = &v.get(id).unwrap().data else {
        panic!("not a login");
    };
    l.clone()
}

fn device(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

fn seq(v: &UnlockedVault) -> u64 {
    v.engine().version_vector().get(&device(v))
}

fn writes(v: &UnlockedVault, id: &[u8; 16], f: u64) -> usize {
    v.engine()
        .item(id)
        .and_then(|s| s.field(f))
        .map_or(0, |r| r.writes().len())
}

fn winner(v: &UnlockedVault, id: &[u8; 16], f: u64) -> Value {
    v.engine()
        .item(id)
        .unwrap()
        .field(f)
        .unwrap()
        .winner()
        .unwrap()
        .value
        .get()
        .clone()
}

#[test]
fn minimal_writes() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(full_login()).unwrap();
    let s0 = seq(&v);
    let mut l = current(&v, &id);
    l.password = "pw1".into();
    v.update(&id, l).unwrap();
    assert_eq!(seq(&v), s0 + 1);
    assert_eq!(writes(&v, &id, 18), 2);
    for f in [16, 17, 19, 20] {
        assert_eq!(writes(&v, &id, f), 1, "field {f}");
    }
    // Metadata fields keep only the winner; field 4 was rewritten by the update's op, field 16 not.
    let hlc = |f: u64| {
        v.engine()
            .item(&id)
            .unwrap()
            .field(f)
            .unwrap()
            .winner()
            .unwrap()
            .hlc
    };
    assert_eq!(hlc(4), hlc(18));
    assert_ne!(hlc(4), hlc(16));
    // Identical content writes nothing.
    let s1 = seq(&v);
    let ops = v.engine().log_len();
    v.update(&id, current(&v, &id)).unwrap();
    assert_eq!(seq(&v), s1);
    assert_eq!(v.engine().log_len(), ops);
}

#[test]
fn password_history_newest_first() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(full_login()).unwrap();
    for p in ["pw1", "pw2", "pw3"] {
        let mut l = current(&v, &id);
        l.password = p.into();
        v.update(&id, l).unwrap();
    }
    let st = v.engine().item(&id).unwrap();
    let reg = st.field(18).unwrap();
    let hist: Vec<Value> = reg
        .history()
        .iter()
        .map(|w| w.value.get().clone())
        .collect();
    let t = |s: &str| Value::Text(s.into());
    assert_eq!(hist, [t("pw2"), t("pw1"), t("pw0")]);
    assert_eq!(reg.winner().unwrap().value.get(), &t("pw3"));
}

#[test]
fn trash_and_restore_write_field_two() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(full_login()).unwrap();
    v.trash(&id).unwrap();
    assert!(matches!(winner(&v, &id, 2), Value::Int(_)));
    v.restore(&id).unwrap();
    assert_eq!(winner(&v, &id, 2), Value::Null);
    for f in 16..=20 {
        assert_eq!(writes(&v, &id, f), 1, "field {f}");
    }
    assert_eq!(writes(&v, &id, 2), 1); // metadata keeps only the winner
}

#[test]
fn persistence_roundtrip_with_purge() {
    let (_d, path, mut v) = new_vault();
    let a = v.add(full_login()).unwrap();
    let b = v.add(Login::new("B", "u", "p")).unwrap();
    let c = v.add(Login::new("C", "u", "p")).unwrap();
    let mut l = current(&v, &a);
    l.title = "A2".into();
    v.update(&a, l).unwrap();
    v.trash(&b).unwrap();
    v.restore(&b).unwrap();
    v.trash(&c).unwrap();
    v.delete_forever(&c, PW).unwrap();
    let before = v.list();
    assert!(v.get(&c).is_err());
    assert!(v.engine().item(&c).unwrap().is_purged());
    drop(v.lock());
    let v = unlock(&path);
    assert_eq!(v.list(), before);
    assert!(v.get(&c).is_err());
    assert!(v.list().iter().all(|s| s.id != c));
    assert!(v.engine().item(&c).unwrap().is_purged());
    assert_eq!(current(&v, &a).title, "A2");
}

#[test]
fn solo_vault_keeps_only_device_ops_in_ops() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(full_login()).unwrap();
    let mut l = current(&v, &id);
    l.password = "x".into();
    v.update(&id, l).unwrap();
    v.trash(&id).unwrap();
    drop(v.lock());
    let store = Store::open(&path).unwrap();
    let ops = store.ops().unwrap();
    // device_add (seq 1) and device_caps (ADR 0013 B3, authored at the first save after the
    // item op): neither is compacted.
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].seq, 1);
    assert!(ops[1].seq > 1);
    assert!(ops.iter().all(|o| !o.pending));
    assert!(store.sync_state().unwrap().is_some());
}

#[test]
fn new_vault_genesis_and_ids() {
    let (_d, path, v) = new_vault();
    assert!(v.can_edit());
    let vid = v.vault_id();
    let locked = v.lock();
    assert_eq!(locked.vault_id().unwrap(), vid);
    let meta = Store::open(&path).unwrap().meta().unwrap();
    assert_eq!(
        meta.genesis,
        Some(Genesis {
            device_id: meta.device_id,
            dpk: keys().dpk()
        })
    );
    assert_eq!(locked.unlock(PW, keys()).unwrap().vault_id(), vid);
}

#[test]
fn unknown_fields_are_never_cleared() {
    let (_d, _p, mut v) = new_vault();
    let mut l = full_login();
    l.extra = vec![(40, Value::Text("x".into()))];
    let id = v.add(l).unwrap();
    let mut u = current(&v, &id);
    u.extra.clear();
    u.title = "renamed".into();
    v.update(&id, u).unwrap();
    assert_eq!(winner(&v, &id, 40), Value::Text("x".into()));
    assert_eq!(writes(&v, &id, 40), 1);
    assert_eq!(current(&v, &id).extra, [(40, Value::Text("x".into()))]);
}

#[test]
fn empty_milestone_a_vault_without_genesis_migrates_on_unlock() {
    let (_dir, path, v) = new_vault();
    let device_id = *v.engine().device_id();
    drop(v);
    // An empty Milestone A-style vault: header only, no genesis, no sync state. `create` can no
    // longer produce one (header and first save are one transaction), but old vaults look so.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "UPDATE meta SET genesis_id = NULL, genesis_dpk = NULL, sync_state = NULL;
             DELETE FROM ops; DELETE FROM items;",
        )
        .unwrap();
    }
    assert!(
        Store::open(&path)
            .unwrap()
            .meta()
            .unwrap()
            .genesis
            .is_none()
    );
    let v = unlock(&path);
    assert!(v.can_edit());
    let g = Store::open(&path).unwrap().meta().unwrap().genesis.unwrap();
    assert_eq!(g.device_id, device_id);
    assert_eq!(g.dpk, keys().dpk());
}

#[test]
fn create_refuses_non_empty_file_and_reuses_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.db");
    std::fs::write(&junk, b"0123456789").unwrap();
    let e = Vault::create_with_params(&junk, PW, KdfParams::INSECURE_TEST, keys(), None)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(
        e,
        keylet_vault::Error::Store(keylet_store::Error::AlreadyExists)
    ));
    assert_eq!(std::fs::read(&junk).unwrap(), b"0123456789");

    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    let v = Vault::create_with_params(&empty, PW, KdfParams::INSECURE_TEST, keys(), None)
        .unwrap()
        .vault;
    drop(v);
    assert!(
        Store::open(&empty)
            .unwrap()
            .meta()
            .unwrap()
            .genesis
            .is_some()
    );
}
