//! Account history: the per-field past values the sync engine keeps (ADR 0003 §4), read-only.

use keylet_crypto::KdfParams;
use keylet_vault::{
    DeviceKeys, DeviceMeta, Error, HistoryEntry, HistoryField, LockedVault, Login, UnlockedVault,
    Vault,
};
use std::path::PathBuf;

const PW: &str = "correct horse battery staple";

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn new_vault() -> (tempfile::TempDir, PathBuf, UnlockedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let meta = DeviceMeta {
        name: "Test Mac".into(),
        platform: "macOS".into(),
        model: "Mac".into(),
    };
    let v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(), Some(meta))
        .unwrap()
        .vault;
    (dir, path, v)
}

fn login() -> Login {
    let mut l = Login::new("Site", "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l.notes = "first".into();
    l
}

fn change(v: &mut UnlockedVault, id: &[u8; 16], f: impl FnOnce(&mut Login)) {
    let mut l = v.get(id).unwrap().as_login().unwrap().clone();
    f(&mut l);
    v.update(id, l).unwrap();
}

fn values(h: &[HistoryEntry], field: HistoryField) -> Vec<String> {
    h.iter()
        .filter(|e| e.field == field)
        .map(|e| e.value.clone())
        .collect()
}

#[test]
fn a_new_item_has_no_history() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    assert!(v.item_history(&id).unwrap().is_empty());
}

#[test]
fn replaced_values_are_listed_newest_first_per_field() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    change(&mut v, &id, |l| l.password = "pw1".into());
    change(&mut v, &id, |l| {
        l.password = "pw2".into();
        l.username = "me2".into();
    });
    let h = v.item_history(&id).unwrap();
    assert_eq!(values(&h, HistoryField::Password), ["pw1", "pw0"]);
    assert_eq!(values(&h, HistoryField::Username), ["me"]);
    // Untouched fields and metadata (modified time, favourite, trash) have no history.
    assert!(values(&h, HistoryField::Title).is_empty());
    assert!(values(&h, HistoryField::Notes).is_empty());
    assert!(values(&h, HistoryField::Urls).is_empty());
    assert_eq!(h.len(), 3);
}

#[test]
fn entries_say_when_and_on_which_device() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    let before = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    change(&mut v, &id, |l| l.password = "pw1".into());
    let h = v.item_history(&id).unwrap();
    let e = &h[0];
    assert_eq!(e.device, *v.engine().device_id());
    assert!(e.this_device);
    assert_eq!(e.device_name.as_deref(), Some("Test Mac"));
    // The entry is stamped with when the *old value was written* (creation), not replaced.
    assert!(e.at_ms <= before, "{} > {before}", e.at_ms);
    assert!(e.at_ms > 1_700_000_000_000);
}

#[test]
fn urls_notes_title_and_cleared_totp_are_covered() {
    let (_d, _p, mut v) = new_vault();
    let mut l = login();
    l.totp = Some("JBSWY3DPEHPK3PXP".into());
    let id = v.add(l).unwrap();
    change(&mut v, &id, |l| {
        l.title = "Site 2".into();
        l.notes = "second".into();
        l.urls = vec!["https://a.test".into(), "https://b.test".into()];
        l.totp = None;
    });
    let h = v.item_history(&id).unwrap();
    assert_eq!(values(&h, HistoryField::Title), ["Site"]);
    assert_eq!(values(&h, HistoryField::Notes), ["first"]);
    assert_eq!(values(&h, HistoryField::Urls), ["https://example.com"]);
    // The cleared one-time-code secret is history: the old value is what was replaced.
    assert_eq!(values(&h, HistoryField::Totp), ["JBSWY3DPEHPK3PXP"]);
    change(&mut v, &id, |l| l.urls = vec!["https://c.test".into()]);
    let h = v.item_history(&id).unwrap();
    assert_eq!(
        values(&h, HistoryField::Urls),
        ["https://a.test\nhttps://b.test", "https://example.com"]
    );
}

#[test]
fn history_is_capped_at_32_per_field() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    for i in 1..=40 {
        change(&mut v, &id, |l| l.password = format!("pw{i}"));
    }
    let h = v.item_history(&id).unwrap();
    let pw = values(&h, HistoryField::Password);
    assert_eq!(pw.len(), keylet_vault::keylet_sync::HISTORY_CAP);
    assert_eq!(pw[0], "pw39");
    assert_eq!(pw[31], "pw8");
}

#[test]
fn restoring_is_a_normal_edit_that_pushes_the_current_value_into_history() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    change(&mut v, &id, |l| l.password = "pw1".into());
    change(&mut v, &id, |l| l.password = "pw2".into());
    let seq_before = v.engine().version_vector().get(v.engine().device_id());
    // Restore "pw0": write it as the current value through the ordinary update.
    change(&mut v, &id, |l| l.password = "pw0".into());
    assert_eq!(
        v.engine().version_vector().get(v.engine().device_id()),
        seq_before + 1
    );
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().password, "pw0");
    let h = v.item_history(&id).unwrap();
    assert_eq!(values(&h, HistoryField::Password), ["pw2", "pw1", "pw0"]);
    // And it survives a lock/unlock.
    let v = v.lock();
    drop(v);
    let v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys())
        .unwrap();
    let h = v.item_history(&id).unwrap();
    assert_eq!(values(&h, HistoryField::Password), ["pw2", "pw1", "pw0"]);
}

#[test]
fn unknown_trashed_and_deleted_items() {
    let (_d, _p, mut v) = new_vault();
    assert!(matches!(v.item_history(&[9; 16]), Err(Error::NotFound)));
    let id = v.add(login()).unwrap();
    change(&mut v, &id, |l| l.password = "pw1".into());
    v.trash(&id).unwrap();
    // A trashed item still has its history (it can be restored from the trash view).
    assert_eq!(
        values(&v.item_history(&id).unwrap(), HistoryField::Password),
        ["pw0"]
    );
    v.delete_forever(&id, PW).unwrap();
    assert!(matches!(v.item_history(&id), Err(Error::NotFound)));
}

#[test]
fn values_are_never_debug_printed() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    change(&mut v, &id, |l| l.password = "hunter2-secret".into());
    change(&mut v, &id, |l| l.password = "pw2".into());
    let h = v.item_history(&id).unwrap();
    let printed = format!("{h:?}");
    assert!(!printed.contains("hunter2-secret"), "{printed}");
    assert!(!printed.contains("pw0"), "{printed}");
}

// ---- "Save account history" (ADR 0010 B) ----------------------------------------------

#[test]
fn account_history_is_on_by_default_and_the_switch_persists() {
    let (_d, path, mut v) = new_vault();
    assert!(v.account_history_enabled());
    v.set_account_history(false).unwrap();
    assert!(!v.account_history_enabled());
    // Setting the same value again writes nothing.
    let seq = v.engine().version_vector().get(v.engine().device_id());
    v.set_account_history(false).unwrap();
    assert_eq!(v.engine().version_vector().get(v.engine().device_id()), seq);
    // The settings item is not a login: it never shows in the list.
    assert!(v.list().is_empty());
    drop(v);
    let v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys())
        .unwrap();
    assert!(!v.account_history_enabled());
    assert!(v.list().is_empty());
}

#[test]
fn with_history_off_new_values_are_not_kept_and_earlier_history_stays() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    change(&mut v, &id, |l| l.password = "pw1".into());
    v.set_account_history(false).unwrap();
    change(&mut v, &id, |l| l.password = "pw2".into());
    change(&mut v, &id, |l| l.password = "pw3".into());
    let h = v.item_history(&id).unwrap();
    // "pw0" was history already; "pw1" was the value when the switch went off (written while
    // history was on, so it is kept like earlier history); "pw2" was written while off.
    assert_eq!(values(&h, HistoryField::Password), ["pw1", "pw0"]);
    // Restore with history off: the old value comes back, the replaced one is not kept.
    change(&mut v, &id, |l| l.password = "pw0".into());
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().password, "pw0");
    let h = v.item_history(&id).unwrap();
    assert_eq!(values(&h, HistoryField::Password), ["pw1", "pw0"]);
    // The same after a restart (state rebuilt from base and log).
    drop(v);
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys())
        .unwrap();
    assert_eq!(
        values(&v.item_history(&id).unwrap(), HistoryField::Password),
        ["pw1", "pw0"]
    );
    // Back on: recording resumes from now; nothing written while off comes back.
    v.set_account_history(true).unwrap();
    change(&mut v, &id, |l| l.password = "pw4".into());
    change(&mut v, &id, |l| l.password = "pw5".into());
    assert_eq!(
        values(&v.item_history(&id).unwrap(), HistoryField::Password),
        ["pw4", "pw1", "pw0"]
    );
}

// ---- ADR 0010 C/D: deleting history behind the master password --------------------------

fn pw_history(v: &UnlockedVault, id: &[u8; 16]) -> Vec<String> {
    values(&v.item_history(id).unwrap(), HistoryField::Password)
}

fn set_pw(v: &mut UnlockedVault, id: &[u8; 16], pw: &str) {
    change(v, id, |l| l.password = pw.into());
}

#[test]
fn purge_all_deletes_replaced_values_and_keeps_the_current_one() {
    let (_d, path, mut v) = new_vault();
    let a = v.add(login()).unwrap();
    let mut other = login();
    other.title = "Other".into();
    let b = v.add(other).unwrap();
    for pw in ["pw1", "pw2", "pw3"] {
        set_pw(&mut v, &a, pw);
        set_pw(&mut v, &b, pw);
    }
    assert_eq!(pw_history(&v, &a), ["pw2", "pw1", "pw0"]);
    v.purge_history_all(PW).unwrap();
    for id in [&a, &b] {
        assert!(v.item_history(id).unwrap().is_empty());
        assert_eq!(v.get(id).unwrap().as_login().unwrap().password, "pw3");
    }
    // The value that was current at the purge stays as history once it is replaced.
    set_pw(&mut v, &a, "pw4");
    assert_eq!(pw_history(&v, &a), ["pw3"]);
    // It survives a lock and unlock (the purge is stored, not only in memory).
    let v = v.lock().unlock(PW, keys()).unwrap();
    assert_eq!(pw_history(&v, &a), ["pw3"]);
    assert!(v.item_history(&b).unwrap().is_empty());
    drop(v);
    assert!(path.exists());
}

#[test]
fn purge_items_names_its_items() {
    let (_d, _p, mut v) = new_vault();
    let a = v.add(login()).unwrap();
    let mut other = login();
    other.title = "Other".into();
    let b = v.add(other).unwrap();
    for pw in ["pw1", "pw2"] {
        set_pw(&mut v, &a, pw);
        set_pw(&mut v, &b, pw);
    }
    v.purge_history_items(PW, &[a]).unwrap();
    assert!(v.item_history(&a).unwrap().is_empty());
    assert_eq!(pw_history(&v, &b), ["pw1", "pw0"]);
    // An unknown item, an empty list and too many ids are refused before any password check.
    assert!(matches!(
        v.purge_history_items(PW, &[[9u8; 16]]),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        v.purge_history_items(PW, &[]),
        Err(Error::InvalidItem(_))
    ));
    assert!(matches!(
        v.purge_history_items(PW, &vec![a; 1025]),
        Err(Error::InvalidItem(_))
    ));
}

#[test]
fn removing_a_value_removes_it_and_every_older_value_of_that_field_only() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    // pw0, pw1, pw2, then a restore of pw1, then pw4: history is pw1 (restored copy), pw2, pw1,
    // pw0, newest first; the current value is pw4.
    set_pw(&mut v, &id, "pw1");
    change(&mut v, &id, |l| {
        l.password = "pw2".into();
        l.username = "me2".into();
    });
    set_pw(&mut v, &id, "pw1");
    set_pw(&mut v, &id, "pw4");
    let h = v.item_history(&id).unwrap();
    assert_eq!(
        values(&h, HistoryField::Password),
        ["pw1", "pw2", "pw1", "pw0"]
    );
    // Choose the OLDER copy of pw1: the app names the newest copy, so the restored one goes
    // too, and everything below it.
    let older = h
        .iter()
        .filter(|e| e.field == HistoryField::Password)
        .nth(2)
        .unwrap();
    assert_eq!(older.value, "pw1");
    v.purge_history_value(
        PW,
        &id,
        HistoryField::Password,
        (older.write_hlc, older.device),
    )
    .unwrap();
    let h = v.item_history(&id).unwrap();
    assert!(values(&h, HistoryField::Password).is_empty());
    // Other fields are untouched, and so is the current value.
    assert_eq!(values(&h, HistoryField::Username), ["me"]);
    assert_eq!(v.get(&id).unwrap().as_login().unwrap().password, "pw4");
}

#[test]
fn removing_a_middle_value_keeps_the_newer_ones() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    for pw in ["pw1", "pw2", "pw3", "pw4"] {
        set_pw(&mut v, &id, pw);
    }
    let h = v.item_history(&id).unwrap();
    let pw1 = h
        .iter()
        .find(|e| e.field == HistoryField::Password && e.value == "pw1")
        .unwrap();
    v.purge_history_value(PW, &id, HistoryField::Password, (pw1.write_hlc, pw1.device))
        .unwrap();
    assert_eq!(pw_history(&v, &id), ["pw3", "pw2"]);
    // A value that is already gone, or an unknown item, is not found.
    assert!(matches!(
        v.purge_history_value(PW, &id, HistoryField::Password, (pw1.write_hlc, pw1.device)),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        v.purge_history_value(PW, &[9u8; 16], HistoryField::Password, (1, [1; 16])),
        Err(Error::NotFound)
    ));
    // The current value can't be named: it is not in the history list.
    assert!(matches!(
        v.purge_history_value(PW, &id, HistoryField::Password, (1, [1; 16])),
        Err(Error::NotFound)
    ));
}

#[test]
fn a_wrong_master_password_deletes_nothing_and_counts_toward_the_back_off() {
    let (_d, _p, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    set_pw(&mut v, &id, "pw1");
    let e = v.item_history(&id).unwrap()[0].clone();
    assert!(matches!(
        v.purge_history_all("nope"),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        v.purge_history_items("nope", &[id]),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        v.purge_history_value("nope", &id, HistoryField::Password, (e.write_hlc, e.device)),
        Err(Error::WrongPassword)
    ));
    assert_eq!(pw_history(&v, &id), ["pw0"]);
    // Five wrong tries in all (any mix of unlock, verify and purge): the right password waits.
    for _ in 0..2 {
        assert!(matches!(
            v.purge_history_all("nope"),
            Err(Error::WrongPassword)
        ));
    }
    assert!(matches!(
        v.purge_history_all(PW),
        Err(Error::TooManyAttempts { .. })
    ));
    assert_eq!(pw_history(&v, &id), ["pw0"]);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    v.purge_history_all(PW).unwrap();
    assert!(v.item_history(&id).unwrap().is_empty());
}

#[test]
fn deleted_values_leave_neither_the_database_nor_its_wal() {
    let (_d, path, mut v) = new_vault();
    let id = v.add(login()).unwrap();
    for i in 1..=6 {
        set_pw(&mut v, &id, &format!("pw{i}"));
    }
    // What is at rest before the purge: every row and log record.
    let before: Vec<Vec<u8>> = {
        let s = keylet_store::Store::open(&path).unwrap();
        let mut rows: Vec<Vec<u8>> = s
            .all_items()
            .unwrap()
            .into_iter()
            .map(|r| r.payload)
            .collect();
        rows.extend(s.ops().unwrap().into_iter().map(|o| o.record));
        rows
    };
    assert!(!before.is_empty());
    v.purge_history_all(PW).unwrap();
    // Another commit so a purge that is stable by now has been folded and the log truncated.
    set_pw(&mut v, &id, "pw7");
    // Read while the vault is open: closing the last connection would checkpoint on its own.
    let mut bytes = std::fs::read(&path).unwrap();
    let wal = path.with_extension("db-wal");
    if let Ok(w) = std::fs::read(&wal) {
        bytes.extend(w);
    }
    drop(v);
    // The base row that held the old history is gone from the file and from the WAL.
    let after: Vec<Vec<u8>> = {
        let s = keylet_store::Store::open(&path).unwrap();
        assert!(s.secure_delete_on().unwrap(), "secure_delete is on");
        let mut rows: Vec<Vec<u8>> = s
            .all_items()
            .unwrap()
            .into_iter()
            .map(|r| r.payload)
            .collect();
        rows.extend(s.ops().unwrap().into_iter().map(|o| o.record));
        rows
    };
    let gone: Vec<&Vec<u8>> = before
        .iter()
        .filter(|b| b.len() > 64 && !after.contains(b))
        .collect();
    assert!(!gone.is_empty(), "the purge rewrote at least one row");
    for g in gone {
        assert!(
            !bytes.windows(g.len()).any(|w| w == g.as_slice()),
            "a replaced row's old bytes are still in the file or its WAL"
        );
    }
}
