//! Vault protection (ADR 0013 3e-3) through `AppState`: two devices of one vault over the
//! in-memory sync server of `wipe_tests`, with the real seed files (0600 files on a macOS debug
//! build, DPAPI blobs on Windows).

use super::wipe_tests::{Device, PW, pair, settle};
use super::*;
use crate::dto::{ProtectionBlock, ProtectionPhase, ProtectionPreview};
use crate::pqkeys::DesktopPqKeyStore;
use keylet_platform::pqkeys::{self, Slot};

fn seeds_of(dir: &Path, ns: &str) -> usize {
    Slot::ALL
        .into_iter()
        .filter(|s| pqkeys::load(dir, ns, *s).unwrap().is_some())
        .count()
}

fn own_id(d: &Device) -> String {
    d.app
        .devices()
        .unwrap()
        .into_iter()
        .find(|r| r.this_device)
        .unwrap()
        .id
}

#[test]
fn upgrade_invites_the_other_device_which_joins_at_its_next_password_unlock() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let st = a.app.cutover_status().unwrap();
    assert_eq!(st.phase, ProtectionPhase::NotStarted);
    assert!(st.upgrade_available);

    let p = a.app.upgrade_preview().unwrap();
    assert_eq!(p.blocked, None);
    assert_eq!(p.invitees, vec![own_id(&b)]);
    assert!(p.needs_update.is_empty() && p.must_repair.is_empty());
    assert_eq!(
        a.app.reset_preview().unwrap().blocked,
        Some(ProtectionBlock::NotUpgraded)
    );

    // A wrong password, then a list that doesn't match the preview: nothing starts.
    assert_eq!(
        a.app
            .upgrade_start("nope".into(), p.invitees.clone())
            .unwrap_err()
            .code,
        "wrong_password"
    );
    let changed = a.app.upgrade_start(PW.into(), Vec::new()).unwrap_err();
    assert_eq!(changed.code, "bad_request");
    assert!(
        changed.message.contains("device list changed"),
        "{}",
        changed.message
    );
    assert_eq!(
        a.app
            .upgrade_start(PW.into(), vec!["zz".into()])
            .unwrap_err()
            .code,
        "bad_request"
    );
    assert_eq!(
        a.app.cutover_status().unwrap().phase,
        ProtectionPhase::NotStarted
    );

    a.app.upgrade_start(PW.into(), p.invitees.clone()).unwrap();
    let st = a.app.cutover_status().unwrap();
    assert_eq!(st.phase, ProtectionPhase::Upgraded);
    assert!(st.has_admin_key && st.has_device_keys);
    assert!(
        st.needs_new_recovery_kit,
        "the upgraded vault has no kit yet"
    );
    assert_eq!(st.pending.len(), 1);
    assert_eq!(st.pending[0].device_id, own_id(&b));
    let days = (st.pending[0].deadline_ms - now_ms()) / 86_400_000;
    assert!((89..=90).contains(&days), "{days} days");
    assert_eq!(seeds_of(&a.files(), &a.vault_id), 2, "both seeds are kept");
    assert!(
        a.app
            .chain_devices()
            .unwrap()
            .iter()
            .any(|d| d.this_device && d.joined)
    );

    // B sees the invite after a round and joins when the master password is typed.
    settle(&a, &b);
    b.app.lock().unwrap();
    b.app.unlock(PW.into()).unwrap();
    let sb = b.app.cutover_status().unwrap();
    assert_eq!(sb.phase, ProtectionPhase::Upgraded);
    assert!(sb.has_device_keys);
    assert_eq!(seeds_of(&b.files(), &b.vault_id), 2);
    settle(&a, &b);
    assert!(a.app.cutover_status().unwrap().pending.is_empty());
    let chain = a.app.chain_devices().unwrap();
    assert_eq!(chain.len(), 2);
    assert!(chain.iter().all(|d| d.joined));

    // The upgraded vault's Recovery Kit: the password first, then "I've saved it".
    assert_eq!(a.app.chain_kit_commit().unwrap_err().code, "bad_request");
    assert_eq!(
        a.app.chain_kit_begin("nope".into()).unwrap_err().code,
        "wrong_password"
    );
    let kit = a.app.chain_kit_begin(PW.into()).unwrap();
    assert!(kit.key.contains('-'));
    assert_eq!(kit.vault_id, a.vault_id);
    a.app.chain_kit_commit().unwrap();
    assert!(!a.app.cutover_status().unwrap().needs_new_recovery_kit);
    assert_eq!(
        a.app.chain_kit_commit().unwrap_err().code,
        "bad_request",
        "the password is not kept after the commit"
    );

    // "Reset vault keys" on the upgraded vault.
    let r = a.app.reset_preview().unwrap();
    assert_eq!(r.blocked, None);
    a.app.reset_start(PW.into(), r.invitees).unwrap();
    assert_eq!(
        a.app.cutover_status().unwrap().phase,
        ProtectionPhase::Upgraded
    );
    assert_eq!(
        seeds_of(&a.files(), &a.vault_id),
        2,
        "the seeds are not replaced"
    );
}

#[test]
fn a_lock_drops_the_kits_password() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let p = a.app.upgrade_preview().unwrap();
    a.app.upgrade_start(PW.into(), p.invitees).unwrap();
    a.app.chain_kit_begin(PW.into()).unwrap();
    a.app.lock().unwrap();
    a.app.unlock(PW.into()).unwrap();
    assert_eq!(a.app.chain_kit_commit().unwrap_err().code, "bad_request");
    a.app.chain_kit_begin(PW.into()).unwrap();
    a.app.chain_kit_cancel();
    assert_eq!(a.app.chain_kit_commit().unwrap_err().code, "bad_request");
}

#[test]
fn without_a_keystore_the_upgrade_is_blocked_and_no_seeds_are_made() {
    // A store that isn't a real keystore (Linux, for now) makes no seeds: the joiner's record is
    // the classic one, and the upgrade says "no secure keystore".
    let dir = tempfile::tempdir().unwrap();
    let id = core::new_vault_id().unwrap();
    let store =
        Arc::new(DesktopPqKeyStore::for_vault(dir.path().to_path_buf(), &id).with_real(false));
    let keys = core::generate_device_keys().unwrap();
    let classic = core::joiner_record(keys.clone(), KdfClass::Constrained, None).unwrap();
    let rec =
        core::joiner_record_pq(keys.clone(), KdfClass::Constrained, None, store.clone()).unwrap();
    assert_eq!(rec.len(), classic.len(), "the classic record");
    assert_eq!(seeds_of(dir.path(), &id), 0);

    let v = KeyletVault::create(
        dir.path().join("v.keyletdb").to_string_lossy().into_owned(),
        PW.into(),
        KdfClass::Constrained,
        keys,
        id.clone(),
        None,
    )
    .unwrap();
    // Kept for later unlocks, but it has no keys to attach now.
    assert!(v.set_key_store(store).is_err());
    assert_eq!(
        ProtectionPreview::from_core(v.upgrade_preview().unwrap()).blocked,
        Some(ProtectionBlock::NoKeys)
    );
    assert!(!v.cutover_status().unwrap().has_device_keys);
    assert_eq!(seeds_of(dir.path(), &id), 0);
}

#[test]
fn the_eraser_deletes_both_seeds() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let p = a.app.upgrade_preview().unwrap();
    a.app.upgrade_start(PW.into(), p.invitees).unwrap();
    assert_eq!(seeds_of(&a.files(), &a.vault_id), 2);
    a.app.lock().unwrap();
    let failed = a.app.0.eraser.erase(&a.vault_id, &a.app.0.paths.vault_file);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(seeds_of(&a.files(), &a.vault_id), 0);
}

#[test]
fn commands_need_an_unlocked_vault() {
    let (a, _b, _mail) = pair();
    a.app.lock().unwrap();
    assert_eq!(a.app.cutover_status().unwrap_err().code, "locked");
    assert_eq!(a.app.chain_devices().unwrap_err().code, "locked");
    assert_eq!(a.app.upgrade_preview().unwrap_err().code, "locked");
    assert_eq!(a.app.chain_kit_begin(PW.into()).unwrap_err().code, "locked");
    assert_eq!(
        a.app
            .open_invite_earlier(PW.into(), PW.into())
            .unwrap_err()
            .code,
        "locked"
    );
    assert_eq!(
        a.app.answer_unknown_invitees(true).unwrap_err().code,
        "locked"
    );
    assert_eq!(
        a.app
            .remove_unknown_invitee(&"05".repeat(16), "pw".into())
            .unwrap_err()
            .code,
        "locked"
    );
}

/// 3g (O1): the invitee lists no earlier-password invite after a normal join, `open_invite_earlier`
/// refuses with nothing waiting, and a device with an upgrade under way refuses a password change.
#[test]
fn earlier_password_and_no_password_change_mid_upgrade() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let p = a.app.upgrade_preview().unwrap();
    a.app.upgrade_start(PW.into(), p.invitees).unwrap();
    settle(&a, &b);
    assert_eq!(
        b.app.cutover_status().unwrap().phase,
        ProtectionPhase::JoinPending
    );
    let e = b
        .app
        .change_password(PW.into(), "another password 1".into())
        .unwrap_err();
    assert_eq!(e.code, "bad_request");
    assert!(
        e.message
            .contains("Finish the upgrade on this device first"),
        "{}",
        e.message
    );
    assert!(
        b.app
            .cutover_status()
            .unwrap()
            .earlier_password_invites
            .is_empty()
    );
    assert_eq!(
        b.app
            .open_invite_earlier(PW.into(), PW.into())
            .unwrap_err()
            .code,
        "bad_request"
    );
    // F6: every invitee is known here, so nothing asks and nothing can be answered.
    assert!(b.app.cutover_status().unwrap().unknown_invitees.is_none());
    assert_eq!(
        b.app.answer_unknown_invitees(false).unwrap_err().code,
        "bad_request"
    );
    // F6b: nor can a device be removed from a question that isn't there.
    assert_eq!(
        b.app
            .remove_unknown_invitee(&"05".repeat(16), PW.into())
            .unwrap_err()
            .code,
        "bad_request"
    );
}
