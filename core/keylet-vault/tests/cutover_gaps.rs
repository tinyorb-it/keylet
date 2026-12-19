//! ADR 0013 build note 3e-4: the gaps 3e-1..3e-3 left, at the vault level. A password change
//! on a crossed vault reaches the other devices (a q-chain `password_change`), ADR 0010 history
//! purges and "Save account history" on the chain, and a Recovery Kit unlock that restores the
//! chain keys. Real vaults, real signatures, an in-memory Keylet Sync server.

#[allow(dead_code)]
#[path = "../../keylet-sync/tests/common/mbserver.rs"]
mod mbserver;

use keylet_crypto::{DevicePqKey, KdfParams, XWingKeyPair};
use keylet_vault::keylet_sync::mailbox::{decode_download_body, encode_ack_body};
use keylet_vault::keylet_sync::{Download, ReceiveReport};
use keylet_vault::{
    CutoverPhase, DeviceKeys, DeviceMeta, Error, HistoryField, LockedVault, Login, QDevice,
    UnlockedVault, Vault, Welcome, device_record,
};
use mbserver::Server;
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn qdev(n: u8) -> QDevice {
    QDevice::from_parts(
        DevicePqKey::from_seed(&[n.wrapping_add(100); 32]),
        XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]),
    )
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Dev {
    n: u8,
    path: PathBuf,
    v: UnlockedVault,
}

impl Dev {
    fn id(&self) -> [u8; 16] {
        *self.v.engine().device_id()
    }

    /// Lock, then unlock with the master password (a password entry runs).
    fn relock(&mut self) {
        let v = std::mem::replace(&mut self.v, placeholder());
        drop(v.lock());
        let mut v = LockedVault::open(&self.path)
            .unwrap()
            .unlock(PW, keys(self.n))
            .unwrap();
        v.attach_q_device(qdev(self.n));
        v.q_password_entry(PW).unwrap();
        self.v = v;
    }

    /// Lock, then a quick unlock (LUK): no password.
    fn quick(&mut self) {
        let luk = keylet_vault::Luk::from_bytes(*self.v.unlock_secret());
        let v = std::mem::replace(&mut self.v, placeholder());
        drop(v.lock());
        let mut v = LockedVault::open(&self.path)
            .unwrap()
            .unlock_with_luk(luk, keys(self.n))
            .unwrap();
        v.attach_q_device(qdev(self.n));
        self.v = v;
    }

    fn titles(&self) -> Vec<String> {
        let mut t: Vec<String> = self
            .v
            .list()
            .into_iter()
            .filter(|s| !s.trashed)
            .map(|s| s.title)
            .collect();
        t.sort();
        t
    }
}

/// A throwaway vault to swap in while one is relocked.
fn placeholder() -> UnlockedVault {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("x.db");
    let v = Vault::create_with_params(&p, PW, KdfParams::INSECURE_TEST, keys(250), None)
        .unwrap()
        .vault;
    std::mem::forget(dir);
    v
}

fn create(dir: &Path) -> Dev {
    let path = dir.join("1.db");
    let mut v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(1), None)
        .unwrap()
        .vault;
    v.attach_q_device(qdev(1));
    Dev { n: 1, path, v }
}

/// Pairs device `n` onto `a`'s old chain (ADR 0003 §11), with a name.
fn pair_old(a: &mut Dev, dir: &Path, n: u8) -> Dev {
    let mut r = device_record(&keys(n), [n; 16], KdfParams::INSECURE_TEST);
    r.meta = DeviceMeta {
        name: format!("dev {n}"),
        platform: "test".into(),
        model: String::new(),
    }
    .encode();
    let sp = a.v.sponsor(PW, r).unwrap();
    let w = Welcome::decode(&sp.welcome).unwrap();
    let path = dir.join(format!("{n}.db"));
    let mut v = Vault::join_with_params(
        &path,
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        keys(n),
        &sp.export.wire,
    )
    .unwrap();
    v.attach_q_device(qdev(n));
    Dev { n, path, v }
}

/// One platform sync round: both mailboxes, acks, both plans.
fn round(d: &mut Dev, s: &mut Server) -> ReceiveReport {
    d.v.mailbox_bind_server([7; 32]);
    let reads = d.v.mailbox_reads();
    let downs: Vec<Download> = reads
        .iter()
        .map(|r| {
            let body = s.get(&r.mbid, &r.token, &r.rid, r.after);
            let (held, segments) = decode_download_body(&body).unwrap();
            Download {
                key: r.key,
                held,
                segments,
            }
        })
        .collect();
    let (rep, acks) = d.v.mailbox_receive(downs).unwrap();
    for (k, upto) in acks {
        let r = reads.iter().find(|r| r.key == k).unwrap();
        s.ack(&r.mbid, &r.token, &encode_ack_body(&r.rid, upto));
        d.v.mailbox_acked(k, upto);
    }
    for p in d.v.mailbox_plan().unwrap() {
        let id = s.post_upload(&p);
        d.v.mailbox_uploaded(p.ticket, id);
    }
    d.v.mailbox_commit().unwrap();
    rep
}

fn rounds(devs: &mut [&mut Dev], s: &mut Server, k: usize) {
    for _ in 0..k {
        for d in devs.iter_mut() {
            round(d, s);
        }
    }
}

/// A and B on the old chain, A upgrades, B joins at its next password unlock.
fn crossed(dir: &Path, s: &mut Server) -> (Dev, Dev) {
    let mut a = create(dir);
    let mut b = pair_old(&mut a, dir, 2);
    rounds(&mut [&mut a, &mut b], s, 2);
    let inv = a.v.upgrade_preview().invitees;
    a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], s, 3);
    assert_eq!(b.v.cutover_status(now()).phase, CutoverPhase::Upgraded);
    (a, b)
}

fn pw_history(v: &UnlockedVault, id: &[u8; 16]) -> Vec<String> {
    v.item_history(id)
        .unwrap()
        .into_iter()
        .filter(|e| e.field == HistoryField::Password)
        .map(|e| e.value)
        .collect()
}

fn set_pw(v: &mut UnlockedVault, id: &[u8; 16], pw: &str) {
    let mut l = v.get(id).unwrap().as_login().unwrap().clone();
    l.password = pw.into();
    v.update(id, l).unwrap();
}

/// Gap 2: ADR 0010 on the chain. "Save account history" is read from the chain's settings item
/// and honoured by the chain's item states; the three purges are q-chain `history_purge`
/// records under ASKq that every member applies.
#[test]
fn history_setting_and_purges_on_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = crossed(dir.path(), &mut s);
    let id = a.v.add(Login::new("Site", "me", "pw0")).unwrap();
    set_pw(&mut a.v, &id, "pw1");
    set_pw(&mut a.v, &id, "pw2");
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(pw_history(&b.v, &id), vec!["pw1", "pw0"]);

    // The setting: written on the chain, read from the chain, on both devices.
    assert!(a.v.account_history_enabled());
    a.v.set_account_history(false).unwrap();
    assert!(!a.v.account_history_enabled());
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert!(!b.v.account_history_enabled());
    assert!(
        a.v.engine().history_policy().is_on(),
        "the old chain (archive) is untouched"
    );
    // Off: a value written now is not kept once replaced; earlier history stays.
    set_pw(&mut b.v, &id, "pw3");
    set_pw(&mut b.v, &id, "pw4");
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    // "pw2" was written while on, so it is kept; "pw3" was written while off.
    assert_eq!(pw_history(&a.v, &id), vec!["pw2", "pw1", "pw0"]);
    b.v.set_account_history(true).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert!(a.v.account_history_enabled());
    set_pw(&mut a.v, &id, "pw5");
    set_pw(&mut a.v, &id, "pw6");
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(pw_history(&b.v, &id), vec!["pw5", "pw2", "pw1", "pw0"]);

    // One value and older (ADR 0010 D), by B: needs the password.
    let h = b.v.item_history(&id).unwrap();
    let e = h
        .iter()
        .find(|e| e.field == HistoryField::Password && e.value == "pw2")
        .unwrap();
    let w = (e.write_hlc, e.device);
    assert!(matches!(
        b.v.purge_history_value("wrong", &id, HistoryField::Password, w),
        Err(Error::WrongPassword)
    ));
    b.v.purge_history_value(PW, &id, HistoryField::Password, w)
        .unwrap();
    assert_eq!(pw_history(&b.v, &id), vec!["pw5"]);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(pw_history(&a.v, &id), vec!["pw5"]);

    // Named items (C), then everything (C), by A after a quick unlock (ASKq from the password).
    let other = a.v.add(Login::new("Other", "me", "x0")).unwrap();
    set_pw(&mut a.v, &other, "x1");
    a.quick();
    a.v.purge_history_items(PW, &[id]).unwrap();
    assert!(pw_history(&a.v, &id).is_empty());
    assert_eq!(pw_history(&a.v, &other), vec!["x0"]);
    a.v.purge_history_all(PW).unwrap();
    assert!(pw_history(&a.v, &other).is_empty());
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert!(pw_history(&b.v, &id).is_empty());
    assert!(pw_history(&b.v, &other).is_empty());
    // The current values stay, and new history is kept again.
    set_pw(&mut b.v, &id, "pw7");
    assert_eq!(pw_history(&b.v, &id), vec!["pw6"]);
    // A restart keeps all of it.
    b.relock();
    assert_eq!(pw_history(&b.v, &id), vec!["pw6"]);
    assert!(b.v.account_history_enabled());
}

/// Lock, then unlock with `pw` and run a password entry.
fn unlock_with(d: &mut Dev, pw: &str) -> Result<(), Error> {
    let v = std::mem::replace(&mut d.v, placeholder());
    drop(v.lock());
    let mut v = LockedVault::open(&d.path).unwrap().unlock(pw, keys(d.n))?;
    v.attach_q_device(qdev(d.n));
    v.q_password_entry(pw).unwrap();
    d.v = v;
    Ok(())
}

/// True if `pw` opens `d`'s database (`d` stays unlocked as it is).
fn opens(d: &Dev, pw: &str) -> bool {
    LockedVault::open(&d.path)
        .unwrap()
        .unlock(pw, keys(d.n))
        .is_ok()
}

/// Pairs device `n` onto `a`'s q-chain (V10) into a q-only vault.
fn pair_q(a: &mut Dev, dir: &Path, n: u8) -> Dev {
    let rec =
        keylet_vault::device_record_q(&keys(n), [n; 16], KdfParams::INSECURE_TEST, None, &qdev(n))
            .unwrap();
    let sp = a.v.sponsor_q(PW, &rec).unwrap();
    let w = Welcome::decode(&sp.welcome).unwrap();
    let path = dir.join(format!("{n}.db"));
    let v = Vault::join_chain(
        &path,
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        keys(n),
        qdev(n),
        &sp.export,
    )
    .unwrap();
    Dev { n, path, v }
}

const NEW: &str = "a brand new master password";

/// Gap 1: a password change on a crossed device reaches every other member of its chain (a
/// q `password_change` under ASKq: old members by their recorded parameters, a device paired
/// onto the chain by the entry with its own), and a device left behind opens a re-issued
/// invite with the new password.
#[test]
fn password_change_reaches_the_chain_and_devices_left_behind() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    let mut d = pair_old(&mut a, dir.path(), 4);
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    let c = a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    // B joins; D stays behind (it holds the invite but never types the password).
    b.relock();
    let mut e = pair_q(&mut a, dir.path(), 5);
    rounds(&mut [&mut a, &mut b, &mut d, &mut e], &mut s, 3);
    assert_eq!(d.v.cutover_status(now()).phase, CutoverPhase::JoinPending);

    // A changes the password after a quick unlock (ASKq comes from the old password).
    a.quick();
    let rep = a.v.change_password(PW, NEW).unwrap();
    assert!(rep.sent);
    for x in [b.id(), d.id(), e.id()] {
        assert!(rep.delivered.contains(&x), "{rep:?}");
    }
    rounds(&mut [&mut a, &mut b, &mut d, &mut e], &mut s, 3);

    // A member that joined (B) and one paired onto the chain (E): the new password opens the
    // vault and the chain's ASKq; the old one opens nothing.
    for x in [&mut b, &mut e] {
        assert!(!opens(x, PW));
        unlock_with(x, NEW).unwrap();
        let st = x.v.cutover_status(now());
        assert_eq!(st.chain_id, Some(c));
        assert!(st.has_admin_key, "ASKq opens under the new password");
    }
    // A keeps its own: the new password opens it with ASKq.
    unlock_with(&mut a, NEW).unwrap();
    assert!(a.v.cutover_status(now()).has_admin_key);
    // The device left behind took the old chain's change (it hasn't crossed, V4) and opens the
    // re-issued invite with the new password.
    unlock_with(&mut d, NEW).unwrap();
    let st = d.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded, "{st:?}");
    assert_eq!(st.chain_id, Some(c));
    rounds(&mut [&mut a, &mut b, &mut d, &mut e], &mut s, 3);
    // Edits still flow everywhere, and ASKq works for an admin action.
    b.v.add(Login::new("after change", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut d, &mut e], &mut s, 2);
    for x in [&a, &d, &e] {
        assert!(x.titles().contains(&"after change".to_string()));
    }
    e.v.purge_history_all(NEW).unwrap();

    // A second change, from the q-only device, reaches the others too.
    let rep = e.v.change_password(NEW, PW).unwrap();
    assert!(rep.delivered.contains(&a.id()) && rep.delivered.contains(&b.id()));
    rounds(&mut [&mut a, &mut b, &mut d, &mut e], &mut s, 3);
    for x in [&mut a, &mut b, &mut d, &mut e] {
        unlock_with(x, PW).unwrap();
        assert!(x.v.cutover_status(now()).has_admin_key);
    }
    assert!(!opens(&e, NEW));
}

/// Gap 1, V4: once crossed, an old-chain password change (a device left behind can still
/// write one, before the upgrade reaches it) is ignored; only the chain's own counts.
/// 3g (O1a, F3 path a): that device's invite stays under the earlier password; it asks for it
/// once, the invite opens, and the chain keys are kept under the device's current password.
#[test]
fn crossed_devices_ignore_an_old_chain_password_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    let mut d = pair_old(&mut a, dir.path(), 4);
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    let c = a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 3);
    // D hasn't crossed and hasn't seen the upgrade yet: its change goes out on the old chain
    // only.
    d.v.change_password(PW, NEW).unwrap();
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 3);
    for x in [&mut a, &mut b] {
        assert!(!opens(x, NEW));
        unlock_with(x, PW).unwrap();
    }
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);

    // D's invite was sealed under PW and nobody re-issues it: the current password doesn't
    // open it, and the status asks once for the earlier one.
    unlock_with(&mut d, NEW).unwrap();
    let st = d.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::JoinPending);
    assert_eq!(st.earlier_password_invites, vec![c]);
    assert!(matches!(
        d.v.q_open_invite_with_earlier_password(&c, NEW, "not it"),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        d.v.q_open_invite_with_earlier_password(&c, "not it", PW),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        d.v.q_open_invite_with_earlier_password(&[9; 32], NEW, PW),
        Err(Error::UpgradeUnavailable(_))
    ));
    let out =
        d.v.q_open_invite_with_earlier_password(&c, NEW, PW)
            .unwrap();
    assert_eq!(out.joined, vec![c]);
    let st = d.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded, "{st:?}");
    assert!(st.earlier_password_invites.is_empty());
    // The earlier password isn't kept: the chain keys open under D's current password only.
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 3);
    assert!(!opens(&d, PW));
    unlock_with(&mut d, NEW).unwrap();
    let st = d.v.cutover_status(now());
    assert_eq!(st.chain_id, Some(c));
    assert!(
        st.has_admin_key,
        "ASKq re-wrapped under the current password"
    );
    a.v.add(Login::new("from a", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    assert!(d.titles().contains(&"from a".to_string()));
}

/// 3g (O1b): a device that holds an invite but hasn't joined refuses a master-password change
/// (its invite would stop opening); once it has joined, the change goes through.
#[test]
fn a_device_with_an_upgrade_under_way_refuses_a_password_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.quick();
    assert_eq!(b.v.cutover_status(now()).phase, CutoverPhase::JoinPending);
    assert!(matches!(
        b.v.change_password(PW, NEW),
        Err(Error::UpgradeUnfinished)
    ));
    assert!(opens(&b, PW) && !opens(&b, NEW), "nothing changed");
    b.relock();
    assert_eq!(b.v.cutover_status(now()).phase, CutoverPhase::Upgraded);
    b.v.change_password(PW, NEW).unwrap();
    // The upgrade's author has crossed: it never refuses.
    a.v.change_password(PW, NEW).unwrap();
}

/// Gap 3: a Recovery Kit unlock on a crossed device brings the chain keys back at once. With
/// the chain's Kit: VKq, ASKq and the chain's key ring, and the new password reaches the other
/// members. With the old chain's Kit (no chain Kit yet): VKq, from the quick-unlock seal. The
/// chain's Kit voids the old one.
#[test]
fn recovery_kit_unlock_restores_the_chain_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    // A vault whose creation Kit we keep.
    let path = dir.path().join("1.db");
    let created =
        Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(1), None).unwrap();
    let old_kit = created.recovery_kit.clone();
    let mut v = created.vault;
    v.attach_q_device(qdev(1));
    let mut a = Dev { n: 1, path, v };
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    let c = a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 3);
    a.v.add(Login::new("on the chain", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);

    let recover = |d: &mut Dev, kit: &str, pw: &str| -> Result<(), Error> {
        let v = std::mem::replace(&mut d.v, placeholder());
        drop(v.lock());
        let mut v = LockedVault::open(&d.path)
            .unwrap()
            .recover(kit, pw, keys(d.n))?;
        v.attach_q_device(qdev(d.n));
        v.q_after_recovery(pw).unwrap();
        d.v = v;
        Ok(())
    };

    // ---- the old chain's Kit, before a chain Kit exists: VKq comes back, ASKq doesn't ----
    recover(&mut a, &old_kit, "first recovered").unwrap();
    let st = a.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded, "{st:?}");
    assert_eq!(st.chain_id, Some(c));
    assert!(!st.has_admin_key);
    assert!(a.titles().contains(&"on the chain".to_string()));
    unlock_with(&mut a, "first recovered").unwrap();
    assert!(a.titles().contains(&"on the chain".to_string()));
    assert!(!a.v.cutover_status(now()).has_admin_key);

    // ---- the chain's Kit (made on B, which holds ASKq) ----
    let rk = keylet_crypto::RecoveryKey::generate().unwrap();
    b.v.q_commit_kit(PW, &rk).unwrap();
    b.v.add(Login::new("from b", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    // The old Kit no longer opens B.
    let v = std::mem::replace(&mut b.v, placeholder());
    drop(v.lock());
    assert!(matches!(
        LockedVault::open(&b.path)
            .unwrap()
            .recover(&old_kit, "x", keys(2)),
        Err(Error::WrongRecoveryKey | Error::NoRecovery)
    ));
    b.v = LockedVault::open(&b.path)
        .unwrap()
        .unlock(PW, keys(2))
        .unwrap();
    b.v.attach_q_device(qdev(2));
    // The chain's Kit opens B's database and its chain keys, ASKq included.
    recover(&mut b, &rk.kit_text(), "second recovered").unwrap();
    let st = b.v.cutover_status(now());
    assert_eq!(st.chain_id, Some(c));
    assert!(st.has_admin_key, "ASKq comes back with the chain's Kit");
    assert!(b.titles().contains(&"from b".to_string()));
    // The new password went to A as a q password_change: it now opens A, with ASKq again.
    rounds(&mut [&mut a, &mut b], &mut s, 3);
    unlock_with(&mut a, "second recovered").unwrap();
    assert!(a.v.cutover_status(now()).has_admin_key);
    unlock_with(&mut b, "second recovered").unwrap();
    assert!(b.v.cutover_status(now()).has_admin_key);
}

/// 3f fix: the chain's Kit is the Kit of **every** member, not only of the device that made it
/// (owner answer 6, V6). Before the fix only the setter sealed to the new RPK, so on every other
/// member the old Kit still opened the database (and VKq through the quick-unlock seal) while
/// the new Kit opened nothing.
#[test]
fn the_chain_kit_reaches_every_member_and_voids_the_old_kit_there() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let path = dir.path().join("1.db");
    let created =
        Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(1), None).unwrap();
    let old_kit = created.recovery_kit.clone();
    let mut v = created.vault;
    v.attach_q_device(qdev(1));
    let mut a = Dev { n: 1, path, v };
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    let c = a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 3);

    // B makes the chain's Kit; A only syncs it, after a quick unlock (no ASKq yet).
    let rk = keylet_crypto::RecoveryKey::generate().unwrap();
    b.v.q_commit_kit(PW, &rk).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    a.quick();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    a.v.add(Login::new("from a", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);

    // The old Kit no longer opens A.
    let v = std::mem::replace(&mut a.v, placeholder());
    drop(v.lock());
    assert!(matches!(
        LockedVault::open(&a.path)
            .unwrap()
            .recover(&old_kit, "x", keys(1)),
        Err(Error::WrongRecoveryKey | Error::NoRecovery)
    ));
    // A password unlock gives A its own q-chain seals (ASKq is reachable now).
    a.v = LockedVault::open(&a.path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    a.v.attach_q_device(qdev(1));
    a.v.q_password_entry(PW).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 1);
    // The chain's Kit opens A, with its chain keys and ASKq.
    let v = std::mem::replace(&mut a.v, placeholder());
    drop(v.lock());
    let mut v = LockedVault::open(&a.path)
        .unwrap()
        .recover(&rk.kit_text(), "recovered on a", keys(1))
        .unwrap();
    v.attach_q_device(qdev(1));
    v.q_after_recovery("recovered on a").unwrap();
    a.v = v;
    let st = a.v.cutover_status(now());
    assert_eq!(st.chain_id, Some(c));
    assert!(
        st.has_admin_key,
        "ASKq comes back with the chain's Kit on A too"
    );
    assert!(a.titles().contains(&"from a".to_string()));

    // V6 on every member: once A removes the setter B, B's Kit is void on A as well. It opens
    // nothing there any more (not the header, not the chain seals), and A is asked for a Kit.
    let b_id = b.id();
    a.v.remove_and_wipe("recovered on a", &[b_id]).unwrap();
    rounds(&mut [&mut a], &mut s, 1);
    assert!(a.v.cutover_status(now()).needs_kit);
    assert!(!a.v.has_recovery());
    let v = std::mem::replace(&mut a.v, placeholder());
    drop(v.lock());
    assert!(matches!(
        LockedVault::open(&a.path)
            .unwrap()
            .recover(&rk.kit_text(), "x", keys(1)),
        Err(Error::WrongRecoveryKey | Error::NoRecovery)
    ));
}

/// ADR 0013 F6 at the vault level: A upgrades, pairs N onto its chain (V10, "New Phone"), then
/// runs "Reset vault keys", which invites B and N. B hasn't typed its password since the
/// upgrade: at its next password unlock it opens both invites, and N is a device it doesn't
/// know. It joins nothing; the status asks "Unknown device in this upgrade" with N's name and
/// who added it. Only that chain can be answered; "Continue" joins it without a password.
#[test]
fn an_unknown_invitee_is_asked_about_before_joining() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    let h = a.v.upgrade_start(PW, &inv).unwrap();
    let meta = DeviceMeta {
        name: "New Phone".into(),
        platform: "iOS".into(),
        model: String::new(),
    };
    let rec = keylet_vault::device_record_q(
        &keys(5),
        [5; 16],
        KdfParams::INSECURE_TEST,
        Some(&meta),
        &qdev(5),
    )
    .unwrap();
    let sp = a.v.sponsor_q(PW, &rec).unwrap();
    let mut n = Dev {
        n: 5,
        path: dir.path().join("5.db"),
        v: Vault::join_chain(
            &dir.path().join("5.db"),
            &Welcome::decode(&sp.welcome).unwrap(),
            PW,
            KdfParams::INSECURE_TEST,
            keys(5),
            qdev(5),
            &sp.export,
        )
        .unwrap(),
    };
    rounds(&mut [&mut a, &mut n], &mut s, 2);
    let inv = a.v.reset_preview().invitees;
    assert!(inv.contains(&[5; 16]) && inv.contains(&[2; 16]), "{inv:?}");
    let r = a.v.reset_vault_keys(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut n, &mut b], &mut s, 3);

    b.relock();
    let st = b.v.cutover_status(now());
    assert_eq!(
        st.phase,
        CutoverPhase::JoinPending,
        "nothing joined: {st:?}"
    );
    assert!(st.unknown_invitees.is_some());
    // The sync round after the unlock brings the first chain's records (N's name).
    rounds(&mut [&mut b], &mut s, 2);
    let st = b.v.cutover_status(now());
    assert_eq!(
        st.phase,
        CutoverPhase::JoinPending,
        "still nothing joined: {st:?}"
    );
    let q = st.unknown_invitees.expect("the owner is asked");
    assert_eq!(q.chain_id, r);
    assert_eq!(q.devices.len(), 1);
    assert_eq!(q.devices[0].id, [5; 16]);
    assert_eq!(
        q.devices[0].meta.as_ref().map(|m| m.name.as_str()),
        Some("New Phone")
    );
    assert_eq!(q.devices[0].added_by, a.id());
    assert!(matches!(
        b.v.q_answer_unknown_invitees(&h, true),
        Err(Error::UpgradeUnavailable(_))
    ));
    let out = b.v.q_answer_unknown_invitees(&r, true).unwrap();
    assert_eq!(out.confirm_needed, None);
    let st = b.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded);
    assert_eq!(st.chain_id, Some(r));
    assert!(st.unknown_invitees.is_none());
    // The answer is kept: the next password unlock asks nothing and stays.
    b.relock();
    let st = b.v.cutover_status(now());
    assert_eq!((st.phase, st.chain_id), (CutoverPhase::Upgraded, Some(r)));
    assert!(st.unknown_invitees.is_none());
}

/// ADR 0013 F6b: "Remove this device" on the question. B hasn't crossed and is asked about the
/// reset chain (it invites N, unknown to B): the removal needs the master password and a listed
/// device; then B joins that chain, removes N there (the chain key rotates) and nothing is asked
/// any more. A and N see N removed after a sync round.
#[test]
fn an_unknown_invitee_can_be_removed_from_the_question() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    a.v.upgrade_start(PW, &inv).unwrap();
    let rec =
        keylet_vault::device_record_q(&keys(5), [5; 16], KdfParams::INSECURE_TEST, None, &qdev(5))
            .unwrap();
    let sp = a.v.sponsor_q(PW, &rec).unwrap();
    let mut n = Dev {
        n: 5,
        path: dir.path().join("5.db"),
        v: Vault::join_chain(
            &dir.path().join("5.db"),
            &Welcome::decode(&sp.welcome).unwrap(),
            PW,
            KdfParams::INSECURE_TEST,
            keys(5),
            qdev(5),
            &sp.export,
        )
        .unwrap(),
    };
    rounds(&mut [&mut a, &mut n], &mut s, 2);
    let inv = a.v.reset_preview().invitees;
    let r = a.v.reset_vault_keys(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut n, &mut b], &mut s, 3);
    b.relock();
    rounds(&mut [&mut b], &mut s, 2);
    let q = b.v.cutover_status(now()).unknown_invitees.expect("asked");
    assert_eq!(q.chain_id, r);
    assert!(q.can_remove, "a move: offered before crossing");
    assert!(matches!(
        b.v.q_remove_unknown_invitee("wrong", &r, [5; 16]),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        b.v.q_remove_unknown_invitee(PW, &r, a.id()),
        Err(Error::UpgradeUnavailable(_))
    ));
    assert!(matches!(
        b.v.q_remove_unknown_invitee(PW, &[7; 32], [5; 16]),
        Err(Error::UpgradeUnavailable(_))
    ));
    assert_eq!(
        b.v.cutover_status(now()).phase,
        CutoverPhase::JoinPending,
        "refused calls change nothing"
    );
    let out = b.v.q_remove_unknown_invitee(PW, &r, [5; 16]).unwrap();
    assert_eq!(out.confirm_needed, None);
    let st = b.v.cutover_status(now());
    assert_eq!((st.phase, st.chain_id), (CutoverPhase::Upgraded, Some(r)));
    assert!(st.unknown_invitees.is_none());
    let status_of = |v: &keylet_vault::UnlockedVault, d: [u8; 16]| {
        v.chain_devices()
            .into_iter()
            .find(|x| x.id == d)
            .map(|x| x.status)
    };
    assert_eq!(
        status_of(&b.v, [5; 16]),
        Some(keylet_vault::DeviceStatus::Removed)
    );
    rounds(&mut [&mut b, &mut a, &mut n], &mut s, 3);
    assert_eq!(
        status_of(&a.v, [5; 16]),
        Some(keylet_vault::DeviceStatus::Removed)
    );
    assert_eq!(
        status_of(&a.v, [2; 16]),
        Some(keylet_vault::DeviceStatus::Active)
    );
    // The answer is kept: the next unlock asks nothing and stays on r.
    b.relock();
    let st = b.v.cutover_status(now());
    assert_eq!((st.phase, st.chain_id), (CutoverPhase::Upgraded, Some(r)));
    assert!(st.unknown_invitees.is_none());
}

/// Every Recovery seal on `d`'s disk (the header's two and the q-chain rows): `(suite, RPK)`.
fn recovery_seals(d: &Dev) -> Vec<(u8, Vec<u8>)> {
    let s = keylet_store::Store::open(&d.path).unwrap();
    let m = s.meta().unwrap();
    let rpk = m.rpk.clone().unwrap_or_default();
    let mut out: Vec<(u8, Vec<u8>)> = [m.recovery_wrap, m.admin_rk_wrap]
        .into_iter()
        .flatten()
        .map(|w| (w[4], rpk.clone()))
        .collect();
    for r in s.q_recovery().unwrap() {
        out.push((r.recovery_wrap[4], r.rpk.clone()));
        out.push((r.admin_rk_wrap[4], r.rpk));
    }
    out
}

/// Every Recovery seal of `d` at rest (header and chain rows), as stored.
fn recovery_seal_bytes(d: &Dev) -> Vec<Vec<u8>> {
    let s = keylet_store::Store::open(&d.path).unwrap();
    let m = s.meta().unwrap();
    let mut out: Vec<Vec<u8>> = [m.recovery_wrap, m.admin_rk_wrap]
        .into_iter()
        .flatten()
        .collect();
    for r in s.q_recovery().unwrap() {
        out.push(r.recovery_wrap);
        out.push(r.admin_rk_wrap);
    }
    out
}

/// Phase 4 security review S1: none of `seals` is left in `d`'s database file or its WAL
/// (read while the vault is open; closing the last connection would checkpoint on its own).
fn assert_seals_gone(d: &Dev, seals: &[Vec<u8>]) {
    let mut bytes = std::fs::read(&d.path).unwrap();
    let mut wal = d.path.clone().into_os_string();
    wal.push("-wal");
    if let Ok(w) = std::fs::read(&wal) {
        bytes.extend(w);
    }
    for w in seals {
        let probe = &w[w.len() / 2..w.len() / 2 + 64];
        assert!(
            !bytes.windows(probe.len()).any(|x| x == probe),
            "a replaced Recovery seal is still at rest on {}",
            d.n
        );
    }
}

/// ADR 0013 Phase 4 on the chain: a chain Kit made before Phase 4 (no FPK, suite-0x01 seals)
/// makes every member ask for a new Kit (owner answer 6c). The new Kit publishes FPK in its
/// admin-signed `kit_set`; every member, including one paired onto the chain whose header was
/// sealed to the Welcome's RPK, ends with suite-0x02 seals only, to the new Kit. The old Kit
/// opens nothing; the new one recovers a member with its chain keys and ASKq.
#[test]
fn a_pre_phase4_chain_kit_is_upgraded_by_a_new_kit_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let inv = a.v.upgrade_preview().invitees;
    a.v.upgrade_start(PW, &inv).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 3);

    // A Kit as builds before Phase 4 made it.
    let old = keylet_crypto::RecoveryKey::generate().unwrap();
    b.v.q_commit_kit_pre_phase4(PW, &old).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    a.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    let old_rpk = old.public_key().as_bytes().to_vec();
    for d in [&a, &b] {
        let seals = recovery_seals(d);
        assert!(seals.len() >= 3, "header and chain seals on {}", d.n);
        assert!(seals.iter().all(|(su, r)| *su == 0x01 && *r == old_rpk));
        assert!(
            d.v.cutover_status(now()).needs_kit,
            "the upgrade nag on {}",
            d.n
        );
    }
    // A device paired onto the chain now gets the old Kit's RPK in its Welcome.
    let mut n = pair_q(&mut a, dir.path(), 3);
    rounds(&mut [&mut a, &mut b, &mut n], &mut s, 2);
    assert!(n.v.cutover_status(now()).needs_kit);

    let old_seals: Vec<Vec<Vec<u8>>> = [&a, &b, &n].map(recovery_seal_bytes).into();
    // The upgrade: A makes a new Kit.
    let new = keylet_crypto::RecoveryKey::generate().unwrap();
    a.v.q_commit_kit(PW, &new).unwrap();
    rounds(&mut [&mut a, &mut b, &mut n], &mut s, 2);
    b.relock();
    unlock_with(&mut n, PW).unwrap();
    rounds(&mut [&mut a, &mut b, &mut n], &mut s, 2);
    let new_rpk = new.public_key().as_bytes().to_vec();
    let new_fpk = new.frodo_public_key().as_bytes().to_vec();
    for d in [&a, &b, &n] {
        let seals = recovery_seals(d);
        assert!(seals.len() >= 3, "header and chain seals on {}", d.n);
        assert!(
            seals.iter().all(|(su, r)| *su == 0x02 && *r == new_rpk),
            "only suite-0x02 seals to the new Kit on {}: {:?}",
            d.n,
            seals.iter().map(|x| x.0).collect::<Vec<_>>()
        );
        let m = keylet_store::Store::open(&d.path).unwrap().meta().unwrap();
        assert_eq!(m.fpk.as_deref(), Some(new_fpk.as_slice()));
        assert!(!d.v.cutover_status(now()).needs_kit, "no nag on {}", d.n);
    }
    for (d, old) in [&a, &b, &n].into_iter().zip(&old_seals) {
        assert_seals_gone(d, old);
    }
    // Phase 4b, review S5: the downgrade. A member (with ASKq) writing a Kit without FPK now
    // gets an error, the counting Kit stays the new one, and every seal stays suite 0x02.
    let down = keylet_crypto::RecoveryKey::generate().unwrap();
    assert!(b.v.q_commit_kit_pre_phase4(PW, &down).is_err());
    rounds(&mut [&mut a, &mut b, &mut n], &mut s, 2);
    for d in [&a, &b, &n] {
        assert!(
            recovery_seals(d)
                .iter()
                .all(|(su, r)| *su == 0x02 && *r == new_rpk),
            "still suite 0x02 to the new Kit on {}",
            d.n
        );
        assert!(!d.v.cutover_status(now()).needs_kit, "no nag on {}", d.n);
    }
    // A device paired after the upgrade seals to the counting Kit (from its kit_set) at once.
    let mut m = pair_q(&mut a, dir.path(), 4);
    rounds(&mut [&mut a, &mut m], &mut s, 2);
    let seals = recovery_seals(&m);
    assert!(!seals.is_empty());
    assert!(
        seals.iter().all(|(su, r)| *su == 0x02 && *r == new_rpk),
        "suites {:?}",
        seals.iter().map(|x| x.0).collect::<Vec<_>>()
    );
    // Defence: a header seal to the right RPK but in suite 0x01 (no FPK recorded) is redone at
    // the next save of the cutover state.
    {
        use keylet_crypto::{SealedKind, aad_rk_wrap, seal_to};
        let v = std::mem::replace(&mut m.v, placeholder());
        drop(v.lock());
        let st = keylet_store::Store::open(&m.path).unwrap();
        let mut h = st.meta().unwrap();
        let ctx = aad_rk_wrap(&h.vault_id, &h.device_id);
        let pt = new
            .open(
                SealedKind::RecoveryVk,
                h.recovery_wrap.as_deref().unwrap(),
                &ctx,
            )
            .unwrap();
        h.recovery_wrap =
            Some(seal_to(SealedKind::RecoveryVk, &new.public_key(), &pt, &ctx).unwrap());
        h.fpk = None;
        st.update_meta(&h).unwrap();
        drop(st);
        assert_eq!(recovery_seals(&m)[0].0, 0x01);
        unlock_with(&mut m, PW).unwrap();
        rounds(&mut [&mut a, &mut m], &mut s, 1);
        let seals = recovery_seals(&m);
        assert!(
            seals.iter().all(|(su, r)| *su == 0x02 && *r == new_rpk),
            "suites {:?}",
            seals.iter().map(|x| x.0).collect::<Vec<_>>()
        );
    }

    // The old Kit no longer opens B; the new one recovers it with ASKq.
    let v = std::mem::replace(&mut b.v, placeholder());
    drop(v.lock());
    assert!(matches!(
        LockedVault::open(&b.path)
            .unwrap()
            .recover(&old.kit_text(), "x", keys(2)),
        Err(Error::WrongRecoveryKey | Error::NoRecovery)
    ));
    let mut v = LockedVault::open(&b.path)
        .unwrap()
        .recover(&new.kit_text(), "recovered on b", keys(2))
        .unwrap();
    v.attach_q_device(qdev(2));
    v.q_after_recovery("recovered on b").unwrap();
    assert!(v.cutover_status(now()).has_admin_key);
}
