//! ADR 0013 step 3e (part 1) at the vault level: what the app screens call. Real vaults, real
//! signatures, an in-memory Keylet Sync server. "Upgrade vault protection" end to end (preview,
//! confirm, invites, join at the next password unlock, quick unlock, content on the new chain,
//! sync of both mailboxes, Lock all, pairing onto the chain into a q-only vault with its name,
//! password change, restart), "Reset vault keys", B-T8 (the 90-day removal) and B-T15 (devices
//! on an older Keylet).

#[allow(dead_code)]
#[path = "../../keylet-sync/tests/common/mbserver.rs"]
mod mbserver;

use keylet_crypto::{DevicePqKey, KdfParams, XWingKeyPair};
use keylet_vault::keylet_sync::mailbox::{decode_download_body, encode_ack_body};
use keylet_vault::keylet_sync::{Download, ReceiveReport};
use keylet_vault::{
    CutoverPhase, DeviceKeys, DeviceMeta, DeviceStatus, Error, HistoryField, ItemData, LockedVault,
    Login, MemQKeyStore, QDevice, QKeySlot, QKeyStore, UnlockedVault, UpgradeBlock, Vault, Welcome,
    device_record, device_record_q,
};
use mbserver::Server;
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";
const DAY: u64 = 24 * 3600 * 1000;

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

#[test]
fn key_store_follows_c10() {
    // A plain file store can't make seeds.
    let file = MemQKeyStore::new(false);
    assert!(matches!(
        QDevice::ensure(&file),
        Err(Error::QKeysUnavailable)
    ));
    // A real keystore makes both seeds once, and they come back the same.
    let real = MemQKeyStore::new(true);
    let a = QDevice::ensure(&real).unwrap();
    let xi = real.load(QKeySlot::MlDsaSeed).unwrap().unwrap();
    let xw = real.load(QKeySlot::XWingSeed).unwrap().unwrap();
    let b = QDevice::ensure(&real).unwrap();
    assert_eq!(a.qkeys(), b.qkeys(), "never regenerated");
    // A non-real store that already holds seeds (an earlier keystore's) still loads them.
    let moved = MemQKeyStore::with_seeds(false, *xi, *xw);
    assert_eq!(QDevice::ensure(&moved).unwrap().qkeys(), a.qkeys());
    // A full slot is never overwritten.
    assert!(real.store(QKeySlot::MlDsaSeed, &[0; 32]).is_err());
    // The joiner record carries both keys.
    let r = device_record_q(&keys(3), [3; 16], KdfParams::INSECURE_TEST, None, &a).unwrap();
    assert_eq!(r.ext.keys.len(), 2);
}

#[test]
fn upgrade_vault_protection_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    a.v.add(Login::new("old item", "me", "pw")).unwrap();
    let mut b = pair_old(&mut a, dir.path(), 2);
    rounds(&mut [&mut a, &mut b], &mut s, 2);

    // ---- the offer and the device list (CU1) ----
    let st = a.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::NotStarted);
    assert!(st.upgrade_available, "{st:?}");
    assert!(st.needs_update.is_empty());
    let pre = a.v.upgrade_preview();
    assert_eq!(pre.blocked, None);
    assert_eq!(pre.invitees, vec![b.id()]);
    // A wrong list or password writes nothing.
    assert!(matches!(
        a.v.upgrade_start(PW, &[]),
        Err(Error::DeviceListChanged)
    ));
    assert!(matches!(
        a.v.upgrade_start("wrong", &[b.id()]),
        Err(Error::WrongPassword)
    ));
    assert_eq!(a.v.cutover_status(now()).phase, CutoverPhase::NotStarted);
    let c = a.v.upgrade_start(PW, &[b.id()]).unwrap();
    let st = a.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded);
    assert_eq!(st.chain_id, Some(c));
    assert!(st.needs_kit, "a new chain asks for a new Recovery Kit (V6)");
    assert_eq!(st.pending.len(), 1);
    assert_eq!(st.pending[0].device_id, b.id());
    assert!(st.has_admin_key);
    assert_eq!(
        a.v.upgrade_preview().blocked,
        Some(UpgradeBlock::AlreadyUpgraded)
    );
    // The content crossed in the snapshot; new edits go to the chain.
    assert_eq!(a.titles(), vec!["old item"]);
    assert!(a.v.can_edit());
    a.v.add(Login::new("new item", "me", "pw")).unwrap();
    assert_eq!(a.titles(), vec!["new item", "old item"]);
    // The old chain is the read-only archive: nothing new reaches it.
    assert_eq!(a.v.engine().items().filter(|i| i.visible()).count(), 1);

    // ---- the invite reaches B; it joins at its next password unlock (CU2) ----
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(b.v.cutover_status(now()).phase, CutoverPhase::JoinPending);
    assert_eq!(
        b.v.upgrade_preview().blocked,
        Some(UpgradeBlock::JoinPending)
    );
    b.relock();
    let st = b.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded, "{st:?}");
    assert_eq!(st.chain_id, Some(c));
    rounds(&mut [&mut a, &mut b], &mut s, 3);
    assert_eq!(b.titles(), vec!["new item", "old item"]);
    assert!(a.v.cutover_status(now()).pending.is_empty(), "B enrolled");
    b.v.add(Login::new("from b", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(a.titles(), vec!["from b", "new item", "old item"]);

    // ---- quick unlock: the chain opens without the password; ASKq needs it ----
    b.quick();
    let st = b.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded);
    assert!(!st.has_admin_key);
    assert_eq!(b.titles(), vec!["from b", "new item", "old item"]);
    b.v.add(Login::new("after quick", "me", "pw")).unwrap();

    // ---- pairing onto the chain: a q-only vault, with its name (V10, 3e-1) ----
    let store_c = MemQKeyStore::new(true);
    let qc = QDevice::ensure(&store_c).unwrap();
    let meta_c = DeviceMeta {
        name: "Phone C".into(),
        platform: "iOS".into(),
        model: String::new(),
    };
    let rec_c = device_record_q(
        &keys(3),
        [3; 16],
        KdfParams::INSECURE_TEST,
        Some(&meta_c),
        &qc,
    )
    .unwrap();
    // The old pairing is refused once crossed; the chain's is used.
    assert!(matches!(
        a.v.sponsor(PW, rec_c.clone()),
        Err(Error::ChainSponsorRequired)
    ));
    let sp = a.v.sponsor_q(PW, &rec_c).unwrap();
    let w = Welcome::decode(&sp.welcome).unwrap();
    let path_c = dir.path().join("3.db");
    let vc = Vault::join_chain(
        &path_c,
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        keys(3),
        QDevice::ensure(&store_c).unwrap(),
        &sp.export,
    )
    .unwrap();
    let mut cdev = Dev {
        n: 3,
        path: path_c,
        v: vc,
    };
    assert_eq!(cdev.v.cutover_status(now()).phase, CutoverPhase::Upgraded);
    assert_eq!(cdev.titles(), vec!["from b", "new item", "old item"]);
    let c_id = cdev.id();
    let named =
        a.v.chain_devices()
            .into_iter()
            .find(|d| d.id == c_id)
            .unwrap();
    assert_eq!(named.meta.map(|m| m.name), Some("Phone C".into()));
    assert_eq!(named.added_by.map(|x| x.0), Some(a.id()));
    rounds(&mut [&mut a, &mut b, &mut cdev], &mut s, 3);
    assert_eq!(
        cdev.titles(),
        vec!["after quick", "from b", "new item", "old item"]
    );
    cdev.v.add(Login::new("from c", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut cdev], &mut s, 2);
    assert!(a.titles().contains(&"from c".to_string()));
    assert!(b.titles().contains(&"from c".to_string()));
    // B sees C's name too (from the sealed add).
    let on_b = b.v.chain_devices();
    assert_eq!(
        on_b.iter()
            .find(|d| d.id == c_id)
            .and_then(|d| d.meta.clone())
            .map(|m| m.name),
        Some("Phone C".into())
    );
    // The q-only vault restarts on its own: quick and password unlock.
    cdev.quick();
    assert!(cdev.titles().contains(&"from c".to_string()));
    cdev.relock();
    assert_eq!(cdev.v.cutover_status(now()).phase, CutoverPhase::Upgraded);
    assert!(cdev.v.cutover_status(now()).has_admin_key);

    // ---- Lock all goes on the chain (and the old mailbox until it retires) ----
    let q = a.v.lock_all().unwrap();
    assert!(q.recipients >= 2, "{q:?}");
    let mut locked = 0;
    // The sender's round uploads it; each member's next round reads it.
    round(&mut a, &mut s);
    for d in [&mut b, &mut cdev] {
        if round(d, &mut s).lock_from == Some(a.id()) {
            locked += 1;
        }
    }
    assert_eq!(locked, 2, "both members get the q LockAll");

    // ---- remove C on the chain: it rotates, and C is listed removed ----
    a.v.remove_device(PW, c_id, false).unwrap();
    let c_row =
        a.v.chain_devices()
            .into_iter()
            .find(|d| d.id == c_id)
            .unwrap();
    assert_eq!(c_row.status, DeviceStatus::Removed);
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    a.v.add(Login::new("after removal", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut cdev], &mut s, 2);
    assert!(b.titles().contains(&"after removal".to_string()));
    assert!(
        !cdev.titles().contains(&"after removal".to_string()),
        "a removed device reads nothing written after its removal"
    );

    // ---- "Reset vault keys": a re-cut from the chain; a new Kit is needed ----
    let pre = a.v.reset_preview();
    assert_eq!(pre.blocked, None, "{pre:?}");
    assert_eq!(pre.invitees, vec![b.id()]);
    let c2 = a.v.reset_vault_keys(PW, &pre.invitees).unwrap();
    assert_ne!(c2, c);
    let st = a.v.cutover_status(now());
    assert_eq!(st.chain_id, Some(c2));
    assert!(st.needs_kit);
    assert!(a.titles().contains(&"after removal".to_string()));
    // CU9: at the next password entry the removal of C is relayed onto the new chain (CU8),
    // with cutoff 0 there, so C's own edits don't cross a re-cut (a re-cut can't launder a
    // removed device's writes).
    a.v.q_password_entry(PW).unwrap();
    assert!(!a.titles().contains(&"from c".to_string()));
    assert!(a.titles().contains(&"after removal".to_string()));
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(b.v.cutover_status(now()).chain_id, Some(c2));
    assert!(b.titles().contains(&"after removal".to_string()));

    // ---- password change re-wraps the chain keys ----
    a.v.change_password(PW, "a new password").unwrap();
    let v = std::mem::replace(&mut a.v, placeholder());
    drop(v.lock());
    let mut v = LockedVault::open(&a.path)
        .unwrap()
        .unlock("a new password", keys(1))
        .unwrap();
    v.attach_q_device(qdev(1));
    a.v = v;
    let st = a.v.cutover_status(now());
    assert_eq!(st.phase, CutoverPhase::Upgraded);
    assert!(st.has_admin_key, "ASKq opens under the new password");
    assert!(a.titles().contains(&"after removal".to_string()));
    // The old password opens nothing any more.
    assert!(matches!(
        LockedVault::open(&a.path).unwrap().unlock(PW, keys(1)),
        Err(Error::WrongPassword)
    ));
}

/// B-T8 (V9): at day 90, an invitee that never joined is removed at the next password entry;
/// one enrolled on any chain the device opened is not.
#[test]
fn bt8_day_90_removes_only_unjoined_invitees() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    let mut d = pair_old(&mut a, dir.path(), 4);
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    // D runs this build but never types the password again; B starts its own chain at the same
    // time as A (concurrent cutovers, CU7), so B is enrolled on a chain A opens.
    let ca =
        a.v.upgrade_start(PW, &a.v.upgrade_preview().invitees)
            .unwrap();
    let cb =
        b.v.upgrade_start(PW, &b.v.upgrade_preview().invitees)
            .unwrap();
    assert_ne!(ca, cb);
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 2);
    a.relock();
    b.relock();
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 3);
    a.relock();
    b.relock();
    rounds(&mut [&mut a, &mut b, &mut d], &mut s, 3);
    let chain = a.v.cutover_status(now()).chain_id.unwrap();
    assert_eq!(b.v.cutover_status(now()).chain_id, Some(chain), "one chain");
    let t0 = now();
    // Before day 90: D is pending, nobody is removed.
    let st = a.v.cutover_status(t0 + 89 * DAY);
    assert_eq!(
        st.pending.iter().map(|p| p.device_id).collect::<Vec<_>>(),
        vec![d.id()]
    );
    assert!(st.due_for_removal.is_empty());
    let out = a.v.q_password_entry_at(PW, t0 + 89 * DAY).unwrap();
    assert!(out.expired.is_empty());
    // After day 90: D is due, and the next password entry removes it, not B.
    let st = a.v.cutover_status(t0 + 91 * DAY);
    assert_eq!(st.due_for_removal, vec![d.id()]);
    let out = a.v.q_password_entry_at(PW, t0 + 91 * DAY).unwrap();
    assert_eq!(out.expired, vec![d.id()]);
    let st = a.v.cutover_status(t0 + 91 * DAY);
    assert_eq!(st.expired_removed, vec![d.id()]);
    assert!(st.pending.is_empty());
    let rows = a.v.chain_devices();
    let row = |id| rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(row(d.id()).status, DeviceStatus::Removed);
    assert_eq!(row(b.id()).status, DeviceStatus::Active);
    // A second entry removes nothing more.
    assert!(
        a.v.q_password_entry_at(PW, t0 + 92 * DAY)
            .unwrap()
            .expired
            .is_empty()
    );
}

/// B-T15 (vault side): a device that never ran this build (no protocol 3 published) shows as
/// "Needs an update" and the upgrade isn't offered; once it is gone, the offer appears.
#[test]
fn bt15_devices_on_an_older_keylet_need_an_update() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path());
    // Paired on the old chain but never ran: it published no caps (protocol 1 for everyone).
    let old = device_record(&keys(5), [5; 16], KdfParams::INSECURE_TEST);
    a.v.sponsor(PW, old).unwrap();
    let st = a.v.cutover_status(now());
    assert_eq!(st.needs_update, vec![[5; 16]]);
    assert!(!st.upgrade_available);
    let pre = a.v.upgrade_preview();
    assert_eq!(pre.blocked, Some(UpgradeBlock::DevicesNeedUpdate));
    assert_eq!(pre.needs_update, vec![[5; 16]]);
    assert!(matches!(
        a.v.upgrade_start(PW, &[[5; 16]]),
        Err(Error::UpgradeUnavailable(_))
    ));
    // Removing it clears the gate.
    a.v.remove_device(PW, [5; 16], false).unwrap();
    let st = a.v.cutover_status(now());
    assert!(st.needs_update.is_empty());
    assert!(st.upgrade_available);
    // Without post-quantum keys the offer stays off.
    let mut bare = Vault::create_with_params(
        &dir.path().join("bare.db"),
        PW,
        KdfParams::INSECURE_TEST,
        keys(9),
        None,
    )
    .unwrap()
    .vault;
    assert_eq!(bare.upgrade_preview().blocked, Some(UpgradeBlock::NoKeys));
    bare.attach_q_keys(&MemQKeyStore::new(true)).unwrap();
    assert_eq!(bare.upgrade_preview().blocked, None);
}

/// A vault that never sees a cutover keeps no cutover state and edits its old chain as before.
#[test]
fn an_unupgraded_vault_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let mut a = create(dir.path());
    let mut b = pair_old(&mut a, dir.path(), 2);
    a.v.add(Login::new("x", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b], &mut s, 2);
    assert_eq!(b.titles(), vec!["x"]);
    assert!(b.v.load_cutover().unwrap().is_none());
    b.relock();
    assert_eq!(b.v.cutover_status(now()).phase, CutoverPhase::NotStarted);
    assert!(b.v.chain_devices().is_empty());
    let ItemData::Login(l) = &b.v.get(&b.v.list()[0].id).unwrap().data else {
        panic!()
    };
    assert_eq!(l.title, "x");
}

// ---- ADR 0013 build note 1.6d: device names after "Reset vault keys" ------------------------

/// `by` pairs device `n` (named `name`) onto its chain.
fn pair_chain(by: &mut Dev, dir: &Path, n: u8, name: &str) -> Dev {
    let meta = DeviceMeta {
        name: name.into(),
        platform: "iOS".into(),
        model: String::new(),
    };
    let rec = device_record_q(
        &keys(n),
        [n; 16],
        KdfParams::INSECURE_TEST,
        Some(&meta),
        &qdev(n),
    )
    .unwrap();
    let sp = by.v.sponsor_q(PW, &rec).unwrap();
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

/// The name `on` shows for the active device `id`.
fn name_on(on: &Dev, id: [u8; 16]) -> Option<String> {
    let d = on.v.chain_devices().into_iter().find(|d| d.id == id);
    let d = d.expect("listed");
    assert_eq!(d.status, DeviceStatus::Active);
    d.meta.map(|m| m.name)
}

fn reset(a: &mut Dev) {
    let pre = a.v.reset_preview();
    assert_eq!(pre.blocked, None, "{pre:?}");
    a.v.reset_vault_keys(PW, &pre.invitees).unwrap();
}

/// A and B, upgraded and in sync on one chain.
fn upgraded_pair(dir: &Path, s: &mut Server) -> (Dev, Dev) {
    let mut a = create(dir);
    let mut b = pair_old(&mut a, dir, 2);
    rounds(&mut [&mut a, &mut b], s, 2);
    a.v.upgrade_start(PW, &[b.id()]).unwrap();
    rounds(&mut [&mut a, &mut b], s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b], s, 2);
    (a, b)
}

#[test]
fn device_names_survive_key_resets() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = upgraded_pair(dir.path(), &mut s);
    let mut c = pair_chain(&mut a, dir.path(), 3, "Phone C");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    let id = c.id();
    // Two resets in a row: the add is then two chains back. A and B move; Phone C stays on the
    // first chain (known fault, roadmap 1.6e), so what it shows there proves nothing about resets.
    for n in 1..=2 {
        reset(&mut a);
        assert_eq!(name_on(&a, id).as_deref(), Some("Phone C"), "reset {n}");
        rounds(&mut [&mut a, &mut b, &mut c], &mut s, 2);
        b.relock();
        c.relock();
        rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
        for d in [&mut a, &mut b] {
            assert_eq!(name_on(d, id).as_deref(), Some("Phone C"), "reset {n}");
            d.quick();
            assert_eq!(name_on(d, id).as_deref(), Some("Phone C"), "quick {n}");
            d.relock();
            assert_eq!(name_on(d, id).as_deref(), Some("Phone C"), "password {n}");
        }
    }
}

/// Who the history of the one login on `on` says wrote each old password, newest first.
fn history_names(on: &Dev) -> Vec<(String, Option<String>)> {
    let list = on.v.list();
    let item = list.first().expect("one login");
    let id = item.id;
    let h = on.v.item_history(&id).unwrap();
    h.into_iter()
        .filter(|e| e.field == HistoryField::Password)
        .map(|e| (e.value, e.device_name))
        .collect()
}

fn set_password(d: &mut Dev, pw: &str) {
    let id = d.v.list().first().expect("one login").id;
    let mut l = d.v.get(&id).unwrap().as_login().unwrap().clone();
    l.password = pw.into();
    d.v.update(&id, l).unwrap();
}

/// ADR 0013 build note 1.6g: item history names devices the way the Devices list does.
#[test]
fn item_history_names_a_device_paired_onto_a_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = upgraded_pair(dir.path(), &mut s);
    let mut c = pair_chain(&mut a, dir.path(), 3, "Phone C");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    c.v.add(Login::new("Site", "me", "by C")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    set_password(&mut b, "by B");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    set_password(&mut a, "by A");

    let by_c = ("by C".to_string(), Some("Phone C".to_string()));
    // B was there before the upgrade: its name comes from the old list, as before.
    let by_b = ("by B".to_string(), Some("dev 2".to_string()));
    assert_eq!(history_names(&a), [by_b.clone(), by_c.clone()]);
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    assert_eq!(history_names(&b), [by_b.clone(), by_c.clone()]);
    // On C itself: its own name; B was there before C, so C has no name for it (1.6j).
    assert_eq!(
        history_names(&c),
        [("by B".to_string(), None), by_c.clone()]
    );

    // Quick unlock, then a reset: the name is then on an earlier chain only.
    a.quick();
    assert_eq!(history_names(&a), [by_b.clone(), by_c.clone()]);
    reset(&mut a);
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 2);
    b.relock();
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    for d in [&mut a, &mut b] {
        assert_eq!(history_names(d), [by_b.clone(), by_c.clone()]);
        d.quick();
        assert_eq!(history_names(d), [by_b.clone(), by_c.clone()]);
    }
}

#[test]
fn a_removed_device_keeps_its_name_in_history_and_an_empty_name_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = upgraded_pair(dir.path(), &mut s);
    let mut c = pair_chain(&mut a, dir.path(), 3, "Phone C");
    let e = pair_chain(&mut a, dir.path(), 4, " ");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    c.v.add(Login::new("Site", "me", "by C")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    a.v.remove_device(PW, c.id(), false).unwrap();
    set_password(&mut a, "by A");
    assert_eq!(
        history_names(&a),
        [("by C".to_string(), Some("Phone C".to_string()))]
    );
    let names = a.v.device_names();
    assert_eq!(names.get(&c.id()).map(String::as_str), Some("Phone C"));
    assert_eq!(names.get(&e.id()), None);
}

/// Known fault, roadmap 1.6e: a reset posts its genesis and invites on the old mailbox only, which
/// a device paired onto a chain neither reads nor writes. It must follow a reset like any other.
fn a_reset_reaches_everyone(by_chain_paired: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = upgraded_pair(dir.path(), &mut s);
    let mut c = pair_chain(&mut a, dir.path(), 3, "Phone C");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    reset(if by_chain_paired { &mut c } else { &mut a });
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 2);
    for d in [&mut a, &mut b, &mut c] {
        d.relock();
    }
    let by = if by_chain_paired { &mut c } else { &mut a };
    by.v.add(Login::new("after reset", "me", "pw")).unwrap();
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    let got = [&a, &b, &c].map(|d| (d.v.cutover_status(now()).chain_id, d.titles()));
    assert!(got.iter().all(|g| *g == got[0]), "{got:?}");
    assert_eq!(got[0].1, vec!["after reset"]);
}

#[test]
#[ignore = "known fault, roadmap 1.6e: a device paired after the upgrade gets no reset invite"]
fn a_device_paired_onto_a_chain_follows_a_reset() {
    a_reset_reaches_everyone(false);
}

#[test]
#[ignore = "known fault, roadmap 1.6e: a reset by a device paired after the upgrade reaches nobody"]
fn a_reset_by_a_device_paired_onto_a_chain_reaches_the_others() {
    a_reset_reaches_everyone(true);
}

#[test]
fn a_removed_sponsors_device_stays_listed_without_a_name_after_a_reset() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Server::default();
    let (mut a, mut b) = upgraded_pair(dir.path(), &mut s);
    let mut c = pair_chain(&mut b, dir.path(), 3, "Phone C");
    rounds(&mut [&mut a, &mut b, &mut c], &mut s, 3);
    let id = c.id();
    a.v.remove_device(PW, b.id(), false).unwrap();
    rounds(&mut [&mut a, &mut c], &mut s, 2);
    assert_eq!(name_on(&a, id).as_deref(), Some("Phone C"));
    reset(&mut a);
    rounds(&mut [&mut a, &mut c], &mut s, 2);
    c.relock();
    a.relock();
    rounds(&mut [&mut a, &mut c], &mut s, 3);
    // Known gap (ADR 0013, build note 1.6d): only the removed sponsor's record carries the name.
    // Phone C itself is not checked: it never reaches the new chain (roadmap 1.6e).
    assert_eq!(name_on(&a, id), None);
    a.relock();
    assert_eq!(name_on(&a, id), None);
}
