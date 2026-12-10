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
