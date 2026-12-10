//! Lock all and remote wipe on real vaults (ADR 0008): the master password guards the wipe, the
//! target finds its order after a restart, the `wiped` report becomes plain POSTs, and the
//! vault's files go away on a throwaway directory.

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_sync::{DeviceRecord, WipeStatus};
use keylet_vault::{
    DeviceKeys, Error, HttpMethod, LockedVault, Login, Sponsored, UnlockedVault, Vault, Welcome,
    delete_vault_files, vault_files, wiped_report_requests,
};
use std::path::Path;

const PW: &str = "correct horse battery staple";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn record(k: &DeviceKeys) -> DeviceRecord {
    DeviceRecord {
        device_id: random_bytes().unwrap(),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn join(dir: &Path, name: &str, s: &Sponsored, k: DeviceKeys) -> UnlockedVault {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(
        &dir.join(name),
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        k,
        &s.export.wire,
    )
    .unwrap()
}

fn net(dir: &Path, n: u8) -> Vec<UnlockedVault> {
    let c = Vault::create_with_params(
        &dir.join("d1.db"),
        PW,
        KdfParams::INSECURE_TEST,
        keys(1),
        None,
    )
    .unwrap();
    let mut out = vec![c.vault];
    for i in 2..=n {
        let s = out[0].sponsor(PW, record(&keys(i))).unwrap();
        out.push(join(dir, &format!("d{i}.db"), &s, keys(i)));
    }
    out
}

fn id_of(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

fn push(v: &mut [UnlockedVault], from: usize, to: usize) {
    let recs = v[from].records_missing_from(v[to].version_vector());
    v[to].receive(&recs).unwrap();
}

#[test]
fn wipe_needs_the_master_password_and_never_targets_this_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = net(dir.path(), 3);
    let c = id_of(&v[2]);
    let a = id_of(&v[0]);
    assert!(matches!(
        v[0].remove_and_wipe("wrong", &[c]),
        Err(Error::WrongPassword)
    ));
    assert_eq!(v[0].engine().wipe_status(&c), WipeStatus::None);
    assert!(matches!(
        v[0].remove_and_wipe(PW, &[a]),
        Err(Error::SelfRemoval)
    ));
    v[0].remove_and_wipe(PW, &[c]).unwrap();
    let d = v[0].devices();
    let row = d.iter().find(|x| x.id == c).unwrap();
    assert!(matches!(row.wipe, WipeStatus::Pending { .. }));
    assert_eq!(
        v[0].engine().epoch(),
        1,
        "the key rotated in the same commit"
    );
}

#[test]
fn the_target_finds_its_order_after_a_restart_and_its_files_go() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = net(dir.path(), 3);
    let c = id_of(&v[2]);
    v[0].add(Login::new("t", "u", "p")).unwrap();
    push(&mut v, 0, 2);
    v[0].remove_and_wipe(PW, &[c]).unwrap();
    push(&mut v, 0, 2);
    assert!(v[2].wipe_order().is_some());
    // Locked and reopened (a relaunch), the order is still there at the next unlock.
    let c_vault = v.pop().unwrap();
    let path = c_vault.path().to_path_buf();
    drop(c_vault.lock());
    let mut again = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(3))
        .unwrap();
    let order = again.wipe_order().expect("still ordered after restart");
    assert_eq!(order.target, c);
    // The report is built before anything is deleted, then becomes plain POSTs.
    let uploads = again.wiped_report(&order).unwrap();
    assert!(!uploads.is_empty());
    let reqs = wiped_report_requests("https://sync.example/", &uploads).unwrap();
    assert_eq!(reqs.len(), uploads.len());
    for r in &reqs {
        assert_eq!(r.method, HttpMethod::Post);
        assert!(r.url.starts_with("https://sync.example/v1/mb/"));
        assert!(r.url.ends_with("/segments"));
        assert!(!format!("{r:?}").contains(&uploads[0].authorization()));
    }
    // Close the database, then delete it with its side files.
    drop(again.lock());
    assert!(path.exists());
    delete_vault_files(&path).unwrap();
    for f in vault_files(&path) {
        assert!(!f.exists(), "{f:?} is gone");
    }
    // Deleting again is fine.
    delete_vault_files(&path).unwrap();
    assert!(LockedVault::open(&path).is_err());
}

#[test]
fn lock_all_is_rate_limited_and_needs_an_active_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = net(dir.path(), 2);
    let q = v[0].lock_all().unwrap();
    assert_eq!(q.recipients + q.unconfirmed, 1);
    assert!(matches!(
        v[0].lock_all(),
        Err(Error::TooManyAttempts { retry_after_ms }) if retry_after_ms > 0
    ));
    let b = id_of(&v[1]);
    v[0].remove_and_wipe(PW, &[b]).unwrap();
    push(&mut v, 0, 1);
    assert!(matches!(v[1].lock_all(), Err(Error::ReadOnly)));
}
