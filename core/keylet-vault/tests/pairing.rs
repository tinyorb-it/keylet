//! Pairing on the vault: sponsor, Welcome, join and the sync hooks (ADR 0003 §11).

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_sync::DeviceRecord;
use keylet_vault::{
    DeviceKeys, Error, ItemData, LockedVault, Login, MAX_EXPORT_LEN, Sponsored, UnlockedVault,
    Vault, Welcome,
};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";

fn keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[7u8; 96])
}

fn joiner_keys() -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[8u8; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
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

struct Fixture {
    dir: tempfile::TempDir,
    a_path: PathBuf,
    a: UnlockedVault,
    kit: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let a_path = dir.path().join("a.db");
    let c = Vault::create_with_params(&a_path, PW, params(), keys(), None).unwrap();
    Fixture {
        dir,
        a_path,
        a: c.vault,
        kit: c.recovery_kit.to_string(),
    }
}

fn login(title: &str) -> Login {
    let mut l = Login::new(title, "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    l
}

fn populate(a: &mut UnlockedVault) {
    let plain = a.add(login("Plain")).unwrap();
    let mut l = a.get(&plain).unwrap().as_login().unwrap().clone();
    l.password = "pw1".into();
    a.update(&plain, l).unwrap();
    let mut l = a.get(&plain).unwrap().as_login().unwrap().clone();
    l.password = "pw2".into();
    a.update(&plain, l).unwrap();
    let t = a.add(login("Trashed")).unwrap();
    a.trash(&t).unwrap();
    let mut x = login("Extra");
    x.extra = vec![(40, Value::Text("future".into()))];
    a.add(x).unwrap();
    let p = a.add(login("Purged")).unwrap();
    a.delete_forever(&p, PW).unwrap();
}

fn lo(v: &UnlockedVault, id: &[u8; 16]) -> Login {
    let ItemData::Login(l) = &v.get(id).unwrap().data else {
        panic!("not a login");
    };
    l.clone()
}

fn same_items(a: &UnlockedVault, b: &UnlockedVault) {
    assert_eq!(a.list(), b.list());
    for s in a.list() {
        assert_eq!(lo(a, &s.id), lo(b, &s.id));
    }
}

fn sponsor(f: &mut Fixture, jk: &DeviceKeys) -> Sponsored {
    f.a.sponsor(PW, record(jk)).unwrap()
}

fn join(f: &Fixture, s: &Sponsored, name: &str) -> Result<UnlockedVault, Error> {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(
        &f.dir.path().join(name),
        &w,
        PW,
        params(),
        joiner_keys(),
        &s.export.wire,
    )
}

fn db_files(path: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm"]
        .iter()
        .map(|e| {
            let mut n = path.as_os_str().to_owned();
            n.push(e);
            PathBuf::from(n)
        })
        .filter(|p| p.exists())
        .collect()
}

#[test]
fn wrong_sponsor_password_changes_nothing() {
    let mut f = fixture();
    populate(&mut f.a);
    let vv = f.a.version_vector().clone();
    let state = f.a.engine().state_bytes();
    let err = f.a.sponsor("nope", record(&joiner_keys())).unwrap_err();
    assert!(matches!(err, Error::WrongPassword));
    assert_eq!(*f.a.version_vector(), vv);
    assert_eq!(f.a.engine().registry().active().len(), 1);
    assert_eq!(*f.a.engine().state_bytes(), *state);
}

#[test]
fn full_pairing() {
    let mut f = fixture();
    populate(&mut f.a);
    let s = sponsor(&mut f, &joiner_keys());
    let w = Welcome::decode(&s.welcome).unwrap();
    assert!(!w.check_password("wrong"));
    assert!(w.check_password(PW));
    let b = join(&f, &s, "b.db").unwrap();
    same_items(&f.a, &b);
    assert!(b.can_edit());
    assert_eq!(b.engine().registry().active().len(), 2);
    assert!(b.engine().registry().is_active(f.a.engine().device_id()));
    assert!(b.engine().registry().is_active(b.engine().device_id()));
    assert_eq!(*b.engine().state_bytes(), *f.a.engine().state_bytes());
    assert!(b.has_recovery());
}

#[test]
fn joined_device_unlocks_and_recovers() {
    let mut f = fixture();
    populate(&mut f.a);
    let s = sponsor(&mut f, &joiner_keys());
    let b = join(&f, &s, "b.db").unwrap();
    let path = b.path().to_owned();
    let locked = b.lock();
    let b2 = locked.unlock(PW, joiner_keys()).unwrap();
    same_items(&f.a, &b2);
    assert!(b2.can_edit());
    let locked = b2.lock();
    let b3 = locked.recover(&f.kit, "new pw", joiner_keys()).unwrap();
    same_items(&f.a, &b3);
    drop(b3);
    LockedVault::open(&path)
        .unwrap()
        .unlock("new pw", joiner_keys())
        .unwrap();
}

#[test]
fn sync_both_ways_converges_and_compacts() {
    let mut f = fixture();
    populate(&mut f.a);
    let s = sponsor(&mut f, &joiner_keys());
    let mut b = join(&f, &s, "b.db").unwrap();
    let mut a = f.a;
    let ids: Vec<[u8; 16]> = a.list().iter().map(|s| s.id).collect();
    let live = a.search("").iter().map(|s| s.id).collect::<Vec<_>>();

    let mut l = lo(&a, &live[0]);
    l.password = "edited-on-a".into();
    a.update(&live[0], l).unwrap();
    b.add(login("Added on B")).unwrap();
    if let Some(other) = ids.iter().find(|i| **i != live[0]) {
        let _ = b.trash(other);
    }

    let (a_id, b_id) = (*a.engine().device_id(), *b.engine().device_id());
    for _ in 0..2 {
        let ra = a.records_missing_from(b.version_vector());
        let rb = b.records_missing_from(a.version_vector());
        b.receive(&ra).unwrap();
        a.receive(&rb).unwrap();
        let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
        a.record_ack(b_id, &vb).unwrap();
        a.record_ack(a_id, &va).unwrap();
        b.record_ack(a_id, &va).unwrap();
        b.record_ack(b_id, &vb).unwrap();
    }
    same_items(&a, &b);
    assert_eq!(*a.engine().state_bytes(), *b.engine().state_bytes());
    // Two device_adds and two device_caps (ADR 0013 B3): never compacted.
    assert_eq!(a.engine().log_len(), 4);
    assert_eq!(b.engine().log_len(), 4);

    let (pa, pb) = (a.path().to_owned(), b.path().to_owned());
    let a2 = a.lock().unlock(PW, keys()).unwrap();
    let b2 = b.lock().unlock(PW, joiner_keys()).unwrap();
    same_items(&a2, &b2);
    assert_eq!(*a2.engine().state_bytes(), *b2.engine().state_bytes());
    assert_eq!(a2.engine().log_len(), 4);
    assert_eq!(b2.engine().log_len(), 4);
    let _ = (pa, pb);
}

#[test]
fn failed_joins_leave_nothing_behind() {
    let mut f = fixture();
    populate(&mut f.a);
    let s = sponsor(&mut f, &joiner_keys());
    let w = Welcome::decode(&s.welcome).unwrap();

    // Tampered export.
    let mut bad = s.export.wire.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let p = f.dir.path().join("t.db");
    let e = Vault::join_with_params(&p, &w, PW, params(), joiner_keys(), &bad).unwrap_err();
    assert!(matches!(e, Error::InvalidWelcome));
    assert!(db_files(&p).is_empty());

    // Wrong joiner password.
    let p = f.dir.path().join("w.db");
    let e = Vault::join_with_params(&p, &w, "nope", params(), joiner_keys(), &s.export.wire)
        .unwrap_err();
    assert!(matches!(e, Error::WrongPassword));
    assert!(db_files(&p).is_empty());

    // An existing vault is not touched.
    let other = f.dir.path().join("o.db");
    Vault::create_with_params(&other, "other", params(), keys(), None).unwrap();
    let before = std::fs::read(&other).unwrap();
    let e = Vault::join_with_params(&other, &w, PW, params(), joiner_keys(), &s.export.wire)
        .unwrap_err();
    assert!(matches!(e, Error::Store(_)), "{e:?}");
    assert_eq!(std::fs::read(&other).unwrap(), before);

    // A non-empty non-vault file is refused and left byte for byte as it was.
    let junk = f.dir.path().join("junk.db");
    std::fs::write(&junk, b"0123456789").unwrap();
    let e = Vault::join_with_params(&junk, &w, PW, params(), joiner_keys(), &s.export.wire)
        .unwrap_err();
    assert!(
        matches!(e, Error::Store(keylet_store::Error::AlreadyExists)),
        "{e:?}"
    );
    assert_eq!(std::fs::read(&junk).unwrap(), b"0123456789");

    // The same Welcome still works afterwards.
    join(&f, &s, "ok.db").unwrap();
}

fn decoded(w: &[u8]) -> Vec<(Value, Value)> {
    let Value::Map(m) = keylet_cbor::decode(w).unwrap() else {
        panic!()
    };
    m
}

fn enc(m: Vec<(Value, Value)>) -> Vec<u8> {
    keylet_cbor::encode(&Value::Map(m))
}

fn entry(m: &mut [(Value, Value)], k: i128) -> &mut Value {
    &mut m.iter_mut().find(|(kk, _)| *kk == Value::Int(k)).unwrap().1
}

fn int(n: i128) -> Value {
    Value::Int(n)
}

fn bytes(n: usize) -> Value {
    Value::Bytes(vec![3; n])
}

fn assert_invalid(b: &[u8]) {
    assert!(matches!(Welcome::decode(b), Err(Error::InvalidWelcome)));
}

fn w_has_admin(wire: &[u8]) -> bool {
    Welcome::decode(wire).unwrap().has_admin_key()
}

#[test]
fn welcome_carries_ask_and_joiner_derives_the_same_apk() {
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    assert!(w_has_admin(&s.welcome));
    let apk = f.a.engine().admin_pk().unwrap();
    let b = join(&f, &s, "b.db").unwrap();
    assert_eq!(b.engine().admin_pk(), Some(apk));
    // The header on disk has the APK and both wraps.
    let m = keylet_store::Store::open(b.path()).unwrap().meta().unwrap();
    assert_eq!(m.admin_pk, Some(apk));
    assert!(m.admin_wrap.is_some() && m.admin_rk_wrap.is_some());
}

#[test]
fn tampered_ask_in_the_welcome_fails_the_join() {
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    let good = decoded(&s.welcome);
    // Another 32-byte key, and no key at all: either way the joiner's APK is not the export's.
    let mut other = good.clone();
    *entry(&mut other, 9) = bytes(32);
    let mut missing = good.clone();
    missing.retain(|(k, _)| *k != int(9));
    for (i, m) in [other, missing].into_iter().enumerate() {
        let w = Welcome::decode(&enc(m)).unwrap();
        let path = f.dir.path().join(format!("t{i}.db"));
        let e = Vault::join_with_params(&path, &w, PW, params(), joiner_keys(), &s.export.wire)
            .unwrap_err();
        assert!(matches!(e, Error::InvalidWelcome), "{e:?}");
        assert!(db_files(&path).is_empty());
    }
}

#[test]
fn welcome_strictness() {
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    let good = decoded(&s.welcome);

    // Round trip, with an RPK.
    let w = Welcome::decode(&s.welcome).unwrap();
    assert!(w.rpk.is_some());
    assert_eq!(*w.encode(), *s.welcome);

    // Without an RPK.
    // (Key 11, SHA-256 of the Kit's FPK, goes with it: never without an RPK.)
    let mut m = good.clone();
    m.retain(|(k, _)| *k != int(6) && *k != int(11));
    let w = Welcome::decode(&enc(m)).unwrap();
    assert!(w.rpk.is_none() && w.fpk_sha256.is_none());
    assert_eq!(w.encode().len(), s.welcome.len() - 4 - 1216 - 35);
    let mut m = good.clone();
    m.retain(|(k, _)| *k != int(6));
    assert_invalid(&enc(m));

    // Key 11 (ADR 0013 Phase 4b): exactly 32 bytes.
    assert!(Welcome::decode(&s.welcome).unwrap().fpk_sha256.is_some());
    for bad in [bytes(31), bytes(33), int(1)] {
        let mut m = good.clone();
        *entry(&mut m, 11) = bad;
        assert_invalid(&enc(m));
    }

    // Key 9 is the admin signing key: 32 bytes, optional.
    assert!(w_has_admin(&s.welcome));
    let mut m = good.clone();
    m.retain(|(k, _)| *k != int(9));
    assert!(!Welcome::decode(&enc(m)).unwrap().has_admin_key());
    for bad in [bytes(31), bytes(33), Value::Text("x".into())] {
        let mut m = good.clone();
        *entry(&mut m, 9) = bad;
        assert_invalid(&enc(m));
    }

    // Unknown top-level key 10 is ignored.
    let mut m = good.clone();
    m.push((int(10), Value::Text("later".into())));
    Welcome::decode(&enc(m)).unwrap();

    // Unknown key inside pw_verify.
    let mut m = good.clone();
    let Value::Map(pv) = entry(&mut m, 7) else {
        panic!()
    };
    pv.push((int(5), int(1)));
    assert_invalid(&enc(m));

    // Missing required keys.
    for k in [0, 1, 2, 3, 4, 5, 7, 8] {
        let mut m = good.clone();
        m.retain(|(kk, _)| *kk != int(k));
        assert_invalid(&enc(m));
    }

    // Wrong lengths.
    for (k, len) in [(3, 31), (6, 1215), (1, 15), (4, 17), (5, 31)] {
        let mut m = good.clone();
        *entry(&mut m, k) = bytes(len);
        assert_invalid(&enc(m));
    }
    // Right length, not an X-Wing key: an RPK all of whose bytes are 3 may or may not parse; the
    // length check above is what's pinned. Wrong version:
    let mut m = good.clone();
    *entry(&mut m, 0) = int(2);
    assert_invalid(&enc(m));

    // Zero snapshot id, zero length, bad hash length.
    for (k, v) in [(0, Value::Bytes(vec![0; 16])), (1, int(0)), (2, bytes(31))] {
        let mut m = good.clone();
        let Value::Map(e) = entry(&mut m, 8) else {
            panic!()
        };
        *entry(e, k) = v;
        assert_invalid(&enc(m));
    }

    // Params above the ceiling.
    let mut m = good.clone();
    let Value::Map(pv) = entry(&mut m, 7) else {
        panic!()
    };
    *entry(pv, 1) = int(2 * 1024 * 1024);
    assert_invalid(&enc(m));

    // Argon2 memory above the Desktop class (256 MiB) is refused, even under the ceiling.
    for (m, ok) in [(256 * 1024, true), (256 * 1024 + 1, false)] {
        let mut mm = good.clone();
        let Value::Map(pv) = entry(&mut mm, 7) else {
            panic!()
        };
        *entry(pv, 1) = int(m);
        assert_eq!(Welcome::decode(&enc(mm)).is_ok(), ok, "m_kib {m}");
    }

    // Export length is capped so a transport can trust it before fetching.
    for (len, ok) in [(MAX_EXPORT_LEN, true), (MAX_EXPORT_LEN + 1, false)] {
        let mut mm = good.clone();
        let Value::Map(e) = entry(&mut mm, 8) else {
            panic!()
        };
        *entry(e, 1) = int(i128::from(len));
        assert_eq!(Welcome::decode(&enc(mm)).is_ok(), ok, "len {len}");
    }

    // Only integer top-level keys >= 9 are ignored.
    for k in [int(-1), Value::Text("x".into()), Value::Bytes(vec![1])] {
        let mut mm = good.clone();
        mm.push((k, int(1)));
        assert_invalid(&enc(mm));
    }
    let mut mm = good.clone();
    mm.push((int(1000), int(1)));
    Welcome::decode(&enc(mm)).unwrap();

    // Non-canonical map order: swap the first two top-level entries.
    let mut b = s.welcome.to_vec();
    let (head, rest) = b.split_at_mut(1);
    let _ = head;
    let e0: Vec<u8> = rest[..2].to_vec();
    let e1: Vec<u8> = rest[2..20].to_vec();
    let tail: Vec<u8> = rest[20..].to_vec();
    let mut swapped = vec![b[0]];
    swapped.extend(e1);
    swapped.extend(e0);
    swapped.extend(tail);
    assert_invalid(&swapped);

    // Trailing garbage.
    let mut t = s.welcome.to_vec();
    t.push(0);
    assert_invalid(&t);
}

#[test]
fn debug_never_shows_secrets() {
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    let w = Welcome::decode(&s.welcome).unwrap();
    let mut m = decoded(&s.welcome);
    let Value::Bytes(vk) = entry(&mut m, 3).clone() else {
        panic!()
    };
    let hex: String = vk.iter().map(|b| format!("{b:02x}")).collect();
    let Value::Map(pv) = entry(&mut m, 7).clone() else {
        panic!()
    };
    let Some((_, Value::Bytes(tag))) = pv.iter().find(|(k, _)| *k == int(4)).cloned() else {
        panic!()
    };
    let tag_hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    for out in [format!("{w:?}"), format!("{s:?}"), format!("{w:#?}")] {
        let lower = out.to_lowercase();
        assert!(!lower.contains(&hex));
        assert!(!lower.contains(&tag_hex));
        assert!(!out.contains(&format!("{:?}", vk)));
        assert!(!out.contains(&format!("{:?}", tag)));
        assert!(!out.contains(PW));
    }
}

#[test]
fn read_only_vault_cannot_sponsor() {
    let f = fixture();
    let Fixture { a, a_path, .. } = f;
    drop(a);
    let mut ro = LockedVault::open(&a_path)
        .unwrap()
        .unlock(PW, DeviceKeys::from_secret_bytes(&[9u8; 96]))
        .unwrap();
    assert!(!ro.can_edit());
    let e = ro.sponsor(PW, record(&joiner_keys())).unwrap_err();
    assert!(matches!(e, Error::ReadOnly));
}

#[test]
fn passkey_reaches_a_second_device_and_can_sign_there() {
    use keylet_vault::keylet_passkey::{Caller, CreateRequest};
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    let mut b = join(&f, &s, "b.db").unwrap();
    let mut a = f.a;
    let req = CreateRequest {
        rp_id: "example.com",
        user_handle: &[1],
        user_name: "alice",
        user_display_name: "Alice",
        algorithms: &[],
        client_data_hash: [0; 32],
        user_verified: true,
        user_verification_required: false,
    };
    let (id, reg) = a
        .passkey_register(&Caller::OsVerified, &req, "Example", &[], None)
        .unwrap();
    let ra = a.records_missing_from(b.version_vector());
    b.receive(&ra).unwrap();
    same_items(&a, &b);
    let c = b
        .passkey_candidates(&Caller::OsVerified, "example.com", &[])
        .unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].credential_id, reg.credential_id);
    b.passkey_assert(
        &Caller::OsVerified,
        "example.com",
        &id,
        [1; 32],
        true,
        false,
    )
    .unwrap();
    // Removal travels too.
    a.passkey_remove(&id).unwrap();
    let ra = a.records_missing_from(b.version_vector());
    b.receive(&ra).unwrap();
    assert!(lo(&b, &id).passkey.is_none());
}

/// The suite byte of a Recovery seal (`"TS" ‖ 0x01 ‖ kind ‖ suite`).
fn suites(path: &Path) -> (u8, u8, Option<Vec<u8>>) {
    let m = keylet_store::Store::open(path).unwrap().meta().unwrap();
    (
        m.recovery_wrap.as_deref().unwrap()[4],
        m.admin_rk_wrap.as_deref().unwrap()[4],
        m.fpk,
    )
}

/// ADR 0013 Phase 4b, review S4 (the reviewer's check made permanent): a device paired on the old
/// chain to a vault whose Kit has FPK used to seal its `recovery_wrap` and `admin_rk_wrap` in
/// suite 0x01 for good (sponsor 0x02, joiner 0x01). Now the export carries FPK and the Welcome
/// its hash, and the joiner is suite 0x02 from the start, after sync rounds and a password
/// unlock too, and the vault's Kit still recovers it.
#[test]
fn old_chain_joiner_seals_recovery_in_suite_2_from_the_start() {
    let mut f = fixture();
    populate(&mut f.a);
    let (sa, sk, sponsor_fpk) = suites(&f.a_path);
    assert_eq!((sa, sk), (0x02, 0x02));
    let sponsor_fpk = sponsor_fpk.unwrap();
    let s = sponsor(&mut f, &joiner_keys());
    let w = Welcome::decode(&s.welcome).unwrap();
    use sha2::Digest;
    assert_eq!(
        w.fpk_sha256,
        Some(<[u8; 32]>::from(sha2::Sha256::digest(&sponsor_fpk)))
    );
    let mut b = join(&f, &s, "b.db").unwrap();
    let path = b.path().to_owned();
    assert_eq!(suites(&path), (0x02, 0x02, Some(sponsor_fpk.clone())));

    // Sync rounds both ways, then a password unlock: still suite 0x02.
    let mut a = f.a;
    let (a_id, b_id) = (*a.engine().device_id(), *b.engine().device_id());
    for _ in 0..2 {
        let ra = a.records_missing_from(b.version_vector());
        let rb = b.records_missing_from(a.version_vector());
        b.receive(&ra).unwrap();
        a.receive(&rb).unwrap();
        let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
        a.record_ack(b_id, &vb).unwrap();
        b.record_ack(a_id, &va).unwrap();
    }
    let b = b.lock().unlock(PW, joiner_keys()).unwrap();
    assert_eq!(suites(&path), (0x02, 0x02, Some(sponsor_fpk.clone())));
    // The vault's Kit recovers the joiner, and its seals stay suite 0x02.
    let b = b.lock().recover(&f.kit, "new pw", joiner_keys()).unwrap();
    same_items(&a, &b);
    assert_eq!(suites(&path), (0x02, 0x02, Some(sponsor_fpk)));
}

/// ADR 0013 Phase 4b: the Welcome's `SHA-256(FPK)` and the export's FPK go together. A Welcome
/// that drops the hash, or names another one, fails the join and leaves nothing on disk (so
/// nobody can strip FPK on the way and push the joiner back to suite 0x01).
#[test]
fn a_welcome_whose_fpk_hash_disagrees_with_the_export_fails_the_join() {
    let mut f = fixture();
    let s = sponsor(&mut f, &joiner_keys());
    let good = decoded(&s.welcome);
    let mut missing = good.clone();
    missing.retain(|(k, _)| *k != int(11));
    let mut other = good.clone();
    *entry(&mut other, 11) = bytes(32);
    for (i, m) in [missing, other].into_iter().enumerate() {
        let w = Welcome::decode(&enc(m)).unwrap();
        let path = f.dir.path().join(format!("t{i}.db"));
        let e = Vault::join_with_params(&path, &w, PW, params(), joiner_keys(), &s.export.wire)
            .unwrap_err();
        assert!(matches!(e, Error::InvalidWelcome), "{e:?}");
        assert!(db_files(&path).is_empty());
    }
    join(&f, &s, "ok.db").unwrap();
}

/// A vault whose Kit predates Phase 4 (no FPK) pairs as before: no key 11, no FPK in the export,
/// the joiner seals in suite 0x01 like its sponsor; a key 11 added to that Welcome fails the join.
#[test]
fn a_pre_phase4_kit_pairs_in_suite_1_and_a_forged_fpk_hash_fails() {
    use keylet_crypto::{RecoveryKey, SealedKind, aad_rk_admin, aad_rk_wrap, seal_to};
    let f = fixture();
    let s0 = keylet_store::Store::open(&f.a_path).unwrap();
    let m = s0.meta().unwrap();
    let rk = RecoveryKey::parse(&f.kit).unwrap();
    let open = |k, w: &[u8], aad: &[u8]| rk.open(k, w, aad).unwrap().to_vec();
    let vk_ep = open(
        SealedKind::RecoveryVk,
        m.recovery_wrap.as_deref().unwrap(),
        &aad_rk_wrap(&m.vault_id, &m.device_id),
    );
    let admin = open(
        SealedKind::RecoveryAdmin,
        m.admin_rk_wrap.as_deref().unwrap(),
        &aad_rk_admin(&m.vault_id, &m.device_id),
    );
    let old = RecoveryKey::from_bytes([0x44; 16]);
    let rpk = old.public_key();
    let seal = |k, pt: &[u8], aad: &[u8]| seal_to(k, &rpk, pt, aad).unwrap();
    s0.update_meta(&keylet_store::Meta {
        rpk: Some(rpk.as_bytes().to_vec()),
        fpk: None,
        recovery_wrap: Some(seal(
            SealedKind::RecoveryVk,
            &vk_ep,
            &aad_rk_wrap(&m.vault_id, &m.device_id),
        )),
        admin_rk_wrap: Some(seal(
            SealedKind::RecoveryAdmin,
            &admin,
            &aad_rk_admin(&m.vault_id, &m.device_id),
        )),
        ..m
    })
    .unwrap();
    drop(s0);
    let mut f = Fixture {
        a: f.a.lock().unlock(PW, keys()).unwrap(),
        ..f
    };
    let s = sponsor(&mut f, &joiner_keys());
    let w = Welcome::decode(&s.welcome).unwrap();
    assert!(w.rpk.is_some() && w.fpk_sha256.is_none());
    let mut forged = decoded(&s.welcome);
    forged.push((int(11), bytes(32)));
    let wf = Welcome::decode(&enc(forged)).unwrap();
    let path = f.dir.path().join("forged.db");
    let e = Vault::join_with_params(&path, &wf, PW, params(), joiner_keys(), &s.export.wire)
        .unwrap_err();
    assert!(matches!(e, Error::InvalidWelcome), "{e:?}");
    let b = join(&f, &s, "b.db").unwrap();
    assert_eq!(suites(b.path()), (0x01, 0x01, None));
    // The old Kit recovers the joiner.
    let path = b.path().to_owned();
    drop(b);
    LockedVault::open(&path)
        .unwrap()
        .recover(&old.kit_text(), "x", joiner_keys())
        .unwrap();
}
