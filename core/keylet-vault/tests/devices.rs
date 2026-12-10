//! Device metadata and the device list (CRYPTO §6.3, ADR 0003 §11).

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, Kind, MetaKey, aad, random_bytes, seal};
use keylet_sync::DeviceRecord;
use keylet_vault::{
    DeviceKeys, DeviceMeta, DeviceStatus, Error, Login, Sponsored, UnlockedVault, Vault, Welcome,
    device_record_with_meta,
};
use std::path::Path;

const PW: &str = "correct horse battery staple";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn params() -> KdfParams {
    KdfParams::INSECURE_TEST
}

fn meta(name: &str) -> DeviceMeta {
    DeviceMeta {
        name: name.into(),
        platform: "iOS".into(),
        model: "iPhone15,2".into(),
    }
}

fn plain_record(k: &DeviceKeys, m: Vec<u8>) -> DeviceRecord {
    DeviceRecord {
        device_id: random_bytes().unwrap(),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: m,
        ext: Default::default(),
    }
}

fn join(dir: &Path, name: &str, s: &Sponsored, k: DeviceKeys) -> UnlockedVault {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(&dir.join(name), &w, PW, params(), k, &s.export.wire).unwrap()
}

fn id_of(v: &UnlockedVault) -> [u8; 16] {
    *v.engine().device_id()
}

fn create(dir: &Path, m: Option<DeviceMeta>) -> UnlockedVault {
    Vault::create_with_params(&dir.join("a.db"), PW, params(), keys(1), m)
        .unwrap()
        .vault
}

fn push(from: &UnlockedVault, to: &mut UnlockedVault) {
    let recs = from.records_missing_from(to.version_vector());
    to.receive(&recs).unwrap();
}

/// The `meta` bytes this vault's registry holds for `id`.
fn raw_meta(v: &UnlockedVault, id: &[u8; 16]) -> Vec<u8> {
    v.engine()
        .registry()
        .get(id)
        .and_then(|e| e.record.as_ref())
        .map(|r| r.meta.clone())
        .unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Sponsors a joiner with `record`, joins it as device "b.db" and syncs both ways.
fn pair(a: &mut UnlockedVault, dir: &Path, record: DeviceRecord) -> UnlockedVault {
    let s = a.sponsor(PW, record).unwrap();
    let mut b = join(dir, "b.db", &s, keys(2));
    push(a, &mut b);
    push(&b, a);
    b
}

#[test]
fn genesis_meta_round_trips_through_devices() {
    let dir = tempfile::tempdir().unwrap();
    let a = create(dir.path(), Some(meta("Majd's Mac")));
    let l = a.devices();
    assert_eq!(l.len(), 1);
    assert!(l[0].this_device && l[0].trusted && l[0].up_to_date);
    assert_eq!(l[0].status, DeviceStatus::Active);
    assert_eq!(l[0].id, id_of(&a));
    assert_eq!(l[0].meta, Some(meta("Majd's Mac")));
    assert!(!contains(&raw_meta(&a, &l[0].id), b"Majd"));
    // Persisted: survives a lock and unlock.
    let path = a.path().to_owned();
    let a = keylet_vault::LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    assert_eq!(a.devices()[0].meta, Some(meta("Majd's Mac")));
}

#[test]
fn no_meta_means_empty_meta_and_none() {
    let dir = tempfile::tempdir().unwrap();
    let a = create(dir.path(), None);
    assert!(raw_meta(&a, &id_of(&a)).is_empty());
    assert_eq!(a.devices()[0].meta, None);
}

#[test]
fn joiner_meta_is_sealed_by_the_sponsor_and_shows_on_both_devices() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path(), Some(meta("Mac")));
    let jm = meta("Phone Alpha");
    let rec = device_record_with_meta(&keys(2), random_bytes().unwrap(), params(), Some(&jm));
    assert!(contains(&rec.meta, b"Phone Alpha"));
    let mut b = pair(&mut a, dir.path(), rec);
    let (ia, ib) = (id_of(&a), id_of(&b));
    for v in [&a, &b] {
        let raw = raw_meta(v, &ib);
        assert!(raw.starts_with(b"TK"), "an envelope");
        assert!(
            !contains(&raw, b"Phone Alpha"),
            "no plaintext in the record"
        );
        let l = v.devices();
        assert_eq!(l.len(), 2);
        let me = l.iter().find(|d| d.this_device).unwrap();
        assert_eq!(l[0].id, me.id, "this device first");
        let find = |id| l.iter().find(|d| d.id == id).unwrap();
        assert_eq!(find(ib).meta, Some(jm.clone()));
        assert_eq!(find(ia).meta, Some(meta("Mac")));
    }
    // The joiner (whose record the sponsor rewrote) joined and can edit.
    assert!(b.can_edit());
    let id = b.add(Login::new("From B", "me", "pw")).unwrap();
    push(&b, &mut a);
    assert!(a.get(&id).is_ok());
}

#[test]
fn envelope_or_junk_meta_from_a_joiner_ends_up_empty() {
    let forged = seal(
        Kind::DeviceMeta,
        &MetaKey::from_bytes([9; 32]),
        0,
        &meta("Evil").encode(),
        &aad::device_meta(&[0; 16], &[0; 16]),
    )
    .unwrap();
    let big = {
        let mut m = meta("x");
        m.name = "y".repeat(2000);
        // Hand-built, so the encoder's caps don't apply: well past 1 KiB.
        keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), Value::Text(m.name)),
            (Value::Int(1), Value::Text("p".into())),
            (Value::Int(2), Value::Text("m".into())),
        ]))
    };
    let wrong_type = keylet_cbor::encode(&Value::Map(vec![
        (Value::Int(0), Value::Int(1)),
        (Value::Int(1), Value::Text("p".into())),
        (Value::Int(2), Value::Text("m".into())),
    ]));
    for bad in [
        forged,
        b"junk junk junk".to_vec(),
        big,
        wrong_type,
        vec![0xff; 5],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut a = create(dir.path(), None);
        let rec = plain_record(&keys(2), bad);
        let b = pair(&mut a, dir.path(), rec);
        assert!(raw_meta(&a, &id_of(&b)).is_empty());
        assert!(raw_meta(&b, &id_of(&b)).is_empty());
        assert_eq!(a.devices().iter().filter(|d| d.meta.is_some()).count(), 0);
    }
}

#[test]
fn sponsor_normalizes_joiner_meta() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path(), None);
    // Build the plaintext by hand: the encoder would normalize it first.
    let raw = keylet_cbor::encode(&Value::Map(vec![
        (
            Value::Int(0),
            Value::Text(format!("  Bad\u{0}\nName{}  ", "z".repeat(100))),
        ),
        (Value::Int(1), Value::Text(format!("\t{}", "P".repeat(50)))),
        (Value::Int(2), Value::Text("\u{7}  ".into())),
    ]));
    let b = pair(&mut a, dir.path(), plain_record(&keys(2), raw));
    let m = a
        .devices()
        .into_iter()
        .find(|d| d.id == id_of(&b))
        .unwrap()
        .meta
        .unwrap();
    assert!(m.name.starts_with("BadName"), "{:?}", m.name);
    assert!(!m.name.chars().any(char::is_control));
    assert_eq!(m.name.chars().count(), 64);
    assert_eq!(m.platform, "P".repeat(32));
    assert_eq!(m.model, "");
    // Caps are by chars, not bytes.
    let multi = DeviceMeta {
        name: "é".repeat(80),
        platform: "日".repeat(40),
        model: "ñ".into(),
    }
    .normalized();
    assert_eq!(multi.name.chars().count(), 64);
    assert_eq!(multi.platform.chars().count(), 32);
}

#[test]
fn up_to_date_follows_the_peers_ack() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path(), None);
    let rec = plain_record(&keys(2), vec![]);
    let s = a.sponsor(PW, rec).unwrap();
    let mut b = join(dir.path(), "b.db", &s, keys(2));
    let ib = id_of(&b);
    // The sponsor records the joiner's export vv, so B is current for now.
    assert!(a.devices().iter().find(|d| d.id == ib).unwrap().up_to_date);
    a.add(Login::new("New", "me", "pw")).unwrap();
    let row = |a: &UnlockedVault| a.devices().into_iter().find(|d| d.id == ib).unwrap();
    assert!(!row(&a).up_to_date, "B hasn't acked A's new write");
    push(&a, &mut b);
    a.record_ack(ib, &b.version_vector().clone()).unwrap();
    assert!(row(&a).up_to_date);
    assert!(a.devices()[0].up_to_date, "this device always is");
}

#[test]
fn removal_shows_status_advances_the_epoch_and_keeps_old_meta_readable() {
    for lost in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut a = create(dir.path(), Some(meta("Mac")));
        let jm = meta("Old Phone");
        let rec = device_record_with_meta(&keys(2), random_bytes().unwrap(), params(), Some(&jm));
        let b = pair(&mut a, dir.path(), rec);
        let ib = id_of(&b);
        let e0 = a.engine().epoch();
        a.remove_device(PW, ib, lost).unwrap();
        assert!(a.engine().epoch() > e0);
        let l = a.devices();
        let row = l.iter().find(|d| d.id == ib).unwrap();
        assert_eq!(
            row.status,
            if lost {
                DeviceStatus::Lost
            } else {
                DeviceStatus::Removed
            }
        );
        assert_eq!(row.meta, Some(jm), "sealed under an older epoch's key");
        assert!(l[0].this_device);
        assert_eq!(l[1].id, ib, "removed devices come after");
        // New meta sealed after the rotation uses the new epoch and still opens.
        let rec = device_record_with_meta(
            &keys(3),
            random_bytes().unwrap(),
            params(),
            Some(&meta("Newer")),
        );
        let s = a.sponsor(PW, rec).unwrap();
        let _c = join(dir.path(), "c.db", &s, keys(3));
        assert!(a.devices().iter().any(|d| d.meta == Some(meta("Newer"))));
    }
}

#[test]
fn removing_oneself_or_an_unknown_device_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path(), None);
    let me = id_of(&a);
    assert!(matches!(
        a.remove_device(PW, me, false),
        Err(Error::SelfRemoval)
    ));
    let e = a.remove_device(PW, [9; 16], false).unwrap_err();
    assert!(
        matches!(e, Error::Sync(keylet_sync::Error::UnknownDevice)),
        "{e:?}"
    );
    assert_eq!(a.devices().len(), 1);
}

#[test]
fn list_order_this_first_then_active_by_name_unnamed_last_then_removed() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = create(dir.path(), Some(meta("Zed Mac")));
    let mut ids = vec![];
    for (i, name) in [
        (2u8, Some("Beta")),
        (3, None),
        (4, Some("Alpha")),
        (5, Some("Gone")),
    ] {
        let m = name.map(meta);
        let rec = device_record_with_meta(&keys(i), random_bytes().unwrap(), params(), m.as_ref());
        let s = a.sponsor(PW, rec).unwrap();
        let b = join(dir.path(), &format!("d{i}.db"), &s, keys(i));
        ids.push(id_of(&b));
    }
    a.remove_device(PW, ids[3], false).unwrap();
    let names: Vec<Option<String>> = a
        .devices()
        .into_iter()
        .map(|d| d.meta.map(|m| m.name))
        .collect();
    let n = |s: &str| Some(s.to_owned());
    assert_eq!(
        names,
        vec![n("Zed Mac"), n("Alpha"), n("Beta"), None, n("Gone")]
    );
}
