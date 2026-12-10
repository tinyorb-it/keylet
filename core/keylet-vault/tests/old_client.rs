//! A client from before ADR 0011 (its field mapping is kept verbatim in `legacy/fields_v1.rs`)
//! meets what this version writes: the new item types stay invisible to it, a login that
//! carries collection memberships round-trips through its codec byte for byte, its edits never
//! touch a membership, and everything survives the stores and the wire unchanged (ADR 0011 §7).

#[path = "legacy/fields_v1.rs"]
mod legacy;

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_sync::DeviceRecord;
use keylet_vault::fields::{is_membership_field, membership_field};
use keylet_vault::{
    Card, Collection, DeviceKeys, Identity, ImportBundle, ImportItem, ItemData, LockedVault, Login,
    Note, SshKey, UnlockedVault, Vault, Welcome, ssh,
};

const PW: &str = "correct horse battery staple";

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

struct World {
    _dir: tempfile::TempDir,
    a: UnlockedVault,
    login: [u8; 16],
    others: Vec<[u8; 16]>,
    coll: [u8; 16],
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Vault::create_with_params(
        &dir.path().join("a.db"),
        PW,
        KdfParams::INSECURE_TEST,
        keys(1),
        None,
    )
    .unwrap()
    .vault;
    let mut l = Login::new("Site", "me", "pw0");
    l.urls = vec!["https://example.com".into()];
    // A field a future version will know: an old client must keep it too.
    l.extra
        .push((4_294_967_296 + 7, Value::Text("future".into())));
    let login = a.add(l).unwrap();
    let coll = a.create_collection(Collection::new("Work")).unwrap();
    a.add_to_collection(&[login], &coll).unwrap();
    let mut card = Card::new("Visa");
    card.number = "4111 1111 1111 1111".into();
    let mut ident = Identity::new("Me");
    ident.email = "me@example.com".into();
    let key = SshKey::from_material("k", ssh::generate_ed25519("k").unwrap());
    let others = vec![
        a.add_item(ItemData::Note(Note::new("n", "body"))).unwrap(),
        a.add_item(ItemData::Card(card)).unwrap(),
        a.add_item(ItemData::Identity(ident)).unwrap(),
        a.add_item(ItemData::SshKey(key)).unwrap(),
        coll,
    ];
    World {
        _dir: dir,
        a,
        login,
        others,
        coll,
    }
}

fn enc(v: &Value) -> Vec<u8> {
    keylet_cbor::encode(v)
}

#[test]
fn new_types_and_collections_are_invisible_to_the_old_codec() {
    let w = world();
    for id in &w.others {
        let st = w.a.engine().item(id).unwrap();
        assert!(legacy::login_of(st).is_none());
    }
    assert!(legacy::login_of(w.a.engine().item(&w.login).unwrap()).is_some());
}

#[test]
fn a_login_with_memberships_round_trips_through_the_old_codec_byte_for_byte() {
    let w = world();
    let st = w.a.engine().item(&w.login).unwrap();
    let old = legacy::login_of(st).unwrap();
    // The membership and the future field sit in `extra`.
    let m = membership_field(&w.coll);
    assert!(
        old.extra
            .iter()
            .any(|(k, v)| *k == m && *v == Value::Bool(true))
    );
    assert!(old.extra.iter().any(|(k, _)| *k == 4_294_967_296 + 7));
    // Re-encoding it writes every field with the bytes the engine holds.
    let rewritten = legacy::writes_for_new(&old);
    for (k, r) in st.fields() {
        let held = r.winner().unwrap().value.get();
        if *held == Value::Null {
            continue;
        }
        let again = rewritten.iter().find(|(f, _)| *f == k);
        // Field 4 (modified) and 3 (created) are stamped by the writer; the rest must match.
        let (_, v) = again.unwrap_or_else(|| panic!("field {k} lost by the old codec"));
        assert_eq!(enc(v), enc(held), "field {k}");
    }
}

#[test]
fn an_old_client_edit_writes_only_what_it_changed() {
    let w = world();
    let st = w.a.engine().item(&w.login).unwrap();
    let old = legacy::login_of(st).unwrap();
    let mut new = old.clone();
    new.password = "pw1".into();
    let writes = legacy::diff(&old, &new);
    let fields: Vec<u64> = writes.iter().map(|(k, _)| *k).collect();
    assert_eq!(fields, [legacy::id::PASSWORD]);
    assert!(writes.iter().all(|(k, _)| !is_membership_field(*k)));
}

#[test]
fn memberships_survive_an_edit_made_from_the_old_view_and_a_v1_archive_import() {
    let mut w = world();
    // The edit as an old client's UI would hand it back to a new core.
    let mut old = legacy::login_of(w.a.engine().item(&w.login).unwrap()).unwrap();
    old.password = "pw1".into();
    w.a.update(&w.login, old.clone()).unwrap();
    assert_eq!(w.a.collections_of(&w.login), [w.coll]);

    // A v1 archive carries the login with its memberships among the unknown fields; importing
    // it into the vault whose collection that is shows the membership again.
    old.title = "Site (restored)".into();
    let out =
        w.a.import_bundle(ImportBundle {
            collections: vec![],
            items: vec![ImportItem {
                data: ItemData::Login(old),
                collections: vec![],
            }],
        })
        .unwrap();
    assert_eq!(out.added, 1);
    let restored =
        w.a.list()
            .into_iter()
            .find(|s| s.title == "Site (restored)")
            .unwrap();
    assert_eq!(restored.collections, [w.coll]);
}

#[test]
fn everything_new_survives_storage_and_the_wire_unchanged() {
    let mut w = world();
    let before = w.a.engine().state_bytes();
    // Lock and unlock: the stored form reads back identically.
    let path = w.a.path().to_owned();
    let a = w.a.lock();
    drop(a);
    let a = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    assert_eq!(a.engine().state_bytes(), before);
    w.a = a;
    // A second device (with the old codec in mind: it only merges, stores and forwards) ends in
    // the same state.
    let k = keys(2);
    let rec = DeviceRecord {
        device_id: random_bytes().unwrap(),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    };
    let s = w.a.sponsor(PW, rec).unwrap();
    let welcome = Welcome::decode(&s.welcome).unwrap();
    let mut b = Vault::join_with_params(
        &w._dir.path().join("b.db"),
        &welcome,
        PW,
        KdfParams::INSECURE_TEST,
        k,
        &s.export.wire,
    )
    .unwrap();
    let recs = w.a.records_missing_from(b.version_vector());
    b.receive(&recs).unwrap();
    for id in w.others.iter().chain([&w.login]) {
        let (x, y) = (w.a.engine().item(id).unwrap(), b.engine().item(id).unwrap());
        for (f, r) in x.fields() {
            let (wa, wb) = (r.winner().unwrap(), y.field(f).unwrap().winner().unwrap());
            assert_eq!(enc(wa.value.get()), enc(wb.value.get()), "field {f}");
        }
    }
    // The new device shows them all.
    assert_eq!(b.collections_of(&w.login), [w.coll]);
}
