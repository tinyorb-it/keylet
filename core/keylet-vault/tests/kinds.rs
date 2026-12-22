//! Item kinds, collections and membership on the vault (ADR 0011).

use keylet_cbor::Value;
use keylet_crypto::KdfParams;
use keylet_vault::fields::{self, id, is_secret, membership_field};
use keylet_vault::{
    Card, Collection, DeviceKeys, Error, Identity, ItemData, ItemKind, Login, Note, SshKey,
    UnlockedVault, Vault, ssh,
};

const PW: &str = "correct horse battery staple";

fn new_vault() -> (tempfile::TempDir, UnlockedVault) {
    let dir = tempfile::tempdir().unwrap();
    let keys = DeviceKeys::from_secret_bytes(&[7u8; 96]);
    let v = Vault::create_with_params(
        &dir.path().join("v.db"),
        PW,
        KdfParams::INSECURE_TEST,
        keys,
        None,
    )
    .unwrap()
    .vault;
    (dir, v)
}

fn card() -> Card {
    let mut c = Card::new("Travel card");
    c.holder = "A. Person".into();
    c.number = "4242 4242 4242 4242".into();
    c.code = "123".into();
    c.expiry.month = Some(9);
    c.expiry.year = Some(2031);
    c
}

#[test]
fn every_kind_roundtrips_and_the_kind_never_changes() {
    let (_d, mut v) = new_vault();
    let note = v
        .add_item(ItemData::Note(Note::new(
            "Wifi",
            "router: hunter2\nsecond line",
        )))
        .unwrap();
    let cid = v.add_item(ItemData::Card(card())).unwrap();
    let mut ident = Identity::new("Me");
    ident.name.first = "Ada".into();
    ident.name.last = "Lovelace".into();
    ident.address.city = "London".into();
    ident.email = "ada@example.com".into();
    ident.national_id = "123-45-6789".into();
    let iid = v.add_item(ItemData::Identity(ident)).unwrap();
    let key = SshKey::from_material("Laptop", ssh::generate_ed25519("ada@laptop").unwrap());
    let kid = v.add_item(ItemData::SshKey(key)).unwrap();

    let kinds: Vec<_> = v.list().iter().map(|s| s.kind).collect();
    assert_eq!(kinds.len(), 4);
    for k in [
        ItemKind::Note,
        ItemKind::Card,
        ItemKind::Identity,
        ItemKind::SshKey,
    ] {
        assert!(kinds.contains(&k));
    }
    // Normalised on write; brand derived for the summary.
    assert_eq!(
        v.get(&cid).unwrap().data.as_card().unwrap().number,
        "4242424242424242"
    );
    let s = v.list().into_iter().find(|s| s.id == cid).unwrap();
    assert_eq!(s.subtitle, "Visa •••• 4242");
    let s = v.list().into_iter().find(|s| s.id == iid).unwrap();
    assert_eq!(s.subtitle, "Ada Lovelace");
    let s = v.list().into_iter().find(|s| s.id == kid).unwrap();
    assert!(s.subtitle.starts_with("ED25519 · SHA256:"));
    assert!(!s.subtitle.contains("PRIVATE"));
    let s = v.list().into_iter().find(|s| s.id == note).unwrap();
    assert_eq!(s.subtitle, "router: hunter2");

    // Edit a card: only changed fields are written, the rest survives.
    let mut c = v.get(&cid).unwrap().data.as_card().unwrap().clone();
    c.holder = "B. Person".into();
    c.code = String::new();
    v.update_item(&cid, ItemData::Card(c)).unwrap();
    let c = v.get(&cid).unwrap().data.as_card().unwrap().clone();
    assert_eq!((c.holder.as_str(), c.code.as_str()), ("B. Person", ""));
    assert_eq!(c.expiry.year, Some(2031));
    assert!(c.common.modified_ms >= c.common.created_ms);

    // The kind cannot change.
    assert!(matches!(
        v.update_item(&cid, ItemData::Note(Note::new("x", "y"))),
        Err(Error::WrongKind)
    ));
    assert!(matches!(
        v.update(&cid, Login::new("x", "y", "z")),
        Err(Error::WrongKind)
    ));

    // Trash, restore, purge work for every kind.
    for id in [note, cid, iid, kid] {
        v.trash(&id).unwrap();
        assert!(v.list().iter().find(|s| s.id == id).unwrap().trashed);
        v.restore(&id).unwrap();
        assert!(!v.list().iter().find(|s| s.id == id).unwrap().trashed);
    }
    v.trash(&note).unwrap();
    v.delete_forever(&note, PW).unwrap();
    assert!(v.get(&note).is_err());
}

#[test]
fn kinds_survive_lock_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.db");
    let keys = || DeviceKeys::from_secret_bytes(&[7u8; 96]);
    let mut v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(), None)
        .unwrap()
        .vault;
    let cid = v.add_item(ItemData::Card(card())).unwrap();
    let kid = v
        .add_item(ItemData::SshKey(SshKey::from_material(
            "k",
            ssh::generate_ed25519("c").unwrap(),
        )))
        .unwrap();
    let before = v.get(&kid).unwrap().clone();
    let locked = v.lock();
    let v = locked.unlock(PW, keys()).unwrap();
    assert_eq!(v.get(&kid).unwrap(), &before);
    assert_eq!(
        v.get(&cid).unwrap().data.as_card().unwrap().number,
        "4242424242424242"
    );
}

#[test]
fn api_limits() {
    let (_d, mut v) = new_vault();
    let big = "x".repeat(64 * 1024 + 1);
    assert!(matches!(
        v.add_item(ItemData::Note(Note::new("n", &big))),
        Err(Error::InvalidItem(_))
    ));
    assert!(
        v.add_item(ItemData::Note(Note::new("n", &big[1..])))
            .is_ok()
    );
    let mut c = Card::new("c");
    c.holder = "h".repeat(1025);
    assert!(matches!(
        v.add_item(ItemData::Card(c)),
        Err(Error::InvalidItem(_))
    ));
    let mut c = Card::new("c");
    c.number = "12ab".into();
    assert!(matches!(
        v.add_item(ItemData::Card(c)),
        Err(Error::InvalidItem(_))
    ));
    // SSH: a mismatching public key is refused, an empty one derived.
    let a = ssh::generate_ed25519("a").unwrap();
    let b = ssh::generate_ed25519("b").unwrap();
    let mut k = SshKey::from_material("k", a);
    k.public_key = b.public_key().to_owned();
    assert!(matches!(
        v.add_item(ItemData::SshKey(k.clone())),
        Err(Error::InvalidItem(_))
    ));
    k.public_key = String::new();
    let id = v.add_item(ItemData::SshKey(k)).unwrap();
    assert!(
        !v.get(&id)
            .unwrap()
            .data
            .as_ssh_key()
            .unwrap()
            .public_key
            .is_empty()
    );
    // Not a key at all.
    let mut bad = SshKey::from_material("k", ssh::generate_ed25519("a").unwrap());
    bad.private_key = "junk".into();
    assert!(v.add_item(ItemData::SshKey(bad)).is_err());
    // Collections: names 1..=64 chars.
    assert!(v.create_collection(Collection::new("")).is_err());
    assert!(
        v.create_collection(Collection::new(&"n".repeat(65)))
            .is_err()
    );
}

#[test]
fn search_covers_note_bodies_and_display_fields_but_never_secrets() {
    let (_d, mut v) = new_vault();
    v.add_item(ItemData::Note(Note::new(
        "Misc",
        "the quick brown fox keeps the zebracrossing code here",
    )))
    .unwrap();
    let mut ident = Identity::new("Work me");
    ident.name.first = "Grace".into();
    ident.email = "grace@navy.example".into();
    ident.company = "Compiler Co".into();
    ident.national_id = "999-99-9999".into();
    v.add_item(ItemData::Identity(ident)).unwrap();
    let mut c = card();
    c.holder = "Zed Holder".into();
    v.add_item(ItemData::Card(c)).unwrap();
    v.add_item(ItemData::SshKey(SshKey::from_material(
        "Build box",
        ssh::generate_ed25519("deploy@ci").unwrap(),
    )))
    .unwrap();

    let hit = v.search("zebracross");
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].title, "Misc");
    assert!(
        hit[0].subtitle.contains("zebracrossing"),
        "{}",
        hit[0].subtitle
    );
    assert_eq!(v.search("navy").len(), 1);
    assert_eq!(v.search("compiler").len(), 1);
    assert_eq!(v.search("zed holder").len(), 1);
    assert_eq!(v.search("visa").len(), 1);
    assert_eq!(v.search("deploy@ci").len(), 1);
    // Secret fields are never indexed: card number, code, national id, private key.
    for q in ["4242", "999-99", "BEGIN OPENSSH", "123"] {
        assert!(v.search(q).is_empty(), "{q} matched a secret field");
    }
    // A summary never carries a secret either.
    for s in v.list() {
        for secret in ["4242424242424242", "999-99-9999", "PRIVATE KEY", "123"] {
            assert!(!format!("{s:?}{}", s.subtitle).contains(secret) || secret == "123");
        }
    }
}

#[test]
fn collections_and_membership() {
    let (_d, mut v) = new_vault();
    let a = v.add(Login::new("A", "u", "p")).unwrap();
    let b = v.add_item(ItemData::Note(Note::new("B", "body"))).unwrap();
    let c = v.add_item(ItemData::Card(card())).unwrap();
    let work = v.create_collection(Collection::new("Work")).unwrap();
    let home = v.create_collection(Collection::new("Home")).unwrap();
    assert!(v.collection(&work).unwrap().sort_key < v.collection(&home).unwrap().sort_key);

    // Bulk add, then a second collection for one item.
    assert_eq!(v.add_to_collection(&[a, b, c], &work).unwrap(), 3);
    assert_eq!(v.add_to_collection(&[a], &home).unwrap(), 1);
    // Nothing to do writes nothing.
    assert_eq!(v.add_to_collection(&[a, b], &work).unwrap(), 0);
    let infos = v.collections();
    assert_eq!(infos.iter().find(|i| i.id == work).unwrap().item_count, 3);
    assert_eq!(v.collections_of(&a), vec![work, home]);
    assert_eq!(
        v.list().iter().find(|s| s.id == a).unwrap().collections,
        vec![work, home]
    );
    assert_eq!(v.items_in_collection(&home).unwrap().len(), 1);

    // Move is one op per item.
    v.move_to_collection(&[a], &work, &home).unwrap();
    assert_eq!(v.collections_of(&a), vec![home]);
    v.remove_from_collection(&[b], &work).unwrap();
    assert_eq!(v.items_in_collection(&work).unwrap().len(), 1);

    // Trashing a collection hides the grouping, items are untouched; restore brings it back.
    v.trash_collection(&home).unwrap();
    assert!(v.collections_of(&a).is_empty());
    assert!(v.items_in_collection(&home).unwrap().is_empty());
    assert!(!v.list().iter().find(|s| s.id == a).unwrap().trashed);
    assert!(matches!(
        v.add_to_collection(&[b], &home),
        Err(Error::NotFound)
    ));
    v.restore_collection(&home).unwrap();
    assert_eq!(v.collections_of(&a), vec![home]);

    // Trashing an item keeps its memberships.
    v.trash(&a).unwrap();
    assert_eq!(v.collections_of(&a), vec![home]);

    // Unknown ids and both-lists are refused before anything is written.
    assert!(matches!(
        v.set_memberships(&[a], &[[9; 16]], &[]),
        Err(Error::NotFound)
    ));
    assert!(v.set_memberships(&[a], &[work], &[work]).is_err());
}

#[test]
fn purged_collection_orphans_are_ignored_and_swept_on_the_next_edit() {
    let (_d, mut v) = new_vault();
    let a = v.add(Login::new("A", "u", "p")).unwrap();
    let col = v.create_collection(Collection::new("Gone")).unwrap();
    v.add_to_collection(&[a], &col).unwrap();
    let f = membership_field(&col);
    v.delete_collection_forever(&col).unwrap();
    // Ignored on read, but still stored until the item is written.
    assert!(v.collections_of(&a).is_empty());
    assert_eq!(
        v.engine().item(&a).unwrap().value(f),
        Some(&Value::Bool(true))
    );
    let mut l = v.get(&a).unwrap().as_login().unwrap().clone();
    l.notes = "edited".into();
    v.update(&a, l).unwrap();
    assert_eq!(v.engine().item(&a).unwrap().value(f), Some(&Value::Null));
    // A membership naming a collection never seen is kept, even through edits.
    let stranger = [0xAB; 16];
    let sf = membership_field(&stranger);
    let cid = v.add_item(ItemData::Note(Note::new("n", "b"))).unwrap();
    let mut n = v.get(&cid).unwrap().data.as_note().unwrap().clone();
    n.common.extra.push((sf, Value::Bool(true)));
    // An item edit never writes a membership register, even from a stale `extra`.
    v.update_item(&cid, ItemData::Note(n)).unwrap();
    assert!(v.engine().item(&cid).unwrap().value(sf).is_none());
}

#[test]
fn a_stale_extra_cannot_undo_a_membership_change() {
    let (_d, mut v) = new_vault();
    let a = v.add(Login::new("A", "u", "p")).unwrap();
    let col = v.create_collection(Collection::new("C")).unwrap();
    v.add_to_collection(&[a], &col).unwrap();
    let stale = v.get(&a).unwrap().as_login().unwrap().clone();
    assert!(
        stale
            .extra
            .iter()
            .any(|(k, _)| fields::is_membership_field(*k))
    );
    v.remove_from_collection(&[a], &col).unwrap();
    let mut l = stale;
    l.notes = "x".into();
    v.update(&a, l).unwrap();
    assert!(v.collections_of(&a).is_empty());
}

#[test]
fn limits_on_collections_and_memberships() {
    let (_d, mut v) = new_vault();
    let a = v.add(Login::new("A", "u", "p")).unwrap();
    let mut ids = Vec::new();
    for i in 0..100 {
        ids.push(
            v.create_collection(Collection::new(&format!("c{i}")))
                .unwrap(),
        );
    }
    for c in &ids {
        v.add_to_collection(&[a], c).unwrap();
    }
    let extra = v.create_collection(Collection::new("one more")).unwrap();
    assert!(matches!(
        v.add_to_collection(&[a], &extra),
        Err(Error::TooManyMemberships)
    ));
    assert_eq!(v.collections_of(&a).len(), 100);
    // 500 collections per vault.
    for i in 101..500 {
        v.create_collection(Collection::new(&format!("c{i}")))
            .unwrap();
    }
    assert!(matches!(
        v.create_collection(Collection::new("501st")),
        Err(Error::TooManyCollections)
    ));
}

#[test]
fn secret_ids_and_custom_field_range() {
    for f in [18, 21, 22, 26, 28, 38, 39, 40, 48] {
        assert!(is_secret(f), "{f}");
    }
    for f in [
        0,
        1,
        16,
        20,
        24,
        25,
        27,
        32,
        33,
        34,
        64,
        65,
        66,
        1 << 40,
        u64::MAX,
    ] {
        assert!(!is_secret(f), "{f}");
    }
    for _ in 0..200 {
        let f = fields::random_custom_field_id().unwrap();
        assert!((1u64 << 32..1u64 << 63).contains(&f));
    }
    let c = [0xFF; 16];
    assert_eq!(membership_field(&c), u64::MAX);
    assert_eq!(membership_field(&[0; 16]), 1 << 63);
    assert!(fields::is_membership_field(membership_field(&[7; 16])));
    assert_eq!(id::CARD_NUMBER, 26);
}

#[test]
fn secret_extras_are_filtered_from_what_may_be_shown() {
    // A card number under a wrong type lands in a login's `extra` (review S7).
    let extra = vec![
        (id::CARD_NUMBER, Value::Text("4242424242424242".into())),
        (id::SSH_KEY, Value::Text("k".into())),
        (membership_field(&[1; 16]), Value::Bool(true)),
        (45, Value::Text("harmless".into())),
    ];
    let shown: Vec<u64> = fields::visible_extra(&extra).map(|(k, _)| *k).collect();
    assert_eq!(shown, vec![45]);
}
