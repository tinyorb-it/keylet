//! Every item type and collection through the Bitwarden JSON, CSV and `.keylet` v2 paths,
//! the export report, and the rule that unknown or secret `extra` fields never reach a
//! plain-text file (ADR 0011 §7, review S2 and S7).

use keylet_cbor::Value;
use keylet_import::{
    ExportReport, Format, export_bitwarden_json_bundle, export_csv_bundle, export_keylet,
    export_keylet_bundle, import, import_keylet,
};
use keylet_vault::fields::{id, membership_field};
use keylet_vault::{
    Card, CardExpiry, Collection, ExportBundle, ExportItem, Identity, ItemData, Login, Note,
    SshKey, ssh,
};

const PW: &str = "correct-horse-battery-staple-42";

fn cid(n: u8) -> [u8; 16] {
    [n; 16]
}

fn bundle() -> ExportBundle {
    let mut login = Login::new("Example", "alice", "pw,\"1\"");
    login.urls = vec!["https://example.com".into()];
    login.favorite = true;
    login.created_ms = 1_700_000_000_000;
    login.modified_ms = 1_700_000_005_000;

    let mut note = Note::new("A note", "line one\nline two");
    note.common.created_ms = 1_700_000_000_000;
    note.common.modified_ms = 1_700_000_001_000;

    let mut card = Card::new("Visa");
    card.holder = "A. Lice".into();
    card.brand = "Visa".into();
    card.number = "4111111111111111".into();
    card.expiry = CardExpiry {
        month: Some(7),
        year: Some(2031),
    };
    card.code = "123".into();

    let mut ident = Identity::new("Me");
    ident.name.first = "Alice".into();
    ident.name.last = "Smith".into();
    ident.address.line1 = "1 Main St".into();
    ident.address.city = "Springfield".into();
    ident.email = "alice@example.com".into();
    ident.national_id = "123-45-6789".into();

    let key = SshKey::from_material("deploy", ssh::generate_ed25519("deploy@keylet").unwrap());

    let mut work = Collection::new("Work");
    work.sort_key = "a".into();
    let mut home = Collection::new("Home");
    home.sort_key = "b".into();

    let item = |data: ItemData, collections: Vec<[u8; 16]>| ExportItem {
        id: [0; 16],
        data,
        collections,
    };
    ExportBundle {
        items: vec![
            item(ItemData::Login(login), vec![cid(1), cid(2)]),
            item(ItemData::Note(note), vec![cid(2)]),
            item(ItemData::Card(card), vec![]),
            item(ItemData::Identity(ident), vec![cid(1)]),
            item(ItemData::SshKey(key), vec![cid(1)]),
        ],
        collections: vec![(cid(1), work), (cid(2), home)],
        trashed_items: 3,
        trashed_collections: 1,
    }
}

/// The comparable content of an item (no times: those are set by the vault on import).
fn same_content(a: &ItemData, b: &ItemData) -> bool {
    match (a, b) {
        (ItemData::Login(x), ItemData::Login(y)) => {
            (&x.title, &x.username, &x.password, &x.urls, x.favorite)
                == (&y.title, &y.username, &y.password, &y.urls, y.favorite)
        }
        (ItemData::Note(x), ItemData::Note(y)) => {
            (&x.common.title, &x.common.notes) == (&y.common.title, &y.common.notes)
        }
        (ItemData::Card(x), ItemData::Card(y)) => {
            (&x.holder, &x.brand, &x.number, x.expiry, &x.code)
                == (&y.holder, &y.brand, &y.number, y.expiry, &y.code)
        }
        (ItemData::Identity(x), ItemData::Identity(y)) => {
            x.name.display() == y.name.display()
                && (&x.address.line1, &x.address.city, &x.email, &x.national_id)
                    == (&y.address.line1, &y.address.city, &y.email, &y.national_id)
        }
        (ItemData::SshKey(x), ItemData::SshKey(y)) => {
            (&x.private_key, &x.public_key) == (&y.private_key, &y.public_key)
        }
        _ => false,
    }
}

fn all_items(r: keylet_import::Imported) -> (Vec<ItemData>, Vec<Vec<usize>>, Vec<Collection>) {
    let collections = r.collections.clone();
    let b = r.into_bundle();
    let mut items = Vec::new();
    let mut joins = Vec::new();
    for i in b.items {
        items.push(i.data);
        joins.push(i.collections);
    }
    (items, joins, collections)
}

fn kind_order(d: &ItemData) -> u8 {
    d.kind().type_number() as u8
}

#[test]
fn bitwarden_json_round_trips_every_type_with_folders() {
    let b = bundle();
    let out = export_bitwarden_json_bundle(&b);
    assert_eq!(
        out.report,
        ExportReport {
            logins: 1,
            notes: 1,
            cards: 1,
            identities: 1,
            ssh_keys: 1,
            collections: 2,
            memberships_left_out: 1,
            trashed_left_out: 4,
            ..ExportReport::default()
        }
    );
    let r = import(out.json.as_bytes()).unwrap();
    assert_eq!(r.format, Format::BitwardenJson);
    assert_eq!(r.skipped, keylet_import::Skipped::default());
    let (mut got, joins, colls) = all_items(r);
    let names: Vec<&str> = colls.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Work", "Home"]);
    // The login is in two collections but Bitwarden keeps one folder: the first.
    let mut want = b.items.iter().map(|i| i.data.clone()).collect::<Vec<_>>();
    want.sort_by_key(kind_order);
    got.sort_by_key(kind_order);
    assert_eq!(got.len(), want.len());
    for (g, w) in got.iter().zip(&want) {
        assert!(same_content(g, w), "{:?} differs", g.kind());
    }
    let login_joins = got
        .iter()
        .zip(&joins)
        .find(|(d, _)| matches!(d, ItemData::Login(_)))
        .map(|(_, j)| j.clone())
        .unwrap();
    assert!(login_joins.len() <= 1);
}

#[test]
fn csv_holds_logins_and_notes_and_counts_the_rest() {
    let out = export_csv_bundle(&bundle());
    assert_eq!(
        out.report,
        ExportReport {
            logins: 1,
            notes: 1,
            items_left_out: 3,
            memberships_left_out: 1,
            trashed_left_out: 4,
            ..ExportReport::default()
        }
    );
    let r = import(out.csv.as_bytes()).unwrap();
    assert_eq!(r.format, Format::BitwardenCsv);
    assert_eq!(r.logins.len(), 1);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].notes(), "line one\nline two");
    let names: Vec<&str> = r.collections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Work", "Home"]);
    assert_eq!(r.login_collections, [vec![0]]);
    assert_eq!(r.item_collections, [vec![1]]);
}

#[test]
fn keylet_v2_round_trips_everything_with_all_memberships() {
    let b = bundle();
    let (file, report) = export_keylet_bundle(&b, PW).unwrap();
    assert_eq!(report.items_written(), 5);
    assert_eq!(report.collections, 2);
    assert_eq!(report.memberships_left_out, 0);
    assert_eq!(report.items_left_out, 0);
    assert_eq!(report.trashed_left_out, 4);
    let r = import_keylet(&file, PW).unwrap();
    assert_eq!(r.format, Format::KeyletArchive);
    assert_eq!(r.skipped, keylet_import::Skipped::default());
    let names: Vec<&str> = r.collections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Work", "Home"]);
    // Logins first, then the others in file order.
    assert_eq!(r.login_collections, [vec![0, 1]]);
    assert_eq!(r.item_collections, [vec![1], vec![], vec![0], vec![0]]);
    let mut want: Vec<ItemData> = b.items.iter().map(|i| i.data.clone()).collect();
    let got = r.into_bundle();
    want.sort_by_key(kind_order);
    let mut got: Vec<ItemData> = got.items.into_iter().map(|i| i.data).collect();
    got.sort_by_key(kind_order);
    for (g, w) in got.iter().zip(&want) {
        assert!(same_content(g, w), "{:?} differs", g.kind());
    }
}

#[test]
fn a_v2_reader_reads_v1_archives_and_keeps_memberships_and_unknown_fields() {
    let mut l = Login::new("Old", "u", "p");
    l.extra.push((membership_field(&cid(9)), Value::Bool(true)));
    l.extra
        .push((4_294_967_296 + 5, Value::Text("future".into())));
    let file = export_keylet(&[l], PW).unwrap();
    let r = import_keylet(&file, PW).unwrap();
    assert_eq!(r.logins.len(), 1);
    // A v1 file has no collection list to resolve a membership against: it stays among the
    // item's unknown fields, like the future field, and shows again if its collection exists.
    let extra = &r.logins[0].extra;
    assert!(extra.iter().any(|(k, _)| *k == membership_field(&cid(9))));
    assert!(extra.iter().any(|(k, _)| *k == 4_294_967_296 + 5));
    assert!(r.login_collections[0].is_empty());
}

#[test]
fn plain_text_exports_never_write_extra_fields_and_say_so() {
    // Review S7: a card number under a login's `extra` (a hostile or buggy type change) must
    // not reach Bitwarden JSON or CSV, and the report counts the item.
    let mut l = Login::new("Hijacked", "u", "p");
    l.extra
        .push((id::CARD_NUMBER, Value::Text("4111111111111111".into())));
    l.extra.push((id::CARD_CODE, Value::Text("987".into())));
    l.extra.push((membership_field(&cid(1)), Value::Bool(true)));
    let b = ExportBundle {
        items: vec![ExportItem {
            id: [0; 16],
            data: ItemData::Login(l),
            collections: vec![cid(1)],
        }],
        collections: vec![(cid(1), Collection::new("Work"))],
        ..ExportBundle::default()
    };
    let json = export_bitwarden_json_bundle(&b);
    assert!(!json.json.contains("4111111111111111"));
    assert!(!json.json.contains("987"));
    assert_eq!(json.report.unknown_fields_left_out, 1);
    let csv = export_csv_bundle(&b);
    assert!(!csv.csv.contains("4111111111111111"));
    assert_eq!(csv.report.unknown_fields_left_out, 1);
    // The encrypted archive keeps them: it is the lossless format.
    let (file, report) = export_keylet_bundle(&b, PW).unwrap();
    assert_eq!(report.unknown_fields_left_out, 0);
    let r = import_keylet(&file, PW).unwrap();
    assert!(r.logins[0].extra.iter().any(|(k, _)| *k == id::CARD_NUMBER));
    assert_eq!(r.login_collections, [vec![0]]);
}

#[test]
fn passkeys_are_counted_in_csv() {
    let mut l = Login::new("P", "u", "p");
    let req = keylet_passkey::CreateRequest {
        rp_id: "example.com",
        user_handle: &[1, 2, 3],
        user_name: "u",
        user_display_name: "U",
        algorithms: &[-7],
        client_data_hash: [0; 32],
        user_verified: true,
        user_verification_required: false,
    };
    l.passkey = Some(
        keylet_passkey::create(&keylet_passkey::Caller::OsVerified, &req, 1_700_000_000_000)
            .unwrap()
            .0,
    );
    let b = ExportBundle {
        items: vec![ExportItem {
            id: [0; 16],
            data: ItemData::Login(l),
            collections: vec![],
        }],
        ..ExportBundle::default()
    };
    assert_eq!(export_csv_bundle(&b).report.passkeys_left_out, 1);
    let j = export_bitwarden_json_bundle(&b);
    assert_eq!(j.report.passkeys, 1);
    assert_eq!(j.report.passkeys_left_out, 0);
}
