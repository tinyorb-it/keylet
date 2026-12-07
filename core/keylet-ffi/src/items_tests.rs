//! The new item kinds, collections, SSH keys, typed import and export, and the worst-case item,
//! through the FFI surface only.

use crate::*;

const PW: &str = "correct horse";

fn keys() -> Vec<u8> {
    vec![7u8; 96]
}

fn new_vault() -> (tempfile::TempDir, String, Arc<KeyletVault>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
    let v = KeyletVault::create(
        path.clone(),
        PW.into(),
        KdfClass::Constrained,
        keys(),
        new_vault_id().unwrap(),
        None,
    )
    .unwrap();
    (dir, path, v)
}

fn card(title: &str) -> CardInput {
    CardInput {
        title: title.into(),
        holder: "A. Lice".into(),
        brand: String::new(),
        number: "4111 1111-1111 1111".into(),
        expiry_month: Some(7),
        expiry_year: Some(2031),
        code: "123".into(),
        notes: "n".into(),
        favorite: false,
    }
}

fn identity(title: &str) -> IdentityInput {
    IdentityInput {
        title: title.into(),
        name_title: "Dr".into(),
        first_name: "Alice".into(),
        middle_name: String::new(),
        last_name: "Smith".into(),
        address1: "1 Main St".into(),
        address2: String::new(),
        address3: String::new(),
        city: "Springfield".into(),
        region: "IL".into(),
        postal_code: "62701".into(),
        country: "US".into(),
        email: "alice@example.com".into(),
        phone: String::new(),
        company: String::new(),
        username: String::new(),
        national_id: "123-45-6789".into(),
        passport: String::new(),
        license: String::new(),
        notes: String::new(),
        favorite: false,
    }
}

fn login(title: &str) -> LoginInput {
    LoginInput {
        title: title.into(),
        username: "me".into(),
        password: "pw-pw-pw-pw".into(),
        urls: vec!["https://example.com".into()],
        notes: String::new(),
        totp: None,
        favorite: false,
    }
}

#[test]
fn every_kind_adds_reads_updates_and_keeps_its_kind() {
    let (_d, _p, v) = new_vault();
    let note = v
        .add_note(NoteInput {
            title: "N".into(),
            body: "line one\nline two".into(),
            favorite: true,
        })
        .unwrap();
    let c = v.add_card(card("Visa")).unwrap();
    let i = v.add_identity(identity("Me")).unwrap();
    let k = v.ssh_key_generate("deploy".into(), None).unwrap();
    let l = v.add(login("Site")).unwrap();

    assert_eq!(v.item_kind(note.clone()).unwrap(), ItemKind::Note);
    assert_eq!(v.item_kind(c.clone()).unwrap(), ItemKind::Card);
    assert_eq!(v.item_kind(i.clone()).unwrap(), ItemKind::Identity);
    assert_eq!(v.item_kind(k.clone()).unwrap(), ItemKind::SshKey);
    assert_eq!(v.item_kind(l.clone()).unwrap(), ItemKind::Login);

    let n = v.get_note(note.clone()).unwrap();
    assert_eq!((n.body.as_str(), n.favorite), ("line one\nline two", true));
    let cr = v.get_card(c.clone()).unwrap();
    assert_eq!(cr.number, "4111111111111111");
    assert_eq!(
        (cr.last_four.as_str(), cr.brand_shown.as_str()),
        ("1111", "Visa")
    );
    assert_eq!((cr.expiry_month, cr.expiry_year), (Some(7), Some(2031)));
    let ir = v.get_identity(i.clone()).unwrap();
    assert_eq!(
        (ir.first_name.as_str(), ir.national_id.as_str()),
        ("Alice", "123-45-6789")
    );

    // Every call is for its own kind.
    assert!(matches!(
        v.get_card(note.clone()),
        Err(KeyletError::WrongItemKind)
    ));
    assert!(matches!(
        v.get_note(c.clone()),
        Err(KeyletError::WrongItemKind)
    ));
    assert!(matches!(
        v.get(note.clone()),
        Err(KeyletError::WrongItemKind)
    ));
    assert!(matches!(
        v.update(c.clone(), login("x")),
        Err(KeyletError::WrongItemKind)
    ));
    assert!(matches!(
        v.update_note(
            c.clone(),
            NoteInput {
                title: String::new(),
                body: String::new(),
                favorite: false
            }
        ),
        Err(KeyletError::WrongItemKind)
    ));
    assert_eq!(v.totp(note.clone(), 0).unwrap(), None);

    // Updates keep the kind and the times.
    let mut ci = card("Visa 2");
    ci.expiry_month = Some(8);
    v.update_card(c.clone(), ci).unwrap();
    assert_eq!(v.get_card(c.clone()).unwrap().expiry_month, Some(8));
    assert_eq!(v.item_kind(c.clone()).unwrap(), ItemKind::Card);

    // Limits are InvalidItem with a fixed message.
    let mut bad = card("bad");
    bad.number = "12ab".into();
    assert!(matches!(
        v.add_card(bad),
        Err(KeyletError::InvalidItem { .. })
    ));
    let big = NoteInput {
        title: "big".into(),
        body: "x".repeat(64 * 1024 + 1),
        favorite: false,
    };
    assert!(matches!(
        v.add_note(big),
        Err(KeyletError::InvalidItem { .. })
    ));

    // Summaries carry kind and subtitle, never a secret.
    let list = v.list().unwrap();
    assert_eq!(list.len(), 5);
    let s = list.iter().find(|s| s.id == c).unwrap();
    assert_eq!(s.kind, ItemKind::Card);
    assert!(s.subtitle.contains("1111") && !s.subtitle.contains("4111"));
    let s = list.iter().find(|s| s.id == k).unwrap();
    assert!(s.subtitle.starts_with("ED25519"));
    // Search finds a note body but never a card number.
    assert_eq!(v.search("line two".into()).unwrap().len(), 1);
    assert!(v.search("4111111111111111".into()).unwrap().is_empty());
    assert!(v.search("123-45-6789".into()).unwrap().is_empty());

    // Trash, restore and purge work for every kind.
    v.trash(note.clone()).unwrap();
    assert!(v.get_note(note.clone()).unwrap().trashed_ms.is_some());
    v.restore(note.clone()).unwrap();
    v.delete_forever(note.clone(), PW.into()).unwrap();
    assert!(matches!(v.get_note(note), Err(KeyletError::NotFound)));
}

#[test]
fn ssh_keys_generate_import_and_reveal_only_after_a_fresh_check() {
    let (_d, _p, v) = new_vault();
    let id = v
        .ssh_key_generate("deploy".into(), Some("me@laptop".into()))
        .unwrap();
    let r = v.get_ssh_key(id.clone()).unwrap();
    assert_eq!(r.key_type, "ED25519");
    assert!(r.public_key.starts_with("ssh-ed25519 ") && r.public_key.ends_with("me@laptop"));
    assert!(r.fingerprint.starts_with("SHA256:"));
    assert_eq!(r.comment, "me@laptop");
    // The record has no private half; the list has none either.
    assert!(!format!("{r:?}").contains("PRIVATE"));
    assert!(matches!(
        v.ssh_key_private(id.clone(), "wrong".into()),
        Err(KeyletError::WrongPassword)
    ));
    let pem = v.ssh_key_private(id.clone(), PW.into()).unwrap();
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert_eq!(v.ssh_key_private_after_local_auth(id.clone()).unwrap(), pem);

    // Import the same key: same fingerprint, a protected or garbage file is refused.
    let id2 = v
        .ssh_key_import("copy".into(), pem.clone(), None, None)
        .unwrap();
    assert_eq!(v.get_ssh_key(id2).unwrap().fingerprint, r.fingerprint);
    assert!(matches!(
        v.ssh_key_import("x".into(), "not a key".into(), None, None),
        Err(KeyletError::InvalidItem { .. })
    ));
    // The comment is editable; the key stays.
    v.update_ssh_key(
        id.clone(),
        "deploy".into(),
        String::new(),
        false,
        Some("new".into()),
    )
    .unwrap();
    let r2 = v.get_ssh_key(id).unwrap();
    assert_eq!(r2.fingerprint, r.fingerprint);
    assert_eq!(r2.comment, "new");
    assert!(matches!(
        v.ssh_key_private_after_local_auth(new_vault_id().unwrap()),
        Err(KeyletError::NotFound)
    ));
}

#[test]
fn collections_membership_bulk_and_trash() {
    let (_d, _p, v) = new_vault();
    let work = v
        .create_collection("Work".into(), "briefcase".into(), "blue".into())
        .unwrap();
    let home = v
        .create_collection("Home".into(), String::new(), String::new())
        .unwrap();
    let a = v.add(login("A")).unwrap();
    let b = v
        .add_note(NoteInput {
            title: "B".into(),
            body: String::new(),
            favorite: false,
        })
        .unwrap();
    let c = v.add_card(card("C")).unwrap();

    let list = v.collections().unwrap();
    assert_eq!(
        list.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        ["Work", "Home"]
    );
    assert_eq!(
        (list[0].icon.as_str(), list[1].icon.as_str()),
        ("briefcase", "folder")
    );

    // Bulk "Add to…" across kinds, one call.
    assert_eq!(
        v.set_collections(
            vec![a.clone(), b.clone(), c.clone()],
            vec![work.clone()],
            vec![]
        )
        .unwrap(),
        3
    );
    assert_eq!(
        v.set_collections(vec![a.clone()], vec![work.clone()], vec![])
            .unwrap(),
        0
    );
    v.add_to_collection(a.clone(), home.clone()).unwrap();
    assert_eq!(
        v.item_collections(a.clone()).unwrap(),
        [work.clone(), home.clone()]
    );
    assert_eq!(
        v.get_note(b.clone()).unwrap().collections,
        std::slice::from_ref(&work)
    );
    let s = v.list().unwrap().into_iter().find(|s| s.id == a).unwrap();
    assert_eq!(s.collections, [work.clone(), home.clone()]);
    assert_eq!(v.items_in_collection(work.clone()).unwrap().len(), 3);
    assert_eq!(v.collections().unwrap()[0].item_count, 3);

    // An edit of the item never changes its memberships.
    v.update(a.clone(), login("A2")).unwrap();
    assert_eq!(v.item_collections(a.clone()).unwrap().len(), 2);

    // Reorder: Home to the top.
    v.move_collection(home.clone(), None).unwrap();
    assert_eq!(v.collections().unwrap()[0].id, home);
    v.move_collection(home.clone(), Some(work.clone())).unwrap();
    assert_eq!(v.collections().unwrap()[1].id, home);

    // Rename and recolour.
    v.update_collection(work.clone(), "Office".into(), String::new(), "red".into())
        .unwrap();
    let w = v
        .collections()
        .unwrap()
        .into_iter()
        .find(|c| c.id == work)
        .unwrap();
    assert_eq!(
        (w.name.as_str(), w.color.as_str(), w.icon.as_str()),
        ("Office", "red", "briefcase")
    );
    assert!(matches!(
        v.create_collection(String::new(), String::new(), String::new()),
        Err(KeyletError::InvalidItem { .. })
    ));

    // A trashed collection hides its memberships; restoring brings them back.
    v.trash_collection(work.clone()).unwrap();
    assert_eq!(
        v.item_collections(a.clone()).unwrap(),
        std::slice::from_ref(&home)
    );
    assert!(v.items_in_collection(work.clone()).unwrap().is_empty());
    assert!(matches!(
        v.add_to_collection(b.clone(), work.clone()),
        Err(KeyletError::NotFound)
    ));
    v.restore_collection(work.clone()).unwrap();
    assert_eq!(v.item_collections(a.clone()).unwrap().len(), 2);

    // Purging it leaves the items alone and the memberships ignored.
    v.delete_collection_forever(work.clone()).unwrap();
    assert_eq!(
        v.item_collections(a.clone()).unwrap(),
        std::slice::from_ref(&home)
    );
    assert!(v.get_card(c).is_ok());
    v.remove_from_collection(a.clone(), home).unwrap();
    assert!(v.item_collections(a).unwrap().is_empty());
}

#[test]
fn collection_and_membership_limits() {
    let (_d, _p, v) = new_vault();
    let a = v.add(login("A")).unwrap();
    let mut made = Vec::new();
    for i in 0..100 {
        made.push(
            v.create_collection(format!("c{i}"), String::new(), String::new())
                .unwrap(),
        );
    }
    assert_eq!(
        v.set_collections(vec![a.clone()], made.clone(), vec![])
            .unwrap(),
        1
    );
    let one_more = v
        .create_collection("one more".into(), String::new(), String::new())
        .unwrap();
    assert!(matches!(
        v.add_to_collection(a, one_more),
        Err(KeyletError::TooManyMemberships)
    ));
    for i in 101..500 {
        v.create_collection(format!("c{i}"), String::new(), String::new())
            .unwrap();
    }
    assert!(matches!(
        v.create_collection("too many".into(), String::new(), String::new()),
        Err(KeyletError::TooManyCollections)
    ));
}

#[test]
fn import_and_export_carry_every_kind_and_the_collections() {
    let (d, _p, v) = new_vault();
    let work = v
        .create_collection("Work".into(), String::new(), String::new())
        .unwrap();
    let ids = [
        v.add(login("Site")).unwrap(),
        v.add_note(NoteInput {
            title: "N".into(),
            body: "body".into(),
            favorite: false,
        })
        .unwrap(),
        v.add_card(card("Visa")).unwrap(),
        v.add_identity(identity("Me")).unwrap(),
        v.ssh_key_generate("key".into(), None).unwrap(),
    ];
    v.set_collections(ids.to_vec(), vec![work], vec![]).unwrap();
    let path = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    let pw = "correct-horse-battery-staple-42";

    // CSV has logins and notes only and says what it left out.
    let csv = v
        .export_to_file(path("o.csv"), ExportFormat::Csv, PW.into(), None)
        .unwrap();
    assert_eq!((csv.logins, csv.notes, csv.items_left_out), (1, 1, 3));
    // Bitwarden JSON holds all five, the folder, and nothing is left out.
    let json = v
        .export_to_file(path("o.json"), ExportFormat::BitwardenJson, PW.into(), None)
        .unwrap();
    assert_eq!(
        (
            json.logins,
            json.notes,
            json.cards,
            json.identities,
            json.ssh_keys,
            json.collections
        ),
        (1, 1, 1, 1, 1, 1)
    );
    assert_eq!(
        json.items_left_out + json.memberships_left_out + json.unknown_fields_left_out,
        0
    );
    let arc = v
        .export_to_file(
            path("o.keylet"),
            ExportFormat::KeyletArchive,
            PW.into(),
            Some(pw.into()),
        )
        .unwrap();
    assert_eq!(
        arc.logins + arc.notes + arc.cards + arc.identities + arc.ssh_keys,
        5
    );
    assert!(matches!(
        v.export_to_file(
            path("x.keylet"),
            ExportFormat::KeyletArchive,
            PW.into(),
            Some("weak".into())
        ),
        Err(KeyletError::WeakExportPassword)
    ));
    assert!(matches!(
        v.export_to_file(path("o.json"), ExportFormat::BitwardenJson, PW.into(), None),
        Err(KeyletError::FileExists)
    ));
    assert!(matches!(
        v.export_to_file(
            path("y.json"),
            ExportFormat::BitwardenJson,
            "no".into(),
            None
        ),
        Err(KeyletError::WrongPassword)
    ));

    // Import each into a fresh vault.
    for (file, password, other_kinds) in
        [("o.json", None, 4u32), ("o.keylet", Some(pw.to_owned()), 4)]
    {
        let (_d2, _p2, w) = new_vault();
        let pending = read_import_file(path(file), password).unwrap();
        assert_eq!(
            (
                pending.login_count(),
                pending.note_count(),
                pending.card_count(),
                pending.identity_count(),
                pending.ssh_key_count(),
                pending.collection_count()
            ),
            (1, 1, 1, 1, 1, 1)
        );
        let r = w.import_commit(pending.clone()).unwrap();
        assert_eq!(
            (r.added, r.other_items_added, r.collections_added),
            (1, other_kinds, 1)
        );
        assert_eq!(r.invalid_skipped, 0);
        assert_eq!(w.list().unwrap().len(), 5);
        assert_eq!(w.collections().unwrap().len(), 1);
        let card = w
            .list()
            .unwrap()
            .into_iter()
            .find(|s| s.kind == ItemKind::Card)
            .unwrap();
        assert_eq!(card.collections.len(), 1);
        assert_eq!(w.get_card(card.id).unwrap().number, "4111111111111111");
        // The pending import is used up.
        assert!(matches!(
            w.import_commit(pending),
            Err(KeyletError::InvalidInput { .. })
        ));
        // Importing the same file again adds nothing new (exact copies) but joins the collection.
        let again = read_import_file(
            path(file),
            None.or_else(|| (file == "o.keylet").then(|| pw.to_owned())),
        )
        .unwrap();
        let r = w.import_commit(again).unwrap();
        assert_eq!(r.collections_added, 0);
        assert_eq!(w.collections().unwrap().len(), 1);
    }
}

/// ~3.5 MiB: the worst item the API can write (ADR 0011 §6, review S4) through the store, every
/// export, the pairing snapshot and a sync round.
#[test]
fn the_worst_case_item_goes_through_store_export_pairing_and_sync() {
    let (d, path, v) = new_vault();
    let text = |n: usize, seed: usize| -> String {
        (0..n)
            .map(|i| char::from(b'a' + u8::try_from((i * 7 + seed) % 26).unwrap()))
            .collect()
    };
    let make = |round: usize| -> IdentityInput {
        let t = |seed: usize| text(1000, round * 31 + seed);
        IdentityInput {
            title: t(1),
            name_title: t(2),
            first_name: t(3),
            middle_name: t(4),
            last_name: t(5),
            address1: t(6),
            address2: t(7),
            address3: t(8),
            city: t(9),
            region: t(10),
            postal_code: t(11),
            country: t(12),
            email: t(13),
            phone: t(14),
            company: t(15),
            username: t(16),
            national_id: t(17),
            passport: t(18),
            license: t(19),
            notes: text(64 * 1024, round),
            favorite: false,
        }
    };
    let id = v.add_identity(make(0)).unwrap();
    // 100 memberships, the API maximum.
    let colls: Vec<String> = (0..100)
        .map(|i| {
            v.create_collection(format!("c{i}"), String::new(), String::new())
                .unwrap()
        })
        .collect();
    v.set_collections(vec![id.clone()], colls, vec![]).unwrap();
    // 32 more versions of every field fill the history (cap 32; ids ≥ 16 keep it).
    for round in 1..=33 {
        v.update_identity(id.clone(), make(round)).unwrap();
    }
    let last = make(33);
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > 3 * 1024 * 1024, "store holds {size} bytes");

    // Store: lock, unlock, read back, list and search without failing.
    v.lock().unwrap();
    v.unlock(PW.into(), keys()).unwrap();
    let r = v.get_identity(id.clone()).unwrap();
    assert_eq!(
        (r.notes.len(), r.first_name.as_str()),
        (64 * 1024, last.first_name.as_str())
    );
    assert_eq!(r.collections.len(), 100);
    assert_eq!(v.list().unwrap().len(), 1);
    assert_eq!(v.search("zzzzzz".into()).unwrap().len(), 0);

    // Export, in every format.
    let pw = "correct-horse-battery-staple-42";
    let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
    let arc = v
        .export_to_file(
            p("big.keylet"),
            ExportFormat::KeyletArchive,
            PW.into(),
            Some(pw.into()),
        )
        .unwrap();
    assert_eq!(arc.identities, 1);
    let json = v
        .export_to_file(p("big.json"), ExportFormat::BitwardenJson, PW.into(), None)
        .unwrap();
    assert_eq!((json.identities, json.memberships_left_out), (1, 99));
    let back = read_import_file(p("big.keylet"), Some(pw.into())).unwrap();
    assert_eq!(back.identity_count(), 1);

    // Pairing: the sponsor's snapshot carries it to a new device.
    let b_keys = generate_device_keys().unwrap();
    let record_b = joiner_record(b_keys.clone(), KdfClass::Constrained, None).unwrap();
    let bundle = v.sponsor(PW.into(), record_b).unwrap();
    let b = KeyletVault::join(
        p("b.keyletdb"),
        bundle.welcome,
        PW.into(),
        KdfClass::Constrained,
        b_keys,
        bundle.export,
    )
    .unwrap();
    let rb = b.get_identity(id.clone()).unwrap();
    assert_eq!((rb.notes.len(), rb.collections.len()), (64 * 1024, 100));
    assert_eq!(rb.last_name, last.last_name);

    // Sync: a round against a scripted server uploads it without failing.
    v.add_note(NoteInput {
        title: "after".into(),
        body: String::new(),
        favorite: false,
    })
    .unwrap();
    let s = v.clone().begin_sync("http://sync.test/".into()).unwrap();
    let mut n = 0;
    while let Some(q) = s.next_request().unwrap() {
        let h = |name: &str| q.headers.iter().any(|h| h.name.eq_ignore_ascii_case(name));
        let (status, body) = if q.url.ends_with("/v1/pow") {
            (200, vec![9u8; 16])
        } else if q.method == "GET" {
            (404, Vec::new())
        } else if q.url.ends_with("/ack") {
            (204, Vec::new())
        } else if h("keylet-pow") {
            (200, 1u64.to_be_bytes().to_vec())
        } else {
            (403, Vec::new())
        };
        s.handle_response(HttpResponseRecord {
            status,
            headers: Vec::new(),
            body,
        })
        .unwrap();
        n += 1;
        assert!(n < 500);
    }
    let rep = s.report();
    assert!(rep.finished && rep.segments_uploaded >= 1);
}
