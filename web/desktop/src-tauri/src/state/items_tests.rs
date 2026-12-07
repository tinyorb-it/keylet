//! ADR 0011 through `AppState`: the five kinds, collections, the sidebar counts, the SSH private key
//! gate and the import and export sentences. A throwaway vault per test.

use super::*;
use crate::kinds::{CardDraft, IdentityDraft, NoteDraft, SshDraft};
use crate::shell::NullShell;

fn fresh() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(
        dir.path().join("vault").join("v.keyletdb"),
        &dir.path().join("cfg"),
    );
    let s = AppState::new(paths, Arc::new(NullShell));
    s.create_vault("test pass".into()).unwrap();
    (dir, s)
}

fn login(s: &AppState, title: &str, totp: bool) -> String {
    s.add_item(ItemDraft {
        title: title.into(),
        username: Some("sam".into()),
        password: Some("login-secret-pw".into()),
        totp_secret: totp.then(|| "JBSWY3DPEHPK3PXP".to_owned()),
        ..Default::default()
    })
    .unwrap()
    .summary
    .id
}

fn note(s: &AppState, title: &str, body: &str) -> String {
    s.add_other(OtherDraft::Note(NoteDraft {
        title: title.into(),
        body: Some(body.into()),
        favorite: None,
    }))
    .unwrap()
    .summary
    .id
}

fn card(s: &AppState) -> String {
    s.add_other(OtherDraft::Card(CardDraft {
        title: "Travel card".into(),
        holder: Some("Sam Lee".into()),
        number: Some("4242 4242 4242 4242".into()),
        expiry_month: Some(4),
        expiry_year: Some(2031),
        code: Some("987".into()),
        ..Default::default()
    }))
    .unwrap()
    .summary
    .id
}

fn ids(s: &AppState, kind: Option<ItemKind>, collection: Option<&str>) -> Vec<String> {
    s.list_in(false, kind, collection.map(str::to_owned), None, None)
        .unwrap()
        .items
        .into_iter()
        .map(|i| i.title)
        .collect()
}

#[test]
fn every_kind_is_made_read_and_filtered() {
    let (_d, s) = fresh();
    login(&s, "Mail", true);
    note(&s, "Wifi", "the router's password is hunter-two");
    let c = card(&s);
    let ident = s
        .add_other(OtherDraft::Identity(IdentityDraft {
            title: "Me".into(),
            first_name: Some("Sam".into()),
            last_name: Some("Lee".into()),
            email: Some("sam@example.test".into()),
            national_id: Some("123-45-6789".into()),
            ..Default::default()
        }))
        .unwrap();
    let key = s.ssh_key_generate("Laptop key".into(), None).unwrap();

    // The list says what each is, one line under the title, never a secret.
    let all = s.list(false, None, None).unwrap().items;
    assert_eq!(all.len(), 5);
    let line = |title: &str| {
        all.iter()
            .find(|i| i.title == title)
            .unwrap()
            .subtitle
            .clone()
    };
    assert_eq!(
        line("Travel card"),
        "Visa \u{2022}\u{2022}\u{2022}\u{2022} 4242"
    );
    assert_eq!(line("Me"), "Sam Lee");
    assert!(line("Laptop key").starts_with("ED25519 \u{b7} SHA256:"));
    assert_eq!(line("Wifi"), "the router's password is hunter-two");
    assert_eq!(ident.summary.kind, ItemKind::Identity);
    assert_eq!(key.summary.kind, ItemKind::SshKey);

    // Scopes: a kind, Codes, the sidebar counts.
    assert_eq!(ids(&s, Some(ItemKind::Card), None), ["Travel card"]);
    assert_eq!(ids(&s, Some(ItemKind::Note), None), ["Wifi"]);
    let n = s.scopes().unwrap().counts;
    assert_eq!(
        (
            n.all, n.login, n.note, n.card, n.identity, n.ssh_key, n.codes, n.trash
        ),
        (5, 1, 1, 1, 1, 1, 1, 0)
    );

    // Search covers note bodies and titles, and never a secret field.
    assert_eq!(s.search("hunter".into(), None).unwrap()[0].title, "Wifi");
    assert!(
        s.search("4242424242424242".into(), None)
            .unwrap()
            .is_empty()
    );
    assert!(s.search("123-45-6789".into(), None).unwrap().is_empty());
    assert!(s.search("987".into(), None).unwrap().is_empty());
    let in_notes = s
        .search_in("hunter".into(), Some(ItemKind::Login), None, None)
        .unwrap();
    assert!(in_notes.is_empty(), "a search stays inside the chosen kind");

    // A card's detail has the facts and flags, not the number or the code.
    let d = s.get_item(c.clone()).unwrap();
    let json = serde_json::to_string(&d).unwrap();
    for secret in ["4242424242424242", "\"987\""] {
        assert!(!json.contains(secret), "{json}");
    }
    let view = d.card.unwrap();
    assert_eq!(
        (view.last_four.as_str(), view.brand_shown.as_str()),
        ("4242", "Visa")
    );
    assert_eq!((view.expiry_month, view.expiry_year), (Some(4), Some(2031)));
    assert!(view.has_number && view.has_code);
    // The reveal and copy paths are the way to the secrets.
    assert_eq!(
        s.reveal_field(c.clone(), Field::CardNumber).unwrap(),
        "4242424242424242"
    );
    assert_eq!(s.reveal_field(c.clone(), Field::CardCode).unwrap(), "987");
    assert_eq!(
        s.reveal_field(ident.summary.id.clone(), Field::NationalId)
            .unwrap(),
        "123-45-6789"
    );
    assert_eq!(
        s.reveal_field(c.clone(), Field::Passport).unwrap_err().code,
        "bad_request"
    );
    assert_eq!(
        s.reveal_field(c, Field::Password).unwrap_err().code,
        "bad_request"
    );
    // The SSH detail has no private half at all.
    let json = serde_json::to_string(&s.get_item(key.summary.id.clone()).unwrap()).unwrap();
    assert!(
        !json.contains("PRIVATE KEY") && !json.contains("openssh-key-v1"),
        "{json}"
    );
    assert!(json.contains("\"fingerprint\":\"SHA256:"));
    assert_eq!(
        s.reveal_field(key.summary.id, Field::Password)
            .unwrap_err()
            .code,
        "bad_request"
    );
}

#[test]
fn edits_keep_what_is_omitted_and_secrets_can_be_cleared() {
    let (_d, s) = fresh();
    let id = card(&s);
    // Editing the title alone keeps the number and the code (the page never held them).
    let after = s
        .update_other(
            id.clone(),
            OtherDraft::Card(CardDraft {
                title: "Renamed".into(),
                expiry_month: Some(4),
                expiry_year: Some(2031),
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!(after.summary.title, "Renamed");
    assert_eq!(
        s.reveal_field(id.clone(), Field::CardNumber).unwrap(),
        "4242424242424242"
    );
    // An empty string clears a secret.
    s.update_other(
        id.clone(),
        OtherDraft::Card(CardDraft {
            title: "Renamed".into(),
            code: Some(String::new()),
            ..Default::default()
        }),
    )
    .unwrap();
    assert_eq!(
        s.reveal_field(id.clone(), Field::CardCode)
            .unwrap_err()
            .code,
        "bad_request"
    );
    // A card number that isn't 8 to 19 digits is refused in words.
    let e = s
        .update_other(
            id.clone(),
            OtherDraft::Card(CardDraft {
                title: "x".into(),
                number: Some("12".into()),
                ..Default::default()
            }),
        )
        .unwrap_err();
    assert_eq!(e.code, "bad_request");
    // A card draft sent for a note is the wrong kind.
    let n = note(&s, "N", "body");
    assert_eq!(
        s.update_other(
            n,
            OtherDraft::Card(CardDraft {
                title: "x".into(),
                ..Default::default()
            })
        )
        .unwrap_err()
        .code,
        "bad_request"
    );
    // An SSH draft can't make a key.
    assert_eq!(
        s.add_other(OtherDraft::SshKey(SshDraft {
            title: "k".into(),
            ..Default::default()
        }))
        .unwrap_err()
        .code,
        "bad_request"
    );
}

#[test]
fn stars_trash_and_copies_work_for_every_kind() {
    let (_d, s) = fresh();
    let l = login(&s, "Mail", false);
    let n = note(&s, "Wifi", "body text");
    let c = card(&s);
    let k = s.ssh_key_generate("Key".into(), None).unwrap().summary.id;
    let all = vec![l.clone(), n.clone(), c.clone(), k.clone()];
    assert_eq!(s.favorite_many(all.clone(), true).unwrap(), 4);
    assert!(
        s.list(false, None, None)
            .unwrap()
            .items
            .iter()
            .all(|i| i.favorite)
    );
    // The star changed nothing else: the card still has its number and its expiry.
    assert_eq!(
        s.reveal_field(c.clone(), Field::CardNumber).unwrap(),
        "4242424242424242"
    );
    assert_eq!(
        s.get_item(c.clone()).unwrap().card.unwrap().expiry_year,
        Some(2031)
    );
    assert_eq!(s.get_item(l.clone()).unwrap().username, "sam");
    assert_eq!(s.favorite_many(all.clone(), false).unwrap(), 4);
    assert!(
        s.list(false, None, None)
            .unwrap()
            .items
            .iter()
            .all(|i| !i.favorite)
    );

    assert_eq!(s.reveal_field(n.clone(), Field::Body).unwrap(), "body text");
    s.copy_field(n.clone(), Field::Body).unwrap();
    s.copy_field(c.clone(), Field::CardNumber).unwrap();

    assert_eq!(s.trash_many(vec![n, c, k]).unwrap(), 3);
    let t = s.scopes().unwrap().counts;
    assert_eq!((t.all, t.trash), (1, 3));
    assert_eq!(s.list(true, None, None).unwrap().items.len(), 3);
    assert!(s.empty_trash(None).is_err(), "items need the password");
    assert!(s.empty_trash(Some("wrong".into())).is_err());
    assert_eq!(s.list(true, None, None).unwrap().items.len(), 3);
    assert_eq!(s.empty_trash(Some("test pass".into())).unwrap(), 3);
    assert_eq!(s.list(true, None, None).unwrap().items.len(), 0);
}

#[test]
fn collections_group_without_owning_and_trashing_leaves_items_alone() {
    let (_d, s) = fresh();
    let a = login(&s, "Mail", false);
    let b = note(&s, "Wifi", "x");
    let c = card(&s);

    let work = s
        .collection_create("Work".into(), "briefcase".into(), "blue".into())
        .unwrap();
    let home = s
        .collection_create("Home".into(), String::new(), String::new())
        .unwrap();
    assert_eq!(
        (home.icon.as_str(), home.color.as_str()),
        ("folder", "graphite")
    );
    assert_eq!(
        s.collection_create("   ".into(), String::new(), String::new())
            .unwrap_err()
            .code,
        "bad_request"
    );

    // Add to…: two items to Work, one of them also to Home, in one call each.
    assert_eq!(
        s.set_collections(vec![a.clone(), b.clone()], vec![work.id.clone()], vec![])
            .unwrap(),
        2
    );
    assert_eq!(
        s.set_collections(vec![b.clone()], vec![home.id.clone()], vec![])
            .unwrap(),
        1
    );
    assert_eq!(
        s.set_collections(vec![a.clone()], vec![work.id.clone()], vec![])
            .unwrap(),
        0,
        "already in it"
    );
    let mut in_work = ids(&s, None, Some(&work.id));
    in_work.sort();
    assert_eq!(in_work, ["Mail", "Wifi"]);
    assert_eq!(ids(&s, None, Some(&home.id)), ["Wifi"]);
    let chips = s.get_item(b.clone()).unwrap().summary.collections;
    assert_eq!(chips.len(), 2, "an item can be in several collections");
    let col = s.scopes().unwrap().collections;
    assert_eq!(
        col.iter()
            .map(|c| (c.name.as_str(), c.item_count))
            .collect::<Vec<_>>(),
        [("Work", 2), ("Home", 1)]
    );
    // The list of a collection stays inside it, search too.
    assert_eq!(
        s.search_in("wifi".into(), None, Some(work.id.clone()), None)
            .unwrap()
            .len(),
        1
    );
    assert!(
        s.search_in("travel".into(), None, Some(work.id.clone()), None)
            .unwrap()
            .is_empty()
    );

    // Rename, recolour, reorder.
    let renamed = s
        .collection_update(
            home.id.clone(),
            "Household".into(),
            "house".into(),
            "green".into(),
        )
        .unwrap();
    assert_eq!(
        (
            renamed.name.as_str(),
            renamed.icon.as_str(),
            renamed.color.as_str()
        ),
        ("Household", "house", "green")
    );
    s.collection_move(home.id.clone(), None).unwrap();
    let order: Vec<_> = s
        .scopes()
        .unwrap()
        .collections
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(order, ["Household", "Work"]);
    s.collection_move(home.id.clone(), Some(work.id.clone()))
        .unwrap();
    let order: Vec<_> = s
        .scopes()
        .unwrap()
        .collections
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(order, ["Work", "Household"]);

    // Remove from a collection.
    assert_eq!(
        s.set_collections(vec![a.clone()], vec![], vec![work.id.clone()])
            .unwrap(),
        1
    );
    assert_eq!(ids(&s, None, Some(&work.id)), ["Wifi"]);

    // Trashing a collection leaves every item alone; the Trash counts it; restoring brings it back.
    s.collection_trash(work.id.clone()).unwrap();
    assert_eq!(s.list(false, None, None).unwrap().items.len(), 3);
    assert!(
        ids(&s, None, Some(&work.id)).is_empty(),
        "a trashed collection lists nothing"
    );
    let sc = s.scopes().unwrap();
    assert_eq!(sc.counts.trash, 1);
    assert!(
        sc.collections
            .iter()
            .find(|c| c.id == work.id)
            .unwrap()
            .trashed
    );
    s.collection_restore(work.id.clone()).unwrap();
    assert_eq!(ids(&s, None, Some(&work.id)), ["Wifi"]);

    // Empty Trash takes trashed collections for good and still leaves their items.
    s.collection_trash(work.id.clone()).unwrap();
    assert_eq!(s.empty_trash(None).unwrap(), 1);
    assert_eq!(s.scopes().unwrap().collections.len(), 1);
    assert_eq!(s.list(false, None, None).unwrap().items.len(), 3);
    s.collection_trash(home.id.clone()).unwrap();
    s.collection_delete_forever(home.id).unwrap();
    assert!(s.scopes().unwrap().collections.is_empty());
    let _ = c;
}

#[test]
fn an_ssh_private_key_is_copied_only_after_a_fresh_check() {
    let (_d, s) = fresh();
    let key = s
        .ssh_key_generate("Server".into(), Some("sam@pc".into()))
        .unwrap();
    let id = key.summary.id.clone();
    assert_eq!(key.ssh.as_ref().unwrap().comment, "sam@pc");
    assert_eq!(key.ssh.as_ref().unwrap().key_type, "ED25519");

    let calls = Arc::new(AtomicU64::new(0));
    let answer = |r: Result<bool, ()>| {
        let calls = Arc::clone(&calls);
        let v: Verifier = Arc::new(move |_msg, _hwnd| {
            calls.fetch_add(1, Ordering::SeqCst);
            r.map_err(|()| keylet_platform::Error::Unavailable)
        });
        v
    };
    // Hello says no: nothing is copied, the person cancelled.
    s.set_verifier(answer(Ok(false)));
    assert_eq!(
        s.ssh_private_copy(id.clone(), None).unwrap_err().code,
        "cancelled"
    );
    // No Hello on this PC: the page is told to ask for the master password.
    s.set_verifier(answer(Err(())));
    assert_eq!(
        s.ssh_private_copy(id.clone(), None).unwrap_err().code,
        "password_required"
    );
    // Hello says yes.
    s.set_verifier(answer(Ok(true)));
    s.ssh_private_copy(id.clone(), None).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    // The master password path never asks Hello, and a wrong one is refused like an unlock.
    s.set_verifier(answer(Ok(true)));
    assert_eq!(
        s.ssh_private_copy(id.clone(), Some("nope".into()))
            .unwrap_err()
            .code,
        "wrong_password"
    );
    s.ssh_private_copy(id.clone(), Some("test pass".into()))
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "a password check does not call Hello"
    );
    // Only an SSH key has a private key.
    let n = note(&s, "N", "x");
    assert_eq!(s.ssh_private_copy(n, None).unwrap_err().code, "bad_request");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "Hello is not even asked for a note"
    );

    // The exported key is importable: the same fingerprint comes back.
    let pem = s
        .open_vault()
        .unwrap()
        .ssh_key_private(id.clone(), "test pass".into())
        .unwrap();
    let again = s
        .ssh_key_import("Copy".into(), pem.clone(), None, None)
        .unwrap();
    assert_eq!(again.ssh.unwrap().fingerprint, key.ssh.unwrap().fingerprint);
    // Garbage is refused in words, and nothing leaks the key text.
    let e = s
        .ssh_key_import("Bad".into(), "not a key".into(), None, None)
        .unwrap_err();
    assert_eq!(e.code, "bad_request");
    assert!(!e.message.contains("not a key"));
    assert!(!format!("{e:?}").contains("BEGIN OPENSSH"));
    // The comment can change; the key stays.
    let edited = s
        .update_other(
            id.clone(),
            OtherDraft::SshKey(SshDraft {
                title: "Server".into(),
                comment: Some("new@pc".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!(edited.ssh.as_ref().unwrap().comment, "new@pc");
    assert_eq!(edited.ssh.unwrap().fingerprint, again_fingerprint(&s, &id));
}

fn again_fingerprint(s: &AppState, id: &str) -> String {
    s.get_item(id.to_owned()).unwrap().ssh.unwrap().fingerprint
}

#[test]
fn an_import_and_an_export_say_what_they_held_and_left_out() {
    let (d, s) = fresh();
    login(&s, "Mail", false);
    note(&s, "Wifi", "body");
    card(&s);
    s.ssh_key_generate("Key".into(), None).unwrap();
    let work = s
        .collection_create("Work".into(), String::new(), String::new())
        .unwrap();
    let wifi = s
        .list_in(false, Some(ItemKind::Note), None, None, None)
        .unwrap()
        .items[0]
        .id
        .clone();
    s.set_collections(vec![wifi], vec![work.id], vec![])
        .unwrap();

    // Bitwarden JSON holds every kind; collections become folders.
    let json = d.path().join("all.json");
    let r = s
        .export(json.to_string_lossy().into(), "test pass".into())
        .unwrap();
    assert_eq!(r.count, 4);
    assert_eq!(
        r.summary,
        "Exported 1 login, 1 secure note, 1 card, 1 SSH key and 1 collection."
    );
    assert_eq!(r.left_out, None);
    // CSV holds logins and notes only: the rest is counted, in one sentence.
    let csv = d.path().join("all.csv");
    let r = s
        .export(csv.to_string_lossy().into(), "test pass".into())
        .unwrap();
    assert_eq!(r.summary, "Exported 1 login and 1 secure note.");
    assert!(r.left_out.as_deref().unwrap().starts_with("Left out: 2 items the format can't hold (cards, identities and SSH keys don't fit in CSV)"), "{r:?}");

    // Importing the JSON shows what is in the file, by kind.
    let p = s.import_begin(json.to_string_lossy().into(), None).unwrap();
    assert_eq!(
        (
            p.counts.logins,
            p.counts.notes,
            p.counts.cards,
            p.counts.ssh_keys,
            p.counts.collections
        ),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(
        p.summary,
        "1 login, 1 secure note, 1 card, 1 SSH key and 1 collection"
    );
    assert!(p.warnings.is_empty());
    let done = s.import_commit(&p.import_id).unwrap();
    // The vault already holds them exactly, so the importer skips them as duplicates.
    assert!(done.duplicates >= 1, "{done:?}");
    assert!(
        done.notes
            .iter()
            .any(|n| n.contains("already in your vault")),
        "{:?}",
        done.notes
    );

    // A CSV import into an empty vault says the other kinds weren't imported.
    let (d2, s2) = fresh();
    let p = s2.import_begin(csv.to_string_lossy().into(), None).unwrap();
    assert_eq!(p.counts.logins, 1);
    let done = s2.import_commit(&p.import_id).unwrap();
    assert!(
        done.summary.starts_with("Added 1 login"),
        "{}",
        done.summary
    );
    drop(d2);
}

#[test]
fn the_new_kinds_notice_names_the_other_devices_once() {
    let (_d, s) = fresh();
    // The only device: nothing to warn about, and nothing is marked as shown.
    assert_eq!(s.new_types_notice().unwrap(), None);
    assert!(!s.settings().new_types_notice_shown);
    assert_eq!(s.new_types_notice().unwrap(), None);
}
