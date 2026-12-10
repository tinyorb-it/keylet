//! Format detection, field mapping, skipped counts, passkeys, limits and export round trips.

use keylet_import::{
    Format, ImportError, MAX_FIELD, Skipped, detect, export_bitwarden_json, export_csv, import,
    import_with_password,
};
use keylet_passkey::{Caller, CreateRequest};
use keylet_vault::{ItemData, Login};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::DecodePublicKey;
use serde_json::{Value, json};

const BW_JSON: &[u8] = include_bytes!("fixtures/bitwarden.json");
const BW_CSV: &[u8] = include_bytes!("fixtures/bitwarden.csv");
const CHROME: &[u8] = include_bytes!("fixtures/chrome.csv");
const EDGE: &[u8] = include_bytes!("fixtures/edge_reordered.csv");
const FIREFOX: &[u8] = include_bytes!("fixtures/firefox.csv");
const APPLE: &[u8] = include_bytes!("fixtures/apple.csv");
const ENC: &[u8] = include_bytes!("fixtures/bitwarden_encrypted.json");
const ENC_PW: &[u8] = include_bytes!("fixtures/bitwarden_encrypted_password.json");

#[test]
fn detects_every_fixture_by_content() {
    for (bytes, f) in [
        (BW_JSON, Format::BitwardenJson),
        (BW_CSV, Format::BitwardenCsv),
        (CHROME, Format::ChromeCsv),
        (EDGE, Format::ChromeCsv),
        (FIREFOX, Format::FirefoxCsv),
        (APPLE, Format::AppleCsv),
    ] {
        assert_eq!(detect(bytes), Ok(f));
        assert_eq!(import(bytes).unwrap().format, f);
    }
    assert_eq!(
        detect(ENC),
        Err(ImportError::EncryptedBitwarden {
            password_protected: false
        })
    );
    assert_eq!(detect(ENC_PW), Ok(Format::BitwardenJsonProtected));
    assert_eq!(import(ENC_PW).unwrap_err(), ImportError::PasswordRequired);
    // Fake EncStrings ("2.x|y|z") are not valid base64/lengths.
    assert!(matches!(
        import_with_password(ENC_PW, "pw").unwrap_err(),
        ImportError::Malformed(_)
    ));
}

#[test]
fn detect_rejects_junk() {
    assert_eq!(detect(b""), Err(ImportError::Unrecognized));
    assert_eq!(
        detect(b"hello,world\n1,2\n"),
        Err(ImportError::Unrecognized)
    );
    assert_eq!(detect(b"{\"foo\":1}"), Err(ImportError::Unrecognized));
    assert_eq!(
        detect(b"{\"items\":"),
        Err(ImportError::Malformed("invalid JSON"))
    );
    assert_eq!(
        detect(&[0xff, 0xfe, 0x00]),
        Err(ImportError::Malformed("not UTF-8"))
    );
    assert_eq!(detect(b"[]"), Err(ImportError::Unrecognized));
}

#[test]
fn bitwarden_json_mapping_and_counts() {
    let r = import(BW_JSON).unwrap();
    assert_eq!(
        r.skipped,
        Skipped {
            other_types: 2,
            empty: 1,
            invalid: 3,
            fields_dropped: 2,
            ..Skipped::default()
        }
    );
    assert_eq!(r.logins.len(), 3);
    assert_eq!(r.items.len(), 5);
    let names: Vec<&str> = r.collections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Work", "Work/Sub", "Empty", "Shared"]);
    assert_eq!(r.login_collections, [vec![0, 3], vec![], vec![]]);
    assert_eq!(
        r.item_collections,
        [vec![1], vec![0], vec![0, 3], vec![], vec![]]
    );
    let ItemData::Note(note) = &r.items[0] else {
        panic!("note first");
    };
    assert_eq!(note.common.title, "A note");
    assert_eq!(
        note.common.notes,
        "secret note\n\nImported fields:\nhint: blue"
    );
    assert!(note.common.favorite);
    let ItemData::Card(card) = &r.items[1] else {
        panic!("card second");
    };
    assert_eq!(
        (
            card.holder.as_str(),
            card.brand.as_str(),
            card.number.as_str()
        ),
        ("A. Lice", "Visa", "4111111111111111")
    );
    assert_eq!(
        (card.expiry.month, card.expiry.year),
        (Some(12), Some(2030))
    );
    assert_eq!(card.code, "123");
    let ItemData::Identity(id) = &r.items[2] else {
        panic!("identity third");
    };
    assert_eq!(id.name.display(), "Alice B Smith");
    assert_eq!(id.name.title, "Dr");
    assert_eq!(
        (
            id.address.line1.as_str(),
            id.address.line3.as_str(),
            id.address.postal_code.as_str()
        ),
        ("1 Main St", "", "62701")
    );
    assert_eq!(
        (
            id.email.as_str(),
            id.national_id.as_str(),
            id.passport.as_str(),
            id.license.as_str()
        ),
        ("alice@example.com", "123-45-6789", "X1234567", "D1234567")
    );
    let ItemData::SshKey(ssh) = &r.items[3] else {
        panic!("ssh key fourth");
    };
    assert!(ssh.private_key.contains("OPENSSH PRIVATE KEY"));
    assert!(ssh.public_key.starts_with("ssh-ed25519 "));
    let ItemData::Card(odd) = &r.items[4] else {
        panic!("odd-expiry card last");
    };
    assert_eq!(odd.expiry, keylet_vault::CardExpiry::default());
    assert!(!format!("{:?}", r.items).contains("123-45-6789"));
    let a = &r.logins[0];
    assert_eq!(a.title, "Example");
    assert_eq!(a.username, "alice");
    assert_eq!(a.password, "p@ss,\"word\"");
    assert_eq!(a.urls, ["https://example.com/login", "https://example.org"]);
    assert!(a.favorite);
    assert_eq!(
        a.totp.as_deref().map(|t| t.starts_with("otpauth://totp/")),
        Some(true)
    );
    assert_eq!(
        a.notes,
        "hello\n\nImported fields:\npin: 1234\nsecret: hidden-val\nagree: true"
    );
    assert_eq!(a.modified_ms, 1_709_634_030_456);
    assert_eq!(a.created_ms, 1_672_628_645_000);
    assert_eq!(a.trashed_ms, None);

    let b = &r.logins[1];
    assert_eq!(b.title, "example.net");
    assert_eq!(b.totp, None);
    assert_eq!(
        b.notes,
        "existing notes\n\nTOTP (not recognised): not-a-totp!!"
    );
    assert_eq!(b.urls, ["https://www.Example.net/"]);
    assert_eq!(r.logins[2].trashed_ms, Some(1_704_067_200_000));
    assert!(!format!("{r:?}").contains("hunter2"));
}

#[test]
fn bitwarden_csv_mapping_and_counts() {
    let r = import(BW_CSV).unwrap();
    assert_eq!(
        r.skipped,
        Skipped {
            cards: 1,
            identities: 1,
            other_types: 1,
            empty: 1,
            ..Skipped::default()
        }
    );
    assert_eq!(r.logins.len(), 2);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].title(), "A note");
    assert_eq!(r.items[0].notes(), "secret\n\nImported fields:\nhint: blue");
    let names: Vec<&str> = r.collections.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Work", "Notes"]);
    assert_eq!(r.login_collections[0], [0]);
    assert_eq!(r.item_collections, [vec![1]]);
    let a = &r.logins[0];
    assert_eq!(
        (a.title.as_str(), a.username.as_str()),
        ("Example", "alice")
    );
    assert_eq!(a.password, "pw,with \"quotes\"");
    assert!(a.favorite);
    assert_eq!(
        a.urls,
        [
            "https://a.example.com",
            "https://b.example.com",
            "https://c.example.com"
        ]
    );
    assert_eq!(a.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        a.notes,
        "line one\nline two\n\nImported fields:\npin: 1234\nmemo: remember"
    );
    let b = &r.logins[1];
    assert_eq!(b.title, "example.org");
    assert_eq!(b.notes, "TOTP (not recognised): bad totp!");
    assert!(!b.favorite);
}

#[test]
fn chrome_crlf_quotes_extra_columns() {
    let r = import(CHROME).unwrap();
    assert_eq!(
        r.skipped,
        Skipped {
            empty: 1,
            ..Skipped::default()
        }
    );
    assert_eq!(r.logins.len(), 3);
    assert_eq!(r.logins[0].title, "example.com");
    assert_eq!(r.logins[0].notes, "multi\r\nline note");
    assert_eq!(r.logins[0].urls, ["https://example.com/login"]);
    assert_eq!(r.logins[1].title, "example.org");
    assert_eq!(r.logins[2].password, "pw3");
}

#[test]
fn reordered_columns_are_found_by_name() {
    let r = import(EDGE).unwrap();
    let l = &r.logins[0];
    assert_eq!(
        (l.title.as_str(), l.username.as_str(), l.password.as_str()),
        ("Example", "alice", "pw1")
    );
    assert_eq!(l.urls, ["https://example.com"]);
}

#[test]
fn firefox_bom_and_times() {
    let r = import(FIREFOX).unwrap();
    assert_eq!(r.logins.len(), 2);
    let a = &r.logins[0];
    assert_eq!(a.title, "example.com");
    assert_eq!(
        (a.created_ms, a.modified_ms),
        (1_700_000_000_000, 1_700_000_002_000)
    );
    let b = &r.logins[1];
    assert_eq!(b.title, "other.test");
    assert_eq!((b.created_ms, b.modified_ms), (0, 0));
}

#[test]
fn apple_totp() {
    let r = import(APPLE).unwrap();
    assert_eq!(r.logins.len(), 2);
    assert!(r.logins[0].totp.is_some());
    assert_eq!(r.logins[0].notes, "a note");
    assert_eq!(r.logins[1].title, "example.org");
    assert_eq!(r.logins[1].totp, None);
}

#[test]
fn bom_is_stripped_everywhere() {
    let mut json = b"\xEF\xBB\xBF".to_vec();
    json.extend_from_slice(BW_JSON);
    assert_eq!(import(&json).unwrap().logins.len(), 3);
    let mut csv = b"\xEF\xBB\xBF".to_vec();
    csv.extend_from_slice(CHROME);
    assert_eq!(import(&csv).unwrap().logins.len(), 3);
}

#[test]
fn limits() {
    assert_eq!(
        import(&vec![b'a'; 64 * 1024 * 1024 + 1]).unwrap_err(),
        ImportError::TooLarge
    );

    let mut many = String::from("name,url,username,password\n");
    for _ in 0..100_001 {
        many.push_str("a,b,c,d\n");
    }
    assert_eq!(import(many.as_bytes()).unwrap_err(), ImportError::TooLarge);
    let items: Vec<Value> = (0..100_001).map(|_| json!({"type": 2})).collect();
    let doc = json!({"items": items}).to_string();
    assert_eq!(import(doc.as_bytes()).unwrap_err(), ImportError::TooLarge);

    let big = "x".repeat(MAX_FIELD + 1);
    let ok = "y".repeat(MAX_FIELD);
    let csv = format!("name,url,username,password\nbig,u,u,{big}\nok,u,u,{ok}\n");
    let r = import(csv.as_bytes()).unwrap();
    assert_eq!(r.skipped.too_large, 1);
    assert_eq!(r.logins.len(), 1);
    assert_eq!(r.logins[0].password.len(), MAX_FIELD);
}

#[test]
fn wrong_field_types_skip_only_that_entry() {
    let doc = json!({"items": [
        {"type": 1, "name": "ok", "login": {"username": "u", "password": "p"}},
        {"type": 1, "name": "bad", "login": {"uris": "nope"}},
        {"type": 1, "name": "bad2", "favorite": "yes"},
        {"type": "1", "name": "bad3"},
        "string item",
        {"type": 1, "name": "ok2", "login": null, "fields": [{"name": 3, "value": 4}]},
    ]})
    .to_string();
    let r = import(doc.as_bytes()).unwrap();
    assert_eq!(r.logins.len(), 1);
    assert_eq!(r.skipped.other_types, 5);
}

fn make_passkey(rp: &str, alg: i64) -> keylet_passkey::Passkey {
    let req = CreateRequest {
        rp_id: rp,
        user_handle: &[9, 8, 7, 6],
        user_name: "alice",
        user_display_name: "Alice A",
        algorithms: &[alg],
        client_data_hash: [0; 32],
        user_verified: true,
        user_verification_required: false,
    };
    keylet_passkey::create(&Caller::OsVerified, &req, 1_700_000_000_000)
        .unwrap()
        .0
}

fn b64u(b: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(b)
}

fn cred_json(p: &keylet_passkey::Passkey, id: &str) -> Value {
    json!({
        "credentialId": id, "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
        "keyValue": b64u(&p.export_private_key_pkcs8()), "rpId": "EXAMPLE.com",
        "userHandle": b64u(&p.user_handle), "userName": "alice", "userDisplayName": "Alice A",
        "counter": "0", "discoverable": "true", "creationDate": "2024-01-01T00:00:00.000Z"
    })
}

fn doc_with(creds: Vec<Value>) -> Vec<u8> {
    json!({"encrypted": false, "items": [{
        "type": 1, "name": "Passkey site", "login": {"username": "alice", "fido2Credentials": creds}
    }]})
    .to_string()
    .into_bytes()
}

fn assert_signs(login: &Login) {
    let pk = login.passkey.as_ref().expect("passkey imported");
    let hash = [7u8; 32];
    let a = keylet_passkey::get(&Caller::OsVerified, &pk.rp_id, pk, hash, true, false).unwrap();
    let vk = VerifyingKey::from_public_key_der(&pk.public_key_spki_der()).unwrap();
    let mut msg = a.authenticator_data.clone();
    msg.extend_from_slice(&hash);
    let sig = Signature::from_der(&a.signature).unwrap();
    vk.verify(&msg, &sig).unwrap();
}

#[test]
fn imported_passkey_signs_with_b64_and_guid_ids() {
    let p = make_passkey("example.com", -7);
    let b64_id = format!("b64.{}", b64u(&[1, 2, 3, 4]));
    let r = import(&doc_with(vec![cred_json(&p, &b64_id)])).unwrap();
    assert_eq!(r.skipped.passkeys_unsupported, 0);
    let l = &r.logins[0];
    assert_signs(l);
    let ip = l.passkey.as_ref().unwrap();
    assert_eq!(ip.credential_id, [1, 2, 3, 4]);
    assert_eq!(ip.rp_id, "example.com");
    assert_eq!(ip.user_handle, [9, 8, 7, 6]);
    assert_eq!(ip.created_ms, 1_704_067_200_000);
    assert_eq!(ip.public_key_spki_der(), p.public_key_spki_der());

    let guid = "00112233-4455-6677-8899-aabbccddeeff";
    let r = import(&doc_with(vec![cred_json(&p, guid)])).unwrap();
    assert_eq!(
        r.logins[0].passkey.as_ref().unwrap().credential_id,
        (0u8..16).map(|i| i * 0x11).collect::<Vec<_>>()
    );
    // Standard (padded) base64 keys are accepted too.
    let mut c = cred_json(&p, guid);
    c["keyValue"] = Value::String(data_encoding::BASE64.encode(&p.export_private_key_pkcs8()));
    assert_signs(&import(&doc_with(vec![c])).unwrap().logins[0]);
}

#[test]
fn unsupported_passkeys_keep_the_login() {
    let p = make_passkey("example.com", -7);
    let good = cred_json(&p, "00112233-4455-6677-8899-aabbccddeeff");
    let mut bad = [
        good.clone(),
        good.clone(),
        good.clone(),
        good.clone(),
        good.clone(),
    ];
    bad[0]["keyAlgorithm"] = json!("RSA");
    bad[1]["keyValue"] = json!("!!!");
    bad[2]["credentialId"] = json!("nonsense");
    bad[3]["rpId"] = json!("not a host");
    bad[4]["userHandle"] = json!(b64u(&[0u8; 65]));
    for b in bad {
        let r = import(&doc_with(vec![b])).unwrap();
        assert_eq!(r.logins.len(), 1);
        assert!(r.logins[0].passkey.is_none());
        assert_eq!(r.skipped.passkeys_unsupported, 1);
    }
    // Two credentials: the first is imported, the second counted.
    let r = import(&doc_with(vec![good.clone(), good])).unwrap();
    assert!(r.logins[0].passkey.is_some());
    assert_eq!(r.skipped.passkeys_unsupported, 1);
}

fn sample_logins() -> Vec<Login> {
    let mut a = Login::new("Example, Inc.", "alice", "p\"w,\r\n=1+1");
    a.urls = vec!["https://example.com".into(), "https://example.org/x".into()];
    a.notes = "line1\nline2, \"quoted\"".into();
    a.totp = Some("JBSWY3DPEHPK3PXP".into());
    a.favorite = true;
    let mut b = Login::new("Plain", "", "pw");
    b.urls = vec!["https://plain.test".into()];
    // A URI with a comma must come back whole (exported one per line).
    let mut c = Login::new("Comma", "carol", "pw");
    c.urls = vec![
        "https://comma.test/a,b".into(),
        "https://comma.test/c".into(),
    ];
    vec![a, b, c]
}

fn strip_volatile(mut l: Login) -> Login {
    l.created_ms = 0;
    l.modified_ms = 0;
    l
}

#[test]
fn csv_round_trip() {
    let logins = sample_logins();
    let out = export_csv(&logins);
    assert!(out.starts_with("folder,favorite,type,name,notes,fields,reprompt,login_uri,"));
    let r = import(out.as_bytes()).unwrap();
    assert_eq!(r.format, Format::BitwardenCsv);
    assert_eq!(r.skipped, Skipped::default());
    let back: Vec<Login> = r.logins.into_iter().map(strip_volatile).collect();
    assert_eq!(back, logins);
}

#[test]
fn json_round_trip_including_passkeys() {
    for alg in [-7, -8] {
        let mut logins = sample_logins();
        logins[1].passkey = Some(make_passkey("example.com", alg));
        logins[1].created_ms = 1_700_000_000_123;
        logins[1].modified_ms = 1_700_000_999_000;
        let out = export_bitwarden_json(&logins);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["encrypted"], json!(false));
        assert_eq!(
            v["items"][0]["login"]["uris"][1]["uri"],
            "https://example.org/x"
        );
        assert_eq!(v["items"][0]["notes"], "line1\nline2, \"quoted\"");
        assert_eq!(v["items"][1]["notes"], Value::Null);
        let cred = &v["items"][1]["login"]["fido2Credentials"][0];
        assert!(cred["credentialId"].as_str().unwrap().starts_with("b64."));
        assert_eq!(cred["counter"], "0");
        let r = import(out.as_bytes()).unwrap();
        assert_eq!(r.format, Format::BitwardenJson);
        assert_eq!(r.skipped, Skipped::default());
        assert_eq!(r.logins, logins);
        if alg == -7 {
            assert_signs(&r.logins[1]);
        }
    }
}

#[test]
fn trashed_state_survives_json_round_trip() {
    let mut l = Login::new("Gone", "u", "p");
    l.trashed_ms = Some(1_700_000_000_000);
    let r = import(export_bitwarden_json(&[l.clone()]).as_bytes()).unwrap();
    assert_eq!(r.logins, [l]);
}

#[test]
fn empty_exports_import_as_nothing() {
    let r = import(export_bitwarden_json(&[]).as_bytes()).unwrap();
    assert!(r.logins.is_empty());
    let r = import(export_csv(&[]).as_bytes()).unwrap();
    assert!(r.logins.is_empty());
}

#[test]
fn mistyped_bitwarden_dates_do_not_drop_the_login() {
    let json = r#"{"encrypted":false,"items":[{"type":1,"name":"Dated","creationDate":42,
        "revisionDate":{"x":1},"deletedDate":null,
        "login":{"username":"alice","password":"pw","uris":[{"uri":"https://example.com"}]}}]}"#;
    let r = import(json.as_bytes()).unwrap();
    assert_eq!(r.logins.len(), 1);
    assert_eq!(r.skipped, Skipped::default());
    let l = &r.logins[0];
    assert_eq!(
        (l.password.as_str(), l.created_ms, l.trashed_ms),
        ("pw", 0, None)
    );
}
