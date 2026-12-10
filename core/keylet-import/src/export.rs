//! Plain-text exports for moving out of Keylet. The output contains every password and passkey
//! key in the clear and is only for a user-requested export.

use crate::ExportReport;
use crate::time::format_rfc3339;
use data_encoding::BASE64URL_NOPAD;
use keylet_passkey::Algorithm;
use keylet_vault::fields::is_membership_field;
use keylet_vault::{Card, ExportBundle, ExportItem, Identity, ItemData, Login, Note, SshKey};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, Write};
use zeroize::{Zeroize, Zeroizing};

/// A writer into a zeroizing buffer that, when it must grow, copies into a bigger buffer and
/// wipes the old one (a plain `Vec` would leave the old allocation, secrets included, behind).
struct ZeroWriter(Zeroizing<Vec<u8>>);

impl Write for ZeroWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let need = self.0.len() + buf.len();
        if need > self.0.capacity() {
            let cap = need.max(self.0.capacity() * 2).max(4096);
            let mut bigger = Zeroizing::new(Vec::with_capacity(cap));
            bigger.extend_from_slice(&self.0);
            std::mem::swap(&mut self.0, &mut bigger);
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Wipes every string in a JSON tree.
fn scrub(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        Value::Object(o) => o.iter_mut().for_each(|(_, v)| scrub(v)),
        _ => {}
    }
}

fn date_or_null(ms: i64) -> Value {
    if ms == 0 {
        Value::Null
    } else {
        Value::String(format_rfc3339(ms))
    }
}

fn opt(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_owned())
    }
}

/// A GUID `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` from 16 bytes.
fn guid(id: &[u8; 16]) -> String {
    let h = data_encoding::HEXLOWER.encode(id);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// The members every Bitwarden item has.
fn envelope(
    kind: u8,
    title: &str,
    notes: &str,
    favorite: bool,
    times: (i64, i64, Option<i64>),
    folder: Option<&[u8; 16]>,
) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("type".into(), json!(kind));
    m.insert("reprompt".into(), json!(0));
    m.insert("name".into(), json!(title));
    m.insert("notes".into(), opt(notes));
    m.insert("favorite".into(), json!(favorite));
    m.insert(
        "folderId".into(),
        folder.map_or(Value::Null, |f| json!(guid(f))),
    );
    m.insert("collectionIds".into(), Value::Null);
    m.insert("organizationId".into(), Value::Null);
    m.insert("creationDate".into(), date_or_null(times.0));
    m.insert("revisionDate".into(), date_or_null(times.1));
    m.insert(
        "deletedDate".into(),
        times
            .2
            .map_or(Value::Null, |t| Value::String(format_rfc3339(t))),
    );
    m
}

fn login_value(l: &Login, folder: Option<&[u8; 16]>) -> Value {
    let uris: Vec<Value> = l
        .urls
        .iter()
        .map(|u| json!({"match": null, "uri": u}))
        .collect();
    let fido: Vec<Value> = l
        .passkey
        .iter()
        .map(|p| {
            let key = p.export_private_key_pkcs8();
            let (alg, curve) = match p.algorithm() {
                Algorithm::Es256 => ("ECDSA", "P-256"),
                Algorithm::EdDsa => ("EdDSA", "Ed25519"),
            };
            json!({
                "credentialId": format!("b64.{}", BASE64URL_NOPAD.encode(&p.credential_id)),
                "keyType": "public-key",
                "keyAlgorithm": alg,
                "keyCurve": curve,
                "keyValue": BASE64URL_NOPAD.encode(&key),
                "rpId": p.rp_id,
                "rpName": p.rp_id,
                "userHandle": BASE64URL_NOPAD.encode(&p.user_handle),
                "userName": p.user_name,
                "userDisplayName": p.user_display_name,
                "counter": "0",
                "discoverable": "true",
                "creationDate": format_rfc3339(p.created_ms),
            })
        })
        .collect();
    let mut m = envelope(
        1,
        &l.title,
        &l.notes,
        l.favorite,
        (l.created_ms, l.modified_ms, l.trashed_ms),
        folder,
    );
    m.insert(
        "login".into(),
        json!({
            "uris": uris,
            "username": l.username,
            "password": l.password,
            "totp": l.totp,
            "fido2Credentials": fido,
        }),
    );
    Value::Object(m)
}

fn note_value(n: &Note, folder: Option<&[u8; 16]>) -> Value {
    let c = &n.common;
    let mut m = envelope(
        2,
        &c.title,
        &c.notes,
        c.favorite,
        (c.created_ms, c.modified_ms, c.trashed_ms),
        folder,
    );
    m.insert("secureNote".into(), json!({"type": 0}));
    Value::Object(m)
}

fn card_value(k: &Card, folder: Option<&[u8; 16]>) -> Value {
    let c = &k.common;
    let mut m = envelope(
        3,
        &c.title,
        &c.notes,
        c.favorite,
        (c.created_ms, c.modified_ms, c.trashed_ms),
        folder,
    );
    m.insert(
        "card".into(),
        json!({
            "cardholderName": opt(&k.holder),
            "brand": opt(&k.effective_brand()),
            "number": opt(&k.number),
            "expMonth": k.expiry.month.map_or(Value::Null, |v| json!(v.to_string())),
            "expYear": k.expiry.year.map_or(Value::Null, |v| json!(v.to_string())),
            "code": opt(&k.code),
        }),
    );
    Value::Object(m)
}

fn identity_value(i: &Identity, folder: Option<&[u8; 16]>) -> Value {
    let c = &i.common;
    let mut m = envelope(
        4,
        &c.title,
        &c.notes,
        c.favorite,
        (c.created_ms, c.modified_ms, c.trashed_ms),
        folder,
    );
    m.insert(
        "identity".into(),
        json!({
            "title": opt(&i.name.title),
            "firstName": opt(&i.name.first),
            "middleName": opt(&i.name.middle),
            "lastName": opt(&i.name.last),
            "address1": opt(&i.address.line1),
            "address2": opt(&i.address.line2),
            "address3": opt(&i.address.line3),
            "city": opt(&i.address.city),
            "state": opt(&i.address.region),
            "postalCode": opt(&i.address.postal_code),
            "country": opt(&i.address.country),
            "company": opt(&i.company),
            "email": opt(&i.email),
            "phone": opt(&i.phone),
            "ssn": opt(&i.national_id),
            "username": opt(&i.username),
            "passportNumber": opt(&i.passport),
            "licenseNumber": opt(&i.license),
        }),
    );
    Value::Object(m)
}

fn ssh_value(k: &SshKey, folder: Option<&[u8; 16]>) -> Value {
    let c = &k.common;
    let mut m = envelope(
        5,
        &c.title,
        &c.notes,
        c.favorite,
        (c.created_ms, c.modified_ms, c.trashed_ms),
        folder,
    );
    m.insert(
        "sshKey".into(),
        json!({
            "privateKey": k.private_key,
            "publicKey": k.public_key,
            "keyFingerprint": k.info().map(|i| i.fingerprint),
        }),
    );
    Value::Object(m)
}

fn item_value(d: &ItemData, folder: Option<&[u8; 16]>) -> Value {
    match d {
        ItemData::Login(l) => login_value(l, folder),
        ItemData::Note(n) => note_value(n, folder),
        ItemData::Card(c) => card_value(c, folder),
        ItemData::Identity(i) => identity_value(i, folder),
        ItemData::SshKey(k) => ssh_value(k, folder),
    }
}

/// Fields this version does not know (membership fields are not "unknown": they are the
/// collections, reported separately).
fn has_unknown_fields(d: &ItemData) -> bool {
    d.extra().iter().any(|(k, _)| !is_membership_field(*k))
}

/// A Bitwarden JSON export and what it holds and left out.
#[derive(Debug)]
pub struct BitwardenExport {
    /// The file.
    pub json: Zeroizing<String>,
    /// What was written and left out.
    pub report: ExportReport,
}

/// Exports every live item of the bundle as a Bitwarden unencrypted JSON file, pretty-printed:
/// `{"encrypted":false,"folders":[…],"items":[…]}`. Each collection is a folder; an item in
/// several collections gets the first by sidebar order as `folderId`, and the report counts the
/// memberships Bitwarden cannot hold. Passkeys go into `fido2Credentials` with their PKCS#8
/// private key; fields this version does not know are not written, and the report counts the
/// items that carry any (so does a secret one: `extra` never reaches a plain-text file). Dates
/// are `null` when 0. Every intermediate copy of a secret that this function owns (the JSON tree,
/// the output buffer while it grows) is zeroized; short-lived temporaries inside `serde_json`
/// and the `json!` macro are the copies it cannot reach.
#[must_use]
pub fn export_bitwarden_json_bundle(bundle: &ExportBundle) -> BitwardenExport {
    let mut report = ExportReport {
        collections: u32::try_from(bundle.collections.len()).unwrap_or(u32::MAX),
        trashed_left_out: bundle.trashed_items + bundle.trashed_collections,
        ..ExportReport::default()
    };
    let folders: Vec<Value> = bundle
        .collections
        .iter()
        .map(|(id, c)| json!({"id": guid(id), "name": c.name}))
        .collect();
    let items: Vec<Value> = bundle
        .items
        .iter()
        .map(|it| {
            report.count(&it.data);
            report.memberships_left_out +=
                u32::try_from(it.collections.len().saturating_sub(1)).unwrap_or(u32::MAX);
            report.unknown_fields_left_out += u32::from(has_unknown_fields(&it.data));
            item_value(&it.data, it.collections.first())
        })
        .collect();
    let mut doc = json!({"encrypted": false, "folders": folders, "items": items});
    let mut out = ZeroWriter(Zeroizing::new(Vec::new()));
    let ok = serde_json::to_writer_pretty(&mut out, &doc).is_ok();
    scrub(&mut doc);
    let json = if ok {
        let bytes = std::mem::take(&mut *out.0);
        // serde_json only writes UTF-8, so this cannot fail.
        Zeroizing::new(String::from_utf8(bytes).unwrap_or_default())
    } else {
        Zeroizing::new(String::new())
    };
    BitwardenExport { json, report }
}

/// Exports `logins` as a Bitwarden unencrypted JSON file with no folders: the logins-only form
/// of [`export_bitwarden_json_bundle`].
#[must_use]
pub fn export_bitwarden_json(logins: &[Login]) -> Zeroizing<String> {
    let bundle = ExportBundle {
        items: logins
            .iter()
            .map(|l| ExportItem {
                id: [0; 16],
                data: ItemData::Login(l.clone()),
                collections: Vec::new(),
            })
            .collect(),
        ..ExportBundle::default()
    };
    export_bitwarden_json_bundle(&bundle).json
}

const CSV_HEADER: &str = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp";

fn csv_field(out: &mut String, f: &str) {
    let needs = f.contains([',', '"', '\r', '\n']) || f.starts_with(' ') || f.ends_with(' ');
    if !needs {
        out.push_str(f);
        return;
    }
    out.push('"');
    for c in f.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

/// A Bitwarden CSV export and what it holds and left out.
#[derive(Debug)]
pub struct CsvExport {
    /// The file.
    pub csv: Zeroizing<String>,
    /// What was written and left out.
    pub report: ExportReport,
}

/// The text length of an item's row, an upper bound for the buffer.
fn row_text_len(d: &ItemData, folder: usize) -> usize {
    match d {
        ItemData::Login(l) => {
            folder
                + l.title.len()
                + l.notes.len()
                + l.username.len()
                + l.password.len()
                + l.totp.as_ref().map_or(0, String::len)
                + l.urls.iter().map(|u| u.len() + 1).sum::<usize>()
        }
        ItemData::Note(n) => folder + n.common.title.len() + n.common.notes.len(),
        _ => 0,
    }
}

/// Exports the logins and notes of the bundle in the Bitwarden CSV layout: a header row, then
/// one row each, `login_uri` being the URLs joined with `,`, fields quoted per RFC 4180 and rows
/// ended with CRLF. The `folder` column is the item's first collection by sidebar order. Cards,
/// identities and SSH keys have no CSV form: the report counts them as left out, with the
/// memberships beyond the first, the passkeys, the custom fields and the fields this version does
/// not know. Values are written verbatim: no formula-escaping (a leading `=`, `+`, `-` or `@` is
/// left alone), because that would corrupt passwords; open the file in a spreadsheet at your own
/// risk.
#[must_use]
pub fn export_csv_bundle(bundle: &ExportBundle) -> CsvExport {
    let names: HashMap<[u8; 16], &str> = bundle
        .collections
        .iter()
        .map(|(id, c)| (*id, c.name.as_str()))
        .collect();
    let folder_of = |it: &ExportItem| -> &str {
        it.collections
            .first()
            .and_then(|c| names.get(c))
            .copied()
            .unwrap_or("")
    };
    let mut report = ExportReport {
        collections: 0,
        trashed_left_out: bundle.trashed_items + bundle.trashed_collections,
        ..ExportReport::default()
    };
    // Upper bound of the output (every field fully quoted), so the buffer never reallocates and
    // leaves an unwiped copy behind.
    let bound = CSV_HEADER.len()
        + 2
        + bundle
            .items
            .iter()
            .map(|it| 2 * row_text_len(&it.data, folder_of(it).len()) + 64)
            .sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(bound));
    out.push_str(CSV_HEADER);
    out.push_str("\r\n");
    for it in &bundle.items {
        report.unknown_fields_left_out += u32::from(has_unknown_fields(&it.data));
        let folder = folder_of(it);
        let cells: [&str; 11] = match &it.data {
            ItemData::Login(l) => {
                report.logins += 1;
                report.passkeys_left_out += u32::from(l.passkey.is_some());
                // Comma-separated like Bitwarden, unless a URI holds a comma (then one per line).
                let sep = if l.urls.iter().any(|u| u.contains(',')) {
                    "\n"
                } else {
                    ","
                };
                let uris = Zeroizing::new(l.urls.join(sep));
                let cells = [
                    folder,
                    if l.favorite { "1" } else { "" },
                    "login",
                    &l.title,
                    &l.notes,
                    "",
                    "0",
                    &uris,
                    &l.username,
                    &l.password,
                    l.totp.as_deref().unwrap_or(""),
                ];
                write_row(&mut out, &cells);
                report.memberships_left_out +=
                    u32::try_from(it.collections.len().saturating_sub(1)).unwrap_or(u32::MAX);
                continue;
            }
            ItemData::Note(n) => {
                report.notes += 1;
                [
                    folder,
                    if n.common.favorite { "1" } else { "" },
                    "note",
                    &n.common.title,
                    &n.common.notes,
                    "",
                    "0",
                    "",
                    "",
                    "",
                    "",
                ]
            }
            _ => {
                report.items_left_out += 1;
                continue;
            }
        };
        write_row(&mut out, &cells);
        report.memberships_left_out +=
            u32::try_from(it.collections.len().saturating_sub(1)).unwrap_or(u32::MAX);
    }
    CsvExport { csv: out, report }
}

fn write_row(out: &mut String, cells: &[&str; 11]) {
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_field(out, c);
    }
    out.push_str("\r\n");
}

/// Exports `logins` in the Bitwarden CSV layout with no folders: the logins-only form of
/// [`export_csv_bundle`].
#[must_use]
pub fn export_csv(logins: &[Login]) -> Zeroizing<String> {
    let bundle = ExportBundle {
        items: logins
            .iter()
            .map(|l| ExportItem {
                id: [0; 16],
                data: ItemData::Login(l.clone()),
                collections: Vec::new(),
            })
            .collect(),
        ..ExportBundle::default()
    };
    export_csv_bundle(&bundle).csv
}
