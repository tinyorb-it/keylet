//! Bitwarden unencrypted JSON export.

use crate::entry::{Collections, Draft, accept, b64_decode, notes_with_fields};
use crate::time::parse_rfc3339;
use crate::{Format, ImportError, Imported, MAX_ENTRIES, MAX_FIELD, Skipped};
use keylet_passkey::{Algorithm, Passkey};
use keylet_vault::{
    Card, CardExpiry, Identity, ItemData, Login, Note, SshKey, normalize_card_number,
};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// An entry with a wrongly typed known field.
struct Bad;

type Obj = Map<String, Value>;

fn items(v: &Value) -> Option<&Vec<Value>> {
    v.get("items")?.as_array()
}

pub(crate) fn detect(v: &Value) -> Result<Format, ImportError> {
    let Some(obj) = v.as_object() else {
        return Err(ImportError::Unrecognized);
    };
    if obj.get("encrypted") == Some(&Value::Bool(true)) {
        if obj.get("passwordProtected") == Some(&Value::Bool(true)) {
            return Ok(Format::BitwardenJsonProtected);
        }
        return Err(ImportError::EncryptedBitwarden {
            password_protected: false,
        });
    }
    if items(v).is_some() {
        Ok(Format::BitwardenJson)
    } else {
        Err(ImportError::Unrecognized)
    }
}

fn opt_str<'a>(o: &'a Obj, k: &str) -> Result<Option<&'a str>, Bad> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(Bad),
    }
}

fn str_or_empty(o: &Obj, k: &str) -> Result<String, Bad> {
    Ok(opt_str(o, k)?.unwrap_or("").to_owned())
}

fn opt_array<'a>(o: &'a Obj, k: &str) -> Result<&'a [Value], Bad> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(Bad),
    }
}

fn as_obj(v: &Value) -> Result<&Obj, Bad> {
    v.as_object().ok_or(Bad)
}

/// A date is cosmetic: a missing, mistyped or unparsable one is just absent, never a reason
/// to drop the login.
#[allow(clippy::unnecessary_wraps)]
fn date(o: &Obj, k: &str) -> Result<Option<i64>, Bad> {
    Ok(o.get(k).and_then(Value::as_str).and_then(parse_rfc3339))
}

/// A GUID `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` as its 16 bytes in the order written.
fn guid_bytes(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() != 36 || ![8, 13, 18, 23].iter().all(|i| b[*i] == b'-') {
        return None;
    }
    let hex: Vec<u8> = b.iter().copied().filter(|c| *c != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    hex.chunks(2)
        .map(|p| {
            let h = std::str::from_utf8(p).ok()?;
            if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            u8::from_str_radix(h, 16).ok()
        })
        .collect()
}

fn credential_id(s: &str) -> Option<Vec<u8>> {
    match s.strip_prefix("b64.") {
        Some(rest) => b64_decode(rest).map(|z| z.to_vec()),
        None => guid_bytes(s),
    }
}

/// One `fido2Credentials` entry as a passkey; `None` when unsupported or invalid.
fn passkey(c: &Value, fallback_ms: i64) -> Option<Passkey> {
    let c = c.as_object()?;
    let get = |k: &str| c.get(k).and_then(Value::as_str);
    let algorithm = match (get("keyType")?, get("keyAlgorithm")?, get("keyCurve")?) {
        ("public-key", "ECDSA", "P-256") => Algorithm::Es256,
        ("public-key", "EdDSA", "Ed25519") => Algorithm::EdDsa,
        _ => return None,
    };
    let key = b64_decode(get("keyValue")?)?;
    let created = get("creationDate")
        .and_then(parse_rfc3339)
        .unwrap_or(fallback_ms);
    let user_name = get("userName").unwrap_or("");
    let display = get("userDisplayName").unwrap_or("");
    if user_name.len() > MAX_FIELD || display.len() > MAX_FIELD {
        return None;
    }
    let p = Passkey::from_pkcs8(
        credential_id(get("credentialId")?)?,
        get("rpId")?,
        b64_decode(get("userHandle")?)?.to_vec(),
        user_name,
        display,
        &key,
        created,
    )
    .ok()?;
    (p.algorithm() == algorithm).then_some(p)
}

fn login_item(o: &Obj, skipped: &mut Skipped) -> Result<Option<Login>, Bad> {
    let mut d = Draft::new(str_or_empty(o, "name")?, String::new(), String::new());
    d.notes = str_or_empty(o, "notes")?;
    d.favorite = match o.get("favorite") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Bad),
    };
    d.created_ms = date(o, "creationDate")?.unwrap_or(0);
    d.modified_ms = date(o, "revisionDate")?.unwrap_or(0);
    d.trashed_ms = date(o, "deletedDate")?;
    for f in opt_array(o, "fields")? {
        let f = as_obj(f)?;
        let kind = match f.get("type") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_i64().ok_or(Bad)?,
        };
        let (name, value) = (str_or_empty(f, "name")?, str_or_empty(f, "value")?);
        if kind != 3 && !(name.is_empty() && value.is_empty()) {
            let mut line = name;
            line.push_str(": ");
            line.push_str(&value);
            d.fields.push(line);
        }
    }
    let mut credentials: &[Value] = &[];
    match o.get("login") {
        None | Some(Value::Null) => {}
        Some(l) => {
            let l = as_obj(l)?;
            d.username = str_or_empty(l, "username")?;
            d.password = str_or_empty(l, "password")?;
            d.totp = opt_str(l, "totp")?.map(str::to_owned);
            for u in opt_array(l, "uris")? {
                if let Some(uri) = opt_str(as_obj(u)?, "uri")?.filter(|u| !u.is_empty()) {
                    d.urls.push(uri.to_owned());
                }
            }
            credentials = opt_array(l, "fido2Credentials")?;
        }
    }
    if let Some(first) = credentials.first() {
        d.passkey = passkey(first, d.created_ms);
        if d.passkey.is_none() {
            skipped.passkeys_unsupported += 1;
        }
        skipped.passkeys_unsupported += u32::try_from(credentials.len() - 1).unwrap_or(u32::MAX);
    }
    Ok(d.finish(skipped))
}

/// The fields every Bitwarden item type shares.
struct Base {
    title: String,
    notes: String,
    favorite: bool,
    created_ms: i64,
    modified_ms: i64,
    trashed_ms: Option<i64>,
    fields: Vec<String>,
}

fn base(o: &Obj) -> Result<Base, Bad> {
    let favorite = match o.get("favorite") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Bad),
    };
    let mut fields = Vec::new();
    for f in opt_array(o, "fields")? {
        let f = as_obj(f)?;
        let kind = match f.get("type") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_i64().ok_or(Bad)?,
        };
        let (name, value) = (str_or_empty(f, "name")?, str_or_empty(f, "value")?);
        if kind != 3 && !(name.is_empty() && value.is_empty()) {
            let mut line = name;
            line.push_str(": ");
            line.push_str(&value);
            fields.push(line);
        }
    }
    Ok(Base {
        title: str_or_empty(o, "name")?,
        notes: str_or_empty(o, "notes")?,
        favorite,
        created_ms: date(o, "creationDate")?.unwrap_or(0),
        modified_ms: date(o, "revisionDate")?.unwrap_or(0),
        trashed_ms: date(o, "deletedDate")?,
        fields,
    })
}

impl Base {
    /// Fills the shared fields of a non-login item; the custom fields join the notes.
    fn apply(mut self, c: &mut keylet_vault::Common, fallback_title: &str) {
        notes_with_fields(&mut self.notes, &self.fields);
        if self.title.is_empty() {
            fallback_title.clone_into(&mut self.title);
        }
        c.title = std::mem::take(&mut self.title);
        c.notes = std::mem::take(&mut self.notes);
        c.favorite = self.favorite;
        c.created_ms = self.created_ms;
        c.modified_ms = self.modified_ms;
        c.trashed_ms = self.trashed_ms;
    }
}

fn sub<'a>(o: &'a Obj, k: &str) -> Result<Option<&'a Obj>, Bad> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => as_obj(v).map(Some),
    }
}

fn note_item(o: &Obj) -> Result<Note, Bad> {
    let b = base(o)?;
    let mut n = Note::new("", "");
    b.apply(&mut n.common, "Imported note");
    Ok(n)
}

/// A month 1 to 12 or a four-digit year in Bitwarden's string form; `None` when empty or
/// unusable (the second field of the pair says whether a non-empty value was dropped).
fn number<T: std::str::FromStr + PartialOrd>(s: &str, lo: T, hi: T) -> (Option<T>, bool) {
    let s = s.trim();
    if s.is_empty() {
        return (None, false);
    }
    match s.parse::<T>() {
        Ok(n) if n >= lo && n <= hi => (Some(n), false),
        _ => (None, true),
    }
}

fn card_item(o: &Obj, skipped: &mut Skipped) -> Result<Card, Bad> {
    let b = base(o)?;
    let mut c = Card::new("");
    b.apply(&mut c.common, "Imported card");
    if let Some(k) = sub(o, "card")? {
        c.holder = str_or_empty(k, "cardholderName")?;
        c.brand = str_or_empty(k, "brand")?;
        c.number = normalize_card_number(&str_or_empty(k, "number")?);
        c.code = str_or_empty(k, "code")?;
        let (month, m_bad) = number::<u8>(&str_or_empty(k, "expMonth")?, 1, 12);
        let (year, y_bad) = number::<u16>(&str_or_empty(k, "expYear")?, 1000, 9999);
        c.expiry = CardExpiry { month, year };
        skipped.fields_dropped += u32::from(m_bad) + u32::from(y_bad);
    }
    Ok(c)
}

fn identity_item(o: &Obj) -> Result<Identity, Bad> {
    let b = base(o)?;
    let mut i = Identity::new("");
    b.apply(&mut i.common, "Imported identity");
    if let Some(k) = sub(o, "identity")? {
        let s = |n: &str| str_or_empty(k, n);
        i.name.title = s("title")?;
        i.name.first = s("firstName")?;
        i.name.middle = s("middleName")?;
        i.name.last = s("lastName")?;
        i.address.line1 = s("address1")?;
        i.address.line2 = s("address2")?;
        i.address.line3 = s("address3")?;
        i.address.city = s("city")?;
        i.address.region = s("state")?;
        i.address.postal_code = s("postalCode")?;
        i.address.country = s("country")?;
        i.email = s("email")?;
        i.phone = s("phone")?;
        i.company = s("company")?;
        i.username = s("username")?;
        i.national_id = s("ssn")?;
        i.passport = s("passportNumber")?;
        i.license = s("licenseNumber")?;
    }
    Ok(i)
}

fn ssh_item(o: &Obj) -> Result<SshKey, Bad> {
    let b = base(o)?;
    let mut k = SshKey::new("");
    b.apply(&mut k.common, "Imported SSH key");
    if let Some(s) = sub(o, "sshKey")? {
        k.private_key = str_or_empty(s, "privateKey")?;
        k.public_key = str_or_empty(s, "publicKey")?;
    }
    Ok(k)
}

fn is_blank(d: &ItemData) -> bool {
    match d {
        ItemData::Note(n) => n.common.notes.is_empty() && n.common.title == "Imported note",
        ItemData::Card(c) => {
            c.holder.is_empty()
                && c.number.is_empty()
                && c.code.is_empty()
                && c.expiry == CardExpiry::default()
                && c.common.notes.is_empty()
                && c.common.title == "Imported card"
        }
        ItemData::Identity(i) => {
            i.is_blank() && i.common.notes.is_empty() && i.common.title == "Imported identity"
        }
        _ => false,
    }
}

/// Maps the ids of `folders[]` and `collections[]` to indexes in `out`.
fn declared(v: &Value, key: &str, out: &mut Collections, ids: &mut HashMap<String, usize>) {
    let Some(list) = v.get(key).and_then(Value::as_array) else {
        return;
    };
    for f in list {
        let Some(o) = f.as_object() else { continue };
        let (Some(id), Some(name)) = (
            o.get("id").and_then(Value::as_str),
            o.get("name").and_then(Value::as_str),
        ) else {
            continue;
        };
        if let Some(i) = out.intern(name) {
            ids.insert(id.to_owned(), i);
        }
    }
}

/// The collections an item joins: its folder and its organisation collections.
fn memberships(o: &Obj, ids: &HashMap<String, usize>) -> Vec<usize> {
    let mut m: Vec<usize> = Vec::new();
    let folder = o.get("folderId").and_then(Value::as_str);
    let listed = o
        .get("collectionIds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    for id in folder.into_iter().chain(listed) {
        if let Some(i) = ids.get(id)
            && !m.contains(i)
        {
            m.push(*i);
        }
    }
    m
}

pub(crate) fn parse(v: &Value, skipped: &mut Skipped) -> Result<Imported, ImportError> {
    let items = items(v).ok_or(ImportError::Unrecognized)?;
    if items.len() > MAX_ENTRIES {
        return Err(ImportError::TooLarge);
    }
    let mut collections = Collections::default();
    let mut ids = HashMap::new();
    declared(v, "folders", &mut collections, &mut ids);
    declared(v, "collections", &mut collections, &mut ids);
    let mut out = Imported::of_logins(Format::BitwardenJson, Vec::new(), Skipped::default());
    for item in items {
        let Some(o) = item.as_object() else {
            skipped.other_types += 1;
            continue;
        };
        let joins = memberships(o, &ids);
        let kind = o.get("type").and_then(Value::as_i64);
        let data = match kind {
            Some(1) => match login_item(o, skipped) {
                Ok(l) => {
                    if let Some(l) = l {
                        out.logins.push(l);
                        out.login_collections.push(joins);
                    }
                    continue;
                }
                Err(Bad) => {
                    skipped.other_types += 1;
                    continue;
                }
            },
            Some(2) => note_item(o).map(ItemData::Note),
            Some(3) => card_item(o, skipped).map(ItemData::Card),
            Some(4) => identity_item(o).map(ItemData::Identity),
            Some(5) => ssh_item(o).map(ItemData::SshKey),
            _ => Err(Bad),
        };
        let Ok(data) = data else {
            skipped.other_types += 1;
            continue;
        };
        if is_blank(&data) {
            skipped.empty += 1;
            continue;
        }
        if let Some(d) = accept(data, skipped) {
            out.items.push(d);
            out.item_collections.push(joins);
        }
    }
    out.collections = collections.into_vec();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_parsing() {
        let g = guid_bytes("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(g, (0u8..16).map(|i| i * 0x11).collect::<Vec<_>>());
        assert!(guid_bytes("00112233-4455-6677-8899-aabbccddeef").is_none());
        assert!(guid_bytes("0011223344556677-8899-aabbccddeeff----").is_none());
        assert!(guid_bytes("0011223g-4455-6677-8899-aabbccddeeff").is_none());
        assert!(guid_bytes("+0112233-4455-6677-8899-aabbccddeeff").is_none());
    }
}
