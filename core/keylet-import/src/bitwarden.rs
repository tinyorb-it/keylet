//! Bitwarden unencrypted JSON export.

use crate::entry::{Draft, b64_decode};
use crate::time::parse_rfc3339;
use crate::{Format, ImportError, MAX_ENTRIES, MAX_FIELD, Skipped};
use keylet_passkey::{Algorithm, Passkey};
use keylet_vault::Login;
use serde_json::{Map, Value};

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

pub(crate) fn parse(v: &Value, skipped: &mut Skipped) -> Result<Vec<Login>, ImportError> {
    let items = items(v).ok_or(ImportError::Unrecognized)?;
    if items.len() > MAX_ENTRIES {
        return Err(ImportError::TooLarge);
    }
    let mut logins = Vec::new();
    for item in items {
        let Some(o) = item.as_object() else {
            skipped.other_types += 1;
            continue;
        };
        match o.get("type").and_then(Value::as_i64) {
            Some(1) => match login_item(o, skipped) {
                Ok(l) => logins.extend(l),
                Err(Bad) => skipped.other_types += 1,
            },
            Some(2) => skipped.notes += 1,
            Some(3) => skipped.cards += 1,
            Some(4) => skipped.identities += 1,
            Some(5) => skipped.ssh_keys += 1,
            _ => skipped.other_types += 1,
        }
    }
    Ok(logins)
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
