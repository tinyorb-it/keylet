//! The `.keylet` encrypted archive (`docs/CRYPTO.md` §11).
//!
//! File = `"KEYLETX1" ‖ salt[16] ‖ m_kib u32 BE ‖ t u32 BE ‖ p u32 BE ‖ export_id[16] ‖
//! Envelope(0x07, EK, cbor)`, with `EK = Argon2id(NFKC(password), salt, params)` and the envelope
//! AAD `"keylet/v1/export" ‖ export_id`. The plaintext is a canonical CBOR map
//! `{0: 1, 1: created_ms, 2: [item, …]}` whose items use the ADR 0003 §4 field ids.

use crate::entry::accept;
use crate::{
    ExportReport, Format, ImportError, Imported, MAX_ENTRIES, MAX_FIELD, MAX_INPUT, Skipped,
};
use keylet_cbor::Value;
use keylet_crypto::{KdfParams, Kind, aad, derive_export_key, open, random_bytes, seal};
use keylet_passkey::Passkey;
use keylet_vault::{Collection, ExportBundle, ItemData, Login, fields as vault_fields};
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

/// The file magic.
pub(crate) const MAGIC: &[u8; 8] = b"KEYLETX1";
/// Bytes before the envelope: magic, salt, three parameters, export id.
const HEADER_LEN: usize = 8 + 16 + 12 + 16;
/// The logins-only payload version.
const FORMAT_VERSION: i128 = 1;
/// The payload version with every item type and collections.
const FORMAT_VERSION_2: i128 = 2;
/// Shortest accepted export password, in characters.
const MIN_PASSWORD_CHARS: usize = 10;
/// Lowest accepted zxcvbn score for an export password.
const MIN_PASSWORD_SCORE: u8 = 3;

// ADR 0003 §4 field ids.
const F_TYPE: u64 = 0;
const F_FAVORITE: u64 = 1;
const F_TRASHED: u64 = 2;
const F_CREATED: u64 = 3;
const F_MODIFIED: u64 = 4;
const F_TITLE: u64 = 16;
const F_USERNAME: u64 = 17;
const F_PASSWORD: u64 = 18;
const F_URLS: u64 = 19;
const F_NOTES: u64 = 20;
const F_TOTP: u64 = 21;
const F_PASSKEY: u64 = 22;
const KNOWN: [u64; 12] = [
    F_TYPE, F_FAVORITE, F_TRASHED, F_CREATED, F_MODIFIED, F_TITLE, F_USERNAME, F_PASSWORD, F_URLS,
    F_NOTES, F_TOTP, F_PASSKEY,
];

fn key(n: u64) -> Value {
    Value::Int(i128::from(n))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn item_value(l: &Login) -> Value {
    let mut m = vec![
        (key(F_TYPE), Value::Int(0)),
        (key(F_FAVORITE), Value::Bool(l.favorite)),
        (key(F_CREATED), Value::Int(i128::from(l.created_ms))),
        (key(F_MODIFIED), Value::Int(i128::from(l.modified_ms))),
        (key(F_TITLE), text(&l.title)),
        (key(F_USERNAME), text(&l.username)),
        (key(F_PASSWORD), text(&l.password)),
        (
            key(F_URLS),
            Value::Array(l.urls.iter().map(|u| text(u)).collect()),
        ),
        (key(F_NOTES), text(&l.notes)),
    ];
    if let Some(t) = l.trashed_ms {
        m.push((key(F_TRASHED), Value::Int(i128::from(t))));
    }
    if let Some(t) = &l.totp {
        m.push((key(F_TOTP), text(t)));
    }
    if let Some(p) = &l.passkey {
        m.push((key(F_PASSKEY), p.to_cbor()));
    }
    for (k, v) in &l.extra {
        // A key-22 value the passkey parser rejected is written back; a decodable passkey is
        // written from `l.passkey` instead. Known ids are never duplicated.
        let known = KNOWN.contains(k);
        if !known || (*k == F_PASSKEY && l.passkey.is_none()) {
            m.push((key(*k), v.clone()));
        }
    }
    Value::Map(m)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn check_password(password: &str) -> Result<(), ImportError> {
    if password.chars().count() < MIN_PASSWORD_CHARS
        || keylet_gen::estimate_strength(password).score < MIN_PASSWORD_SCORE
    {
        return Err(ImportError::WeakPassword);
    }
    Ok(())
}

/// Writes `logins` as an encrypted `.keylet` archive under the export `password`, using
/// [`KdfParams::EXPORT`]. The file is ciphertext; the type is zeroizing only for uniformity.
///
/// # Errors
/// [`ImportError::WeakPassword`] unless the password has at least 10 characters and a zxcvbn
/// score of 3 or more, [`ImportError::TooLarge`] for more than [`MAX_ENTRIES`] logins, and
/// [`ImportError::Malformed`] if the system RNG or the key derivation fails.
pub fn export_keylet(logins: &[Login], password: &str) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    export_keylet_with(logins, password, KdfParams::EXPORT)
}

pub(crate) fn export_keylet_with(
    logins: &[Login],
    password: &str,
    params: KdfParams,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    check_password(password)?;
    if logins.len() > MAX_ENTRIES {
        return Err(ImportError::TooLarge);
    }
    let root = Value::Map(vec![
        (key(0), Value::Int(FORMAT_VERSION)),
        (key(1), Value::Int(i128::from(now_ms()))),
        (
            key(2),
            Value::Array(logins.iter().map(item_value).collect()),
        ),
    ]);
    seal_archive(root, password, params)
}

fn seal_archive(
    mut root: Value,
    password: &str,
    params: KdfParams,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let rng = |_| ImportError::Malformed("random source failed");
    let salt: [u8; 16] = random_bytes().map_err(rng)?;
    let export_id: [u8; 16] = random_bytes().map_err(rng)?;
    let ek = derive_export_key(password, &salt, params)
        .map_err(|_| ImportError::Malformed("key derivation failed"))?;
    let plain = Zeroizing::new(keylet_cbor::encode(&root));
    root.zeroize();
    let sealed = seal(Kind::Export, &ek, 0, &plain, &aad::export(&export_id))
        .map_err(|_| ImportError::Malformed("encryption failed"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&params.m_kib.to_be_bytes());
    out.extend_from_slice(&params.t.to_be_bytes());
    out.extend_from_slice(&params.p.to_be_bytes());
    out.extend_from_slice(&export_id);
    out.extend_from_slice(&sealed);
    Ok(Zeroizing::new(out))
}

/// Replaces an item map's membership fields with the live ones (`m(c) = true` per collection).
fn with_memberships(mut v: Value, collections: &[[u8; 16]]) -> Value {
    if let Value::Map(m) = &mut v {
        m.retain(|(k, _)| !matches!(k, Value::Int(n) if u64::try_from(*n).is_ok_and(vault_fields::is_membership_field)));
        for c in collections {
            m.push((key(vault_fields::membership_field(c)), Value::Bool(true)));
        }
    }
    v
}

fn bundle_item_value(data: &ItemData, collections: &[[u8; 16]]) -> Value {
    let v = match data {
        ItemData::Login(l) => item_value(l),
        other => Value::Map(
            other
                .to_fields()
                .into_iter()
                .map(|(k, v)| (key(k), v))
                .collect(),
        ),
    };
    with_memberships(v, collections)
}

fn collection_value(id: &[u8; 16], c: &Collection) -> Value {
    let mut m = vec![
        (key(F_CREATED), Value::Int(i128::from(c.created_ms))),
        (key(F_MODIFIED), Value::Int(i128::from(c.modified_ms))),
        (key(F_TITLE), text(&c.name)),
        (key(64), text(&c.icon)),
        (key(65), text(&c.color)),
    ];
    if !c.sort_key.is_empty() {
        m.push((key(66), text(&c.sort_key)));
    }
    Value::Map(vec![
        (key(0), Value::Bytes(id.to_vec())),
        (key(1), Value::Map(m)),
    ])
}

/// Writes every live item of every type, and the collections, as a version-2 `.keylet` archive
/// under the export `password`, using [`KdfParams::EXPORT`]. Returns the file and what it holds
/// (a `.keylet` archive leaves nothing out except trashed entries, which it counts).
///
/// # Errors
/// As [`export_keylet`].
pub fn export_keylet_bundle(
    bundle: &ExportBundle,
    password: &str,
) -> Result<(Zeroizing<Vec<u8>>, ExportReport), ImportError> {
    export_keylet_bundle_with(bundle, password, KdfParams::EXPORT)
}

pub(crate) fn export_keylet_bundle_with(
    bundle: &ExportBundle,
    password: &str,
    params: KdfParams,
) -> Result<(Zeroizing<Vec<u8>>, ExportReport), ImportError> {
    check_password(password)?;
    if bundle.items.len() > MAX_ENTRIES {
        return Err(ImportError::TooLarge);
    }
    let mut report = ExportReport {
        trashed_left_out: bundle.trashed_items + bundle.trashed_collections,
        collections: u32::try_from(bundle.collections.len()).unwrap_or(u32::MAX),
        ..ExportReport::default()
    };
    let items: Vec<Value> = bundle
        .items
        .iter()
        .map(|it| {
            report.count(&it.data);
            bundle_item_value(&it.data, &it.collections)
        })
        .collect();
    let collections: Vec<Value> = bundle
        .collections
        .iter()
        .map(|(id, c)| collection_value(id, c))
        .collect();
    let root = Value::Map(vec![
        (key(0), Value::Int(FORMAT_VERSION_2)),
        (key(1), Value::Int(i128::from(now_ms()))),
        (key(2), Value::Array(items)),
        (key(3), Value::Array(collections)),
    ]);
    seal_archive(root, password, params).map(|bytes| (bytes, report))
}

/// Largest Argon2 memory (KiB) an imported archive may ask for: twice [`KdfParams::EXPORT`].
const IMPORT_MAX_M_KIB: u32 = 2 * KdfParams::EXPORT.m_kib;
/// Largest Argon2 pass count an imported archive may ask for: twice [`KdfParams::EXPORT`].
const IMPORT_MAX_T: u32 = 2 * KdfParams::EXPORT.t;
/// Largest Argon2 lane count an imported archive may ask for: twice [`KdfParams::EXPORT`].
const IMPORT_MAX_P: u32 = 2 * KdfParams::EXPORT.p;

/// Reads an encrypted `.keylet` archive.
///
/// # Errors
/// [`ImportError::TooLarge`], [`ImportError::Malformed`] (short file, KDF parameters outside the
/// vault floor and ceiling, or a bad payload), [`ImportError::Unrecognized`] (no magic) and
/// [`ImportError::WrongPassword`], which means the password is wrong or the file was damaged.
pub fn import_keylet(bytes: &[u8], password: &str) -> Result<Imported, ImportError> {
    if bytes.len() > MAX_INPUT {
        return Err(ImportError::TooLarge);
    }
    if bytes.len() < HEADER_LEN {
        return Err(ImportError::Malformed("file too short"));
    }
    let (header, body) = bytes.split_at(HEADER_LEN);
    if &header[..8] != MAGIC {
        return Err(ImportError::Unrecognized);
    }
    let be = |at: usize| u32::from_be_bytes(header[at..at + 4].try_into().unwrap_or([0; 4]));
    let params = KdfParams::from_parts(be(24), be(28), be(32))
        .map_err(|_| ImportError::Malformed("invalid KDF parameters"))?;
    // The header is unauthenticated until the AEAD check, which needs the KDF first: cap what
    // an untrusted file can make us spend (twice the memory and time Keylet writes).
    if params.m_kib > IMPORT_MAX_M_KIB || params.t > IMPORT_MAX_T || params.p > IMPORT_MAX_P {
        return Err(ImportError::Malformed(
            "KDF parameters above the import limit",
        ));
    }
    let salt: [u8; 16] = header[8..24].try_into().unwrap_or([0; 16]);
    let export_id: [u8; 16] = header[36..52].try_into().unwrap_or([0; 16]);

    let ek = derive_export_key(password, &salt, params)
        .map_err(|_| ImportError::Malformed("key derivation failed"))?;
    let plain = open(Kind::Export, &ek, 0, body, &aad::export(&export_id))
        .map_err(|_| ImportError::WrongPassword)?;
    let mut root =
        keylet_cbor::decode(&plain).map_err(|_| ImportError::Malformed("invalid payload"))?;
    drop(plain);
    let r = decode_root(&mut root);
    root.zeroize();
    r
}

fn decode_root(root: &mut Value) -> Result<Imported, ImportError> {
    let bad = ImportError::Malformed("invalid payload");
    let Value::Map(entries) = root else {
        return Err(bad);
    };
    let (mut version, mut items, mut colls) = (None, None, None);
    for (k, v) in entries.iter_mut() {
        match (&*k, v) {
            (Value::Int(0), Value::Int(n)) => version = Some(*n),
            (Value::Int(2), Value::Array(a)) => items = Some(a),
            (Value::Int(3), Value::Array(a)) => colls = Some(a),
            _ => {}
        }
    }
    if version != Some(FORMAT_VERSION) && version != Some(FORMAT_VERSION_2) {
        return Err(ImportError::Malformed("unsupported archive version"));
    }
    let items = items.ok_or(bad)?;
    if items.len() > MAX_ENTRIES {
        return Err(ImportError::TooLarge);
    }
    let mut skipped = Skipped::default();
    let mut out = Imported::of_logins(Format::KeyletArchive, Vec::new(), Skipped::default());
    // Membership field of each archived collection -> its index in `out.collections`.
    let mut by_m: HashMap<u64, usize> = HashMap::new();
    if version == Some(FORMAT_VERSION_2) {
        for c in colls.into_iter().flatten() {
            if let Some((id, coll)) = decode_collection(c) {
                by_m.insert(vault_fields::membership_field(&id), out.collections.len());
                out.collections.push(coll);
            }
        }
    }
    for item in items.iter_mut() {
        let joins = take_memberships(item, &by_m);
        match decode_any(item, &mut skipped) {
            Some(ItemData::Login(l)) => {
                out.logins.push(l);
                out.login_collections.push(joins);
            }
            Some(other) => {
                out.items.push(other);
                out.item_collections.push(joins);
            }
            None => {}
        }
    }
    out.skipped = skipped;
    Ok(out)
}

/// Moves the memberships that name an archived collection out of an item map and returns those
/// collections. A membership that names no archived collection (every one in a version-1
/// file, which has no collection list) stays in the map, so it ends up in the item's unknown
/// fields: it shows again when the collection is in the vault it is imported into.
fn take_memberships(item: &mut Value, by_m: &HashMap<u64, usize>) -> Vec<usize> {
    let Value::Map(entries) = item else {
        return Vec::new();
    };
    let mut joins = Vec::new();
    entries.retain(|(k, v)| {
        let Value::Int(n) = k else { return true };
        let Ok(n) = u64::try_from(*n) else {
            return true;
        };
        if !vault_fields::is_membership_field(n) {
            return true;
        }
        let Some(i) = by_m.get(&n) else {
            return true;
        };
        if *v == Value::Bool(true) && !joins.contains(i) {
            joins.push(*i);
        }
        false
    });
    joins
}

fn decode_collection(c: &mut Value) -> Option<([u8; 16], Collection)> {
    let Value::Map(entries) = c else { return None };
    let (mut id, mut fields) = (None, None);
    for (k, v) in entries.iter_mut() {
        match (&*k, v) {
            (Value::Int(0), Value::Bytes(b)) => id = <[u8; 16]>::try_from(b.as_slice()).ok(),
            (Value::Int(1), Value::Map(m)) => fields = Some(m),
            _ => {}
        }
    }
    let mut coll = Collection::new("");
    for (k, v) in fields? {
        let (Value::Int(k), v) = (&*k, &*v) else {
            continue;
        };
        match (u64::try_from(*k).ok()?, v) {
            (F_TITLE, Value::Text(s)) => coll.name.clone_from(s),
            (64, Value::Text(s)) => coll.icon.clone_from(s),
            (65, Value::Text(s)) => coll.color.clone_from(s),
            (F_CREATED, Value::Int(n)) => coll.created_ms = i64::try_from(*n).unwrap_or(0),
            (F_MODIFIED, Value::Int(n)) => coll.modified_ms = i64::try_from(*n).unwrap_or(0),
            _ => {}
        }
    }
    if coll.name.trim().is_empty() {
        return None;
    }
    Some((id?, coll))
}

/// One archive item of any type, or `None` (counted in `skipped`).
fn decode_any(item: &mut Value, skipped: &mut Skipped) -> Option<ItemData> {
    let ty = match item {
        Value::Map(entries) => entries.iter().find_map(|(k, v)| match (k, v) {
            (Value::Int(0), Value::Int(n)) => Some(*n),
            _ => None,
        }),
        _ => None,
    };
    match ty {
        Some(1..=4) => {
            let Value::Map(entries) = item else {
                return None;
            };
            let mut fields = Vec::with_capacity(entries.len());
            for (k, v) in entries.iter_mut() {
                let Some(n) = (match k {
                    Value::Int(n) => u64::try_from(*n).ok(),
                    _ => None,
                }) else {
                    skipped.other_types += 1;
                    return None;
                };
                fields.push((n, std::mem::replace(v, Value::Null)));
            }
            let Some(data) = ItemData::from_fields(fields) else {
                skipped.other_types += 1;
                return None;
            };
            accept(data, skipped)
        }
        _ => decode_item(item, skipped).map(ItemData::Login),
    }
}

/// One item into a login, or `None` (counted in `skipped`) for a wrong type, a wrongly typed
/// field, an oversized field or an empty entry.
fn decode_item(item: &mut Value, skipped: &mut Skipped) -> Option<Login> {
    let Value::Map(entries) = item else {
        skipped.other_types += 1;
        return None;
    };
    let mut l = Login::new("", "", "");
    let mut is_login = false;
    let mut ok = true;
    for (k, v) in entries.iter_mut() {
        let Some(n) = (match k {
            Value::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }) else {
            ok = false;
            continue;
        };
        let take_str = |v: &mut Value| match v {
            Value::Text(s) => Some(std::mem::take(s)),
            _ => None,
        };
        let int = |v: &Value| match v {
            Value::Int(i) => i64::try_from(*i).ok(),
            _ => None,
        };
        let done = match n {
            F_TYPE => {
                is_login = matches!(v, Value::Int(0));
                true
            }
            F_FAVORITE => match v {
                Value::Bool(b) => {
                    l.favorite = *b;
                    true
                }
                _ => false,
            },
            F_TRASHED => int(v).map(|t| l.trashed_ms = Some(t)).is_some(),
            F_CREATED => int(v).map(|t| l.created_ms = t).is_some(),
            F_MODIFIED => int(v).map(|t| l.modified_ms = t).is_some(),
            F_TITLE => take_str(v).map(|s| l.title = s).is_some(),
            F_USERNAME => take_str(v).map(|s| l.username = s).is_some(),
            F_PASSWORD => take_str(v).map(|s| l.password = s).is_some(),
            F_NOTES => take_str(v).map(|s| l.notes = s).is_some(),
            F_TOTP => take_str(v).map(|s| l.totp = Some(s)).is_some(),
            F_URLS => match v {
                Value::Array(a) => {
                    let urls: Option<Vec<String>> = a.iter_mut().map(take_str).collect();
                    urls.map(|u| l.urls = u).is_some()
                }
                _ => false,
            },
            F_PASSKEY => {
                match v {
                    Value::Null => {}
                    v => match Passkey::from_cbor(v) {
                        Ok(p) => l.passkey = Some(p),
                        Err(_) => l.extra.push((n, std::mem::replace(v, Value::Null))),
                    },
                }
                true
            }
            other => {
                l.extra.push((other, std::mem::replace(v, Value::Null)));
                true
            }
        };
        ok &= done;
    }
    if !is_login || !ok {
        skipped.other_types += 1;
        return None;
    }
    let too_long = |s: &str| s.len() > MAX_FIELD;
    if too_long(&l.title)
        || too_long(&l.username)
        || too_long(&l.password)
        || too_long(&l.notes)
        || l.urls.iter().any(|u| too_long(u))
        || l.totp.as_deref().is_some_and(too_long)
    {
        skipped.too_large += 1;
        return None;
    }
    if l.title.is_empty()
        && l.username.is_empty()
        && l.password.is_empty()
        && l.urls.is_empty()
        && l.notes.is_empty()
        && l.totp.is_none()
        && l.passkey.is_none()
    {
        skipped.empty += 1;
        return None;
    }
    Some(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{detect, import};
    use keylet_passkey::{Caller, CreateRequest};
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    use p256::pkcs8::DecodePublicKey;
    use proptest::prelude::*;
    use std::sync::OnceLock;

    const PW: &str = "correct-horse-battery-staple-42";
    const FAST: KdfParams = KdfParams::INSECURE_TEST;

    fn passkey() -> Passkey {
        let req = CreateRequest {
            rp_id: "example.com",
            user_handle: &[9, 8, 7, 6],
            user_name: "alice",
            user_display_name: "Alice A",
            algorithms: &[-7],
            client_data_hash: [0; 32],
            user_verified: true,
            user_verification_required: false,
        };
        keylet_passkey::create(&Caller::OsVerified, &req, 1_700_000_000_000)
            .unwrap()
            .0
    }

    fn sample() -> Vec<Login> {
        static S: OnceLock<Vec<Login>> = OnceLock::new();
        S.get_or_init(build_sample).clone()
    }

    fn build_sample() -> Vec<Login> {
        let mut a = Login::new("Example, Inc.", "alice", "p\"w,\r\n=1+1");
        a.urls = vec!["https://example.com".into(), "https://example.org/x".into()];
        a.notes = "line1\nline2".into();
        a.totp = Some("JBSWY3DPEHPK3PXP".into());
        a.favorite = true;
        a.created_ms = 1_700_000_000_000;
        a.modified_ms = 1_700_000_005_000;
        let mut b = Login::new("Plain", "", "pw");
        b.trashed_ms = Some(1_700_000_009_000);
        let mut c = Login::new("Passkey", "carol", "");
        c.passkey = Some(passkey());
        c.extra = vec![
            (23, Value::Text("future".into())),
            (40, Value::Array(vec![Value::Int(7)])),
        ];
        vec![a, b, c]
    }

    fn archive() -> Vec<u8> {
        export_keylet_with(&sample(), PW, FAST).unwrap().to_vec()
    }

    #[test]
    fn round_trips_with_passkey_and_extras() {
        let r = import_keylet(&archive(), PW).unwrap();
        assert_eq!(r.format, Format::KeyletArchive);
        assert_eq!(r.skipped, Skipped::default());
        assert_eq!(r.logins, sample());
        let pk = r.logins[2].passkey.as_ref().unwrap();
        let hash = [7u8; 32];
        let a = keylet_passkey::get(&Caller::OsVerified, &pk.rp_id, pk, hash, true, false).unwrap();
        let vk = VerifyingKey::from_public_key_der(&pk.public_key_spki_der()).unwrap();
        let mut msg = a.authenticator_data.clone();
        msg.extend_from_slice(&hash);
        vk.verify(&msg, &Signature::from_der(&a.signature).unwrap())
            .unwrap();
    }

    #[test]
    fn rejected_passkey_value_survives_in_extra() {
        let mut l = Login::new("T", "u", "p");
        l.extra = vec![(22, Value::Text("from a newer version".into()))];
        let f = export_keylet_with(&[l.clone()], PW, FAST).unwrap();
        let r = import_keylet(&f, PW).unwrap();
        assert_eq!(r.logins, vec![l]);
        assert!(r.logins[0].passkey.is_none());
    }

    #[test]
    fn wrong_password_and_weak_password() {
        let f = archive();
        assert_eq!(
            import_keylet(&f, "not-the-password-12345").unwrap_err(),
            ImportError::WrongPassword
        );
        for weak in ["password12", "short", "", "aaaaaaaaaaaa"] {
            assert_eq!(
                export_keylet_with(&sample(), weak, FAST).unwrap_err(),
                ImportError::WeakPassword
            );
        }
        assert_eq!(
            export_keylet(&sample(), "password12").unwrap_err(),
            ImportError::WeakPassword
        );
    }

    #[test]
    fn every_byte_flip_fails() {
        let f = archive();
        for i in 0..f.len() {
            let mut g = f.clone();
            // Flipping one low bit keeps changed KDF parameters small enough to run fast.
            g[i] ^= if (24..36).contains(&i) { 0x01 } else { 0xff };
            assert!(import_keylet(&g, PW).is_err(), "byte {i} flip was accepted");
        }
    }

    #[test]
    fn kdf_params_outside_bounds_are_malformed_without_running() {
        let f = archive();
        let with = |m: u32, t: u32, p: u32| {
            let mut g = f.clone();
            g[24..28].copy_from_slice(&m.to_be_bytes());
            g[28..32].copy_from_slice(&t.to_be_bytes());
            g[32..36].copy_from_slice(&p.to_be_bytes());
            g
        };
        let start = std::time::Instant::now();
        for g in [
            with(2 * 1024 * 1024, 1, 1),
            // Within the vault ceiling but above the import cap (2 × EXPORT).
            with(1024 * 1024, 1, 1),
            with(8, 9, 1),
            with(8, 1, 9),
            with(8, 65, 1),
            with(8, 1, 17),
            with(u32::MAX, u32::MAX, u32::MAX),
            with(0, 1, 1),
            with(8, 0, 1),
            with(8, 1, 0),
        ] {
            assert!(matches!(
                import_keylet(&g, PW),
                Err(ImportError::Malformed(_))
            ));
        }
        assert!(start.elapsed().as_secs() < 2);
    }

    #[test]
    fn truncations_below_the_header_are_malformed() {
        let f = archive();
        for n in 0..HEADER_LEN {
            assert!(matches!(
                import_keylet(&f[..n], PW),
                Err(ImportError::Malformed(_))
            ));
        }
        for n in HEADER_LEN..f.len() {
            assert!(import_keylet(&f[..n], PW).is_err());
        }
    }

    #[test]
    fn detect_and_import_ask_for_a_password() {
        let f = archive();
        assert_eq!(detect(&f), Ok(Format::KeyletArchive));
        assert_eq!(import(&f).unwrap_err(), ImportError::PasswordRequired);
        assert_eq!(
            import_keylet(b"hello world, definitely not an archive at all, no!!!", PW).unwrap_err(),
            ImportError::Unrecognized
        );
    }

    #[test]
    fn files_are_unique_per_export() {
        assert_ne!(archive(), archive());
    }

    #[test]
    fn real_params_end_to_end() {
        let start = std::time::Instant::now();
        let f = export_keylet(&sample(), PW).unwrap();
        assert_eq!(&f[24..36], &[0, 4, 0, 0, 0, 0, 0, 4, 0, 0, 0, 4]);
        let r = import_keylet(&f, PW).unwrap();
        assert_eq!(r.logins, sample());
        eprintln!("real-params round trip took {:?}", start.elapsed());
    }

    #[test]
    fn per_entry_rules() {
        let mut big = Login::new("big", "", "");
        big.notes = "x".repeat(MAX_FIELD + 1);
        let empty = Login::new("", "", "");
        let good = Login::new("ok", "", "");
        let f = export_keylet_with(&[big, empty, good], PW, FAST).unwrap();
        let r = import_keylet(&f, PW).unwrap();
        assert_eq!(
            (r.logins.len(), r.skipped.too_large, r.skipped.empty),
            (1, 1, 1)
        );
    }

    fn sealed_payload(root: &Value) -> Vec<u8> {
        let salt = [5u8; 16];
        let id = [6u8; 16];
        let ek = derive_export_key(PW, &salt, FAST).unwrap();
        let sealed = seal(
            Kind::Export,
            &ek,
            0,
            &keylet_cbor::encode(root),
            &aad::export(&id),
        )
        .unwrap();
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&salt);
        for n in [FAST.m_kib, FAST.t, FAST.p] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&id);
        out.extend_from_slice(&sealed);
        out
    }

    #[test]
    fn bad_payloads_are_malformed() {
        let v = |n: i128| {
            Value::Map(vec![
                (key(0), Value::Int(n)),
                (key(2), Value::Array(vec![])),
            ])
        };
        assert!(import_keylet(&sealed_payload(&v(1)), PW).is_ok());
        assert!(import_keylet(&sealed_payload(&v(2)), PW).is_ok());
        for bad in [v(3), Value::Null, Value::Map(vec![(key(0), Value::Int(1))])] {
            assert!(matches!(
                import_keylet(&sealed_payload(&bad), PW),
                Err(ImportError::Malformed(_))
            ));
        }
    }

    #[test]
    fn hostile_v2_payloads_never_panic_and_count_what_they_drop() {
        let note = |fields: Vec<(Value, Value)>| Value::Map(fields);
        let ok_note = || {
            note(vec![
                (key(0), Value::Int(1)),
                (key(16), text("N")),
                (key(20), text("body")),
            ])
        };
        let coll_id = [3u8; 16];
        let m = vault_fields::membership_field(&coll_id);
        let mut joined = ok_note();
        if let Value::Map(f) = &mut joined {
            f.push((key(m), Value::Bool(true)));
            f.push((key(m + 1), Value::Bool(true)));
        }
        let payload = |items: Vec<Value>, colls: Vec<Value>| {
            Value::Map(vec![
                (key(0), Value::Int(FORMAT_VERSION_2)),
                (key(1), Value::Int(0)),
                (key(2), Value::Array(items)),
                (key(3), Value::Array(colls)),
            ])
        };
        let coll = Value::Map(vec![
            (key(0), Value::Bytes(coll_id.to_vec())),
            (key(1), Value::Map(vec![(key(F_TITLE), text("Work"))])),
        ]);
        // One good note in one good collection; a membership of an unknown collection stays an
        // unknown field of the note.
        let r = import_keylet(
            &sealed_payload(&payload(vec![joined], vec![coll.clone()])),
            PW,
        )
        .unwrap();
        assert_eq!((r.items.len(), r.collections.len()), (1, 1));
        assert_eq!(r.item_collections, [vec![0]]);
        assert_eq!(r.items[0].extra().len(), 1);

        let bad_items = vec![
            Value::Null,
            Value::Array(vec![]),
            // A key that is not an integer.
            note(vec![(text("x"), Value::Int(1)), (key(0), Value::Int(1))]),
            // A negative key.
            note(vec![
                (Value::Int(-1), Value::Int(1)),
                (key(0), Value::Int(1)),
            ]),
            // A card whose number is not digits: refused by the vault's rules.
            note(vec![(key(0), Value::Int(2)), (key(26), text("abc"))]),
            // An SSH key that is not a key.
            note(vec![
                (key(0), Value::Int(4)),
                (key(48), Value::Map(vec![(key(0), text("x"))])),
            ]),
            // A collection used as an item, an unknown type, a settings item.
            note(vec![(key(0), Value::Int(64)), (key(16), text("c"))]),
            note(vec![(key(0), Value::Int(99))]),
            note(vec![(key(0), Value::Int(65))]),
            // A note over 64 KiB.
            note(vec![
                (key(0), Value::Int(1)),
                (key(20), text(&"x".repeat(65 * 1024))),
            ]),
        ];
        let n = bad_items.len();
        let bad_colls = vec![
            Value::Null,
            Value::Map(vec![(key(0), Value::Bytes(vec![1, 2, 3]))]),
            Value::Map(vec![
                (key(0), Value::Bytes(coll_id.to_vec())),
                (key(1), Value::Int(1)),
            ]),
            Value::Map(vec![
                (key(0), Value::Bytes(coll_id.to_vec())),
                (key(1), Value::Map(vec![(key(F_TITLE), text("  "))])),
            ]),
        ];
        let r = import_keylet(&sealed_payload(&payload(bad_items, bad_colls)), PW).unwrap();
        assert_eq!(
            (r.logins.len(), r.items.len(), r.collections.len()),
            (0, 0, 0)
        );
        let s = r.skipped;
        assert_eq!(
            s.other_types + s.too_large + s.invalid + s.empty,
            u32::try_from(n).unwrap()
        );
    }

    fn base() -> &'static [u8] {
        static F: OnceLock<Vec<u8>> = OnceLock::new();
        F.get_or_init(archive)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = import_keylet(&bytes, PW);
            let mut with_magic = MAGIC.to_vec();
            with_magic.extend_from_slice(&bytes);
            let _ = import_keylet(&with_magic, PW);
        }

        #[test]
        fn mutated_archives_never_panic(
            edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
            cut in proptest::option::of(any::<usize>()),
        ) {
            let mut data = base().to_vec();
            for (pos, byte) in edits {
                // Keep the KDF parameters intact: a mutation there may ask for a real-size run.
                let i = pos % data.len();
                if !(24..36).contains(&i) {
                    data[i] = byte;
                }
            }
            if let Some(c) = cut {
                data.truncate(c % (data.len() + 1));
            }
            let _ = import_keylet(&data, PW);
        }
    }
}
