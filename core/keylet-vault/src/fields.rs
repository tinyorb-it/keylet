//! The mapping between the sync engine's field registers and the item views (ADR 0003 §4 and §8,
//! ADR 0011 §3-§5): the field-id table, which ids are secret, collection membership ids and the
//! typed views of every item kind.

use crate::kinds::{Card, Collection, Identity, Note, SshKey};
use crate::model::{ItemData, Login};
use keylet_cbor::Value;
use keylet_sync::ItemState;
use std::collections::BTreeMap;

/// Field ids of the item model (ADR 0003 §4, ADR 0011 §4). Ids are global, not per type.
#[allow(missing_docs)]
pub mod id {
    pub const TYPE: u64 = 0;
    pub const FAVORITE: u64 = 1;
    pub const TRASHED: u64 = 2;
    pub const CREATED: u64 = 3;
    pub const MODIFIED: u64 = 4;
    pub const TITLE: u64 = 16;
    pub const USERNAME: u64 = 17;
    pub const PASSWORD: u64 = 18;
    pub const URLS: u64 = 19;
    pub const NOTES: u64 = 20;
    pub const TOTP: u64 = 21;
    pub const PASSKEY: u64 = 22;
    pub const CARD_HOLDER: u64 = 24;
    pub const CARD_BRAND: u64 = 25;
    pub const CARD_NUMBER: u64 = 26;
    pub const CARD_EXPIRY: u64 = 27;
    pub const CARD_CODE: u64 = 28;
    pub const ID_NAME: u64 = 32;
    pub const ID_ADDRESS: u64 = 33;
    pub const ID_EMAIL: u64 = 34;
    pub const ID_PHONE: u64 = 35;
    pub const ID_COMPANY: u64 = 36;
    pub const ID_USERNAME: u64 = 37;
    pub const ID_NATIONAL: u64 = 38;
    pub const ID_PASSPORT: u64 = 39;
    pub const ID_LICENSE: u64 = 40;
    pub const SSH_KEY: u64 = 48;
    pub const COLL_ICON: u64 = 64;
    pub const COLL_COLOR: u64 = 65;
    pub const COLL_SORT: u64 = 66;
}

/// Item type numbers (field 0, ADR 0011 §3).
pub mod type_no {
    /// A login.
    pub const LOGIN: i128 = 0;
    /// A secure note.
    pub const NOTE: i128 = 1;
    /// A payment card.
    pub const CARD: i128 = 2;
    /// An identity.
    pub const IDENTITY: i128 = 3;
    /// An SSH key.
    pub const SSH_KEY: i128 = 4;
    /// A collection.
    pub const COLLECTION: i128 = 64;
    /// The vault-settings item (ADR 0010 B).
    pub const SETTINGS: i128 = 65;
}

/// First custom-field id (ADR 0003 §4 as narrowed by ADR 0011 §4): ids below it are well-known.
pub const CUSTOM_MIN: u64 = 1 << 32;
/// First collection-membership id (ADR 0011 §5.2): ids from here to `u64::MAX` are memberships.
pub const MEMBERSHIP_MIN: u64 = 1 << 63;

/// Whether the register at `field` holds a secret: masked until revealed, never in a summary
/// or the search index, redacted in `Debug`, copied with the concealed-clipboard flags and
/// shown "password history" style (ADR 0011 §4). One list for every platform. A grouped
/// register is secret as a whole: for field 48 the public key and comment shown to the user
/// are derived in the core, never by handing the map to UI code.
#[must_use]
pub fn is_secret(field: u64) -> bool {
    matches!(
        field,
        id::PASSWORD
            | id::TOTP
            | id::PASSKEY
            | id::CARD_NUMBER
            | id::CARD_CODE
            | id::ID_NATIONAL
            | id::ID_PASSPORT
            | id::ID_LICENSE
            | id::SSH_KEY
    )
}

/// Whether `field` is a collection membership register.
#[must_use]
pub fn is_membership_field(field: u64) -> bool {
    field >= MEMBERSHIP_MIN
}

/// The membership field id of collection `c` (its 16-byte item id): `2^63` and the first 63
/// bits of `c` (ADR 0011 §5.2).
#[must_use]
pub fn membership_field(c: &[u8; 16]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&c[..8]);
    MEMBERSHIP_MIN | (u64::from_be_bytes(b) & (MEMBERSHIP_MIN - 1))
}

/// A new custom-field id: `2^32` plus a uniform random value below `2^63 - 2^32`, so a custom
/// field never lands in the membership range (ADR 0011 §4; no code path creates custom fields
/// yet, this is the one place that may).
///
/// # Errors
/// [`crate::Error::Crypto`] if the random source fails.
pub fn random_custom_field_id() -> Result<u64, crate::Error> {
    let range = MEMBERSHIP_MIN - CUSTOM_MIN;
    loop {
        let r = u64::from_be_bytes(keylet_crypto::random_bytes::<8>()?);
        // Rejection sampling: no modulo bias.
        let limit = u64::MAX - (u64::MAX % range);
        if r < limit {
            return Ok(CUSTOM_MIN + r % range);
        }
    }
}

/// The extra fields of an item that are safe to show, index or write to a plaintext export:
/// secret ones and membership registers are filtered out (ADR 0011 review S7: a card number
/// sitting in a "login" after a wrong write to field 0 must stay masked).
pub fn visible_extra(extra: &[(u64, Value)]) -> impl Iterator<Item = &(u64, Value)> {
    extra
        .iter()
        .filter(|(k, _)| !is_secret(*k) && !is_membership_field(*k))
}

/// The kind of an item as the type register says it (`None` for a missing or null type).
pub(crate) fn type_of(state: &ItemState) -> Option<i128> {
    match state.value(id::TYPE) {
        Some(Value::Int(t)) => Some(*t),
        _ => None,
    }
}

/// The typed view of a visible item of a kind this client lists (logins, notes, cards,
/// identities, SSH keys); `None` for tombstones, partial items, collections, the settings item
/// and unknown types.
pub(crate) fn item_of(state: &ItemState) -> Option<ItemData> {
    if !state.visible() {
        return None;
    }
    Some(match type_of(state)? {
        type_no::LOGIN => ItemData::Login(login_of(state)?),
        type_no::NOTE => ItemData::Note(Note::read(state)),
        type_no::CARD => ItemData::Card(Card::read(state)),
        type_no::IDENTITY => ItemData::Identity(Identity::read(state)),
        type_no::SSH_KEY => ItemData::SshKey(SshKey::read(state)),
        _ => return None,
    })
}

/// Builds a transient item from a field list and reads it like a stored one.
pub(crate) fn item_from_fields(fields: Vec<(u64, Value)>) -> Option<ItemData> {
    use keylet_sync::{Hlc, Write};
    let mut st = ItemState::new([0; 16]);
    for (f, v) in fields {
        st.put(f, Write::new(Hlc(1), [0; 16], v));
    }
    item_of(&st)
}

/// The collection view of a visible type-64 item.
pub(crate) fn collection_of(state: &ItemState) -> Option<Collection> {
    (state.visible() && type_of(state) == Some(type_no::COLLECTION))
        .then(|| Collection::read(state))
}

/// Every write that creates the item: its type, then all its fields.
pub(crate) fn writes_for_new_item(d: &ItemData) -> Vec<(u64, Value)> {
    let t = match d {
        ItemData::Login(l) => return writes_for_new(l),
        ItemData::Note(_) => type_no::NOTE,
        ItemData::Card(_) => type_no::CARD,
        ItemData::Identity(_) => type_no::IDENTITY,
        ItemData::SshKey(_) => type_no::SSH_KEY,
    };
    let mut w = vec![(id::TYPE, Value::Int(t))];
    w.extend(field_map_of(d));
    w
}

/// The field map of a non-login item: every non-empty field by id, unknown fields included.
fn field_map_of(d: &ItemData) -> BTreeMap<u64, Value> {
    match d {
        ItemData::Login(_) => BTreeMap::new(),
        ItemData::Note(n) => n.field_map(),
        ItemData::Card(c) => c.field_map(),
        ItemData::Identity(i) => i.field_map(),
        ItemData::SshKey(k) => k.field_map(),
    }
}

/// The canonical bytes of what a person sees in a non-login item (its field map without the
/// favourite flag, times, trash state and memberships), for fingerprints.
pub(crate) fn content_bytes(d: &ItemData) -> Vec<u8> {
    let m: Vec<(Value, Value)> = field_map_of(d)
        .into_iter()
        .filter(|(k, _)| {
            ![id::FAVORITE, id::TRASHED, id::CREATED, id::MODIFIED].contains(k)
                && !is_membership_field(*k)
        })
        .map(|(k, v)| (Value::Int(i128::from(k)), v))
        .collect();
    keylet_cbor::encode(&Value::Map(m))
}

/// The ids a non-login kind reads as its own (so they may be cleared by an edit).
fn known_ids(d: &ItemData) -> &'static [u64] {
    match d {
        ItemData::Login(_) => &KNOWN,
        ItemData::Note(_) => &[
            id::FAVORITE,
            id::TRASHED,
            id::CREATED,
            id::MODIFIED,
            id::TITLE,
            id::NOTES,
        ],
        ItemData::Card(_) => &[
            id::FAVORITE,
            id::TRASHED,
            id::CREATED,
            id::MODIFIED,
            id::TITLE,
            id::NOTES,
            id::CARD_HOLDER,
            id::CARD_BRAND,
            id::CARD_NUMBER,
            id::CARD_EXPIRY,
            id::CARD_CODE,
        ],
        ItemData::Identity(_) => &[
            id::FAVORITE,
            id::TRASHED,
            id::CREATED,
            id::MODIFIED,
            id::TITLE,
            id::NOTES,
            id::ID_NAME,
            id::ID_ADDRESS,
            id::ID_EMAIL,
            id::ID_PHONE,
            id::ID_COMPANY,
            id::ID_USERNAME,
            id::ID_NATIONAL,
            id::ID_PASSPORT,
            id::ID_LICENSE,
        ],
        ItemData::SshKey(_) => &[
            id::FAVORITE,
            id::TRASHED,
            id::CREATED,
            id::MODIFIED,
            id::TITLE,
            id::NOTES,
            id::SSH_KEY,
        ],
    }
}

/// The writes that turn field map `old` into `new`: a changed or new value, and a `Null` for a
/// `known` field that disappeared. A disappeared unknown field is not cleared, and membership
/// registers are never written by an item edit (only the membership calls write them), so an
/// edit made from a stale view cannot undo a later add or remove.
fn diff_maps(
    old: &BTreeMap<u64, Value>,
    new: &BTreeMap<u64, Value>,
    known: &[u64],
) -> Vec<(u64, Value)> {
    let mut w: Vec<(u64, Value)> = new
        .iter()
        .filter(|(k, v)| !is_membership_field(**k) && old.get(*k) != Some(*v))
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    w.extend(
        old.keys()
            .filter(|k| known.contains(k) && !new.contains_key(k))
            .map(|k| (*k, Value::Null)),
    );
    w
}

/// The writes that turn item `old` into `new` (same kind). `MODIFIED` is the caller's to add.
pub(crate) fn diff_item(old: &ItemData, new: &ItemData) -> Vec<(u64, Value)> {
    match (old, new) {
        (ItemData::Login(o), ItemData::Login(n)) => diff(o, n),
        _ => diff_maps(&field_map_of(old), &field_map_of(new), known_ids(new)),
    }
}

/// The writes that create collection `c`.
pub(crate) fn writes_for_new_collection(c: &Collection) -> Vec<(u64, Value)> {
    let mut w = vec![(id::TYPE, Value::Int(type_no::COLLECTION))];
    w.extend(c.field_map());
    w
}

/// The writes that turn collection `old` into `new`.
pub(crate) fn diff_collection(old: &Collection, new: &Collection) -> Vec<(u64, Value)> {
    diff_maps(
        &old.field_map(),
        &new.field_map(),
        &[
            id::TRASHED,
            id::CREATED,
            id::MODIFIED,
            id::TITLE,
            id::COLL_ICON,
            id::COLL_COLOR,
            id::COLL_SORT,
        ],
    )
}

/// Every field this client maps onto [`Login`].
const KNOWN: [u64; 12] = [
    id::TYPE,
    id::FAVORITE,
    id::TRASHED,
    id::CREATED,
    id::MODIFIED,
    id::TITLE,
    id::USERNAME,
    id::PASSWORD,
    id::URLS,
    id::NOTES,
    id::TOTP,
    id::PASSKEY,
];

/// Item type number of a login.
const TYPE_LOGIN: i128 = 0;

fn int(n: i64) -> Value {
    Value::Int(i128::from(n))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn urls_value(urls: &[String]) -> Value {
    Value::Array(urls.iter().map(|u| text(u)).collect())
}

fn opt_text(v: Option<&str>) -> Value {
    v.map_or(Value::Null, text)
}

fn opt_int(v: Option<i64>) -> Value {
    v.map_or(Value::Null, int)
}

/// The Login view of an item, or `None` for tombstones, partial items and other item types.
/// Lenient: a missing, null or wrong-typed value shows as the default for its field.
pub(crate) fn login_of(state: &ItemState) -> Option<Login> {
    if !state.visible() || state.value(id::TYPE) != Some(&Value::Int(TYPE_LOGIN)) {
        return None;
    }
    let text_of = |f: u64| match state.value(f) {
        Some(Value::Text(s)) => s.clone(),
        _ => String::new(),
    };
    let int_of = |f: u64| match state.value(f) {
        Some(Value::Int(i)) => i64::try_from(*i).ok(),
        _ => None,
    };
    let urls = match state.value(id::URLS) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| match v {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut extra: Vec<(u64, Value)> = state
        .fields()
        .filter(|(f, _)| !KNOWN.contains(f))
        .filter_map(|(f, r)| {
            let v = r.winner()?.value.get();
            (*v != Value::Null).then(|| (f, v.clone()))
        })
        .collect();
    // A passkey this client can decode is a typed field; one it cannot (for example a newer
    // algorithm) stays a raw unknown field so it round-trips untouched.
    let passkey = match state.value(id::PASSKEY) {
        None | Some(Value::Null) => None,
        Some(v) => {
            let p = keylet_passkey::Passkey::from_cbor(v).ok();
            if p.is_none() {
                extra.push((id::PASSKEY, v.clone()));
                extra.sort_by_key(|(f, _)| *f);
            }
            p
        }
    };
    Some(Login {
        title: text_of(id::TITLE),
        username: text_of(id::USERNAME),
        password: text_of(id::PASSWORD),
        urls,
        notes: text_of(id::NOTES),
        totp: match state.value(id::TOTP) {
            Some(Value::Text(s)) => Some(s.clone()),
            _ => None,
        },
        favorite: matches!(state.value(id::FAVORITE), Some(Value::Bool(true))),
        created_ms: int_of(id::CREATED).unwrap_or(0),
        modified_ms: int_of(id::MODIFIED).unwrap_or(0),
        trashed_ms: int_of(id::TRASHED),
        extra,
        passkey,
    })
}

/// Every write that creates `l` as a new item.
pub(crate) fn writes_for_new(l: &Login) -> Vec<(u64, Value)> {
    let mut w = vec![
        (id::TYPE, Value::Int(TYPE_LOGIN)),
        (id::FAVORITE, Value::Bool(l.favorite)),
        (id::CREATED, int(l.created_ms)),
        (id::MODIFIED, int(l.modified_ms)),
        (id::TITLE, text(&l.title)),
        (id::USERNAME, text(&l.username)),
        (id::PASSWORD, text(&l.password)),
        (id::URLS, urls_value(&l.urls)),
        (id::NOTES, text(&l.notes)),
    ];
    if let Some(t) = &l.totp {
        w.push((id::TOTP, text(t)));
    }
    if let Some(t) = l.trashed_ms {
        w.push((id::TRASHED, int(t)));
    }
    if let Some(p) = &l.passkey {
        w.push(passkey_write(p));
    }
    w.extend(
        l.extra
            .iter()
            .filter(|(k, _)| !KNOWN.contains(k) || (*k == id::PASSKEY && l.passkey.is_none()))
            .map(|(k, v)| (*k, v.clone())),
    );
    w
}

/// The field-22 write for a passkey. The value holds the private key; `Value: Zeroize` and the
/// sync engine takes ownership of it (the caller's copy is dropped by the engine).
fn passkey_write(p: &keylet_passkey::Passkey) -> (u64, Value) {
    (id::PASSKEY, p.to_cbor())
}

/// The writes that turn `old` into `new`: one per known field whose value differs, plus each
/// unknown field of `new` that changed. An unknown field missing from `new` is not cleared.
/// `MODIFIED` is the caller's to add.
pub(crate) fn diff(old: &Login, new: &Login) -> Vec<(u64, Value)> {
    let mut w = Vec::new();
    if old.favorite != new.favorite {
        w.push((id::FAVORITE, Value::Bool(new.favorite)));
    }
    if old.trashed_ms != new.trashed_ms {
        w.push((id::TRASHED, opt_int(new.trashed_ms)));
    }
    if old.created_ms != new.created_ms {
        w.push((id::CREATED, int(new.created_ms)));
    }
    if old.modified_ms != new.modified_ms {
        w.push((id::MODIFIED, int(new.modified_ms)));
    }
    if old.title != new.title {
        w.push((id::TITLE, text(&new.title)));
    }
    if old.username != new.username {
        w.push((id::USERNAME, text(&new.username)));
    }
    if old.password != new.password {
        w.push((id::PASSWORD, text(&new.password)));
    }
    if old.urls != new.urls {
        w.push((id::URLS, urls_value(&new.urls)));
    }
    if old.notes != new.notes {
        w.push((id::NOTES, text(&new.notes)));
    }
    if old.totp != new.totp {
        w.push((id::TOTP, opt_text(new.totp.as_deref())));
    }
    let passkey_written = old.passkey != new.passkey;
    if passkey_written {
        w.push(match &new.passkey {
            Some(p) => passkey_write(p),
            None => (id::PASSKEY, Value::Null),
        });
    }
    for (k, v) in &new.extra {
        if is_membership_field(*k) {
            continue;
        }
        if KNOWN.contains(k) && !(*k == id::PASSKEY && new.passkey.is_none() && !passkey_written) {
            continue;
        }
        let same = old.extra.iter().any(|(ok, ov)| ok == k && ov == v);
        if !same {
            w.push((*k, v.clone()));
        }
    }
    w
}

/// The migration mapping of a Milestone A flat login (ADR 0003 §8): the writes of a new item
/// with the stored times and trash state. Unknown keys 1-15 were reserved and are dropped.
pub(crate) fn from_flat(l: &Login) -> Vec<(u64, Value)> {
    let mut w = writes_for_new(l);
    w.retain(|(k, _)| KNOWN.contains(k) || *k >= 26);
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_is_minimal() {
        let mut a = Login::new("t", "u", "p");
        a.extra = vec![(30, Value::Int(1)), (31, Value::Int(2))];
        let mut b = a.clone();
        assert!(diff(&a, &b).is_empty());
        b.password = "q".into();
        b.totp = Some("x".into());
        b.extra = vec![(30, Value::Int(1)), (31, Value::Int(3))];
        let mut keys: Vec<u64> = diff(&a, &b).into_iter().map(|(k, _)| k).collect();
        keys.sort_unstable();
        assert_eq!(keys, [id::PASSWORD, id::TOTP, 31]);
        b.extra.clear();
        assert!(diff(&a, &b).iter().all(|(k, _)| *k != 30 && *k != 31));
    }

    #[test]
    fn from_flat_drops_reserved_keys() {
        let mut a = Login::new("t", "u", "p");
        a.extra = vec![(5, Value::Int(1)), (26, Value::Int(2))];
        let keys: Vec<u64> = from_flat(&a).into_iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&26) && !keys.contains(&5));
    }
}
