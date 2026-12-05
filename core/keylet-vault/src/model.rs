//! The item model and the Milestone A flat CBOR payload (read only by the migration; ADR 0003 §8).

use crate::Error;
use crate::kinds::{Card, Identity, Note, SshKey};
use keylet_cbor::{self as cbor, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// CBOR map keys of the Milestone A flat payload. Unknown keys are kept in [`Login::extra`].
mod key {
    pub const TYPE: u64 = 0;
    pub const TITLE: u64 = 16;
    pub const USERNAME: u64 = 17;
    pub const PASSWORD: u64 = 18;
    pub const URLS: u64 = 19;
    pub const NOTES: u64 = 20;
    pub const TOTP: u64 = 21;
    pub const FAVORITE: u64 = 22;
    pub const CREATED: u64 = 23;
    pub const MODIFIED: u64 = 24;
    pub const TRASHED: u64 = 25;
}

/// Payload type number for logins.
const TYPE_LOGIN: i128 = 0;

/// The kind of an item (ADR 0011 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    /// A website/app login (type 0).
    Login,
    /// A secure note (type 1).
    Note,
    /// A payment card (type 2).
    Card,
    /// An identity (type 3).
    Identity,
    /// An SSH key (type 4).
    SshKey,
}

impl ItemKind {
    /// The item type number written to field 0.
    pub fn type_number(self) -> i128 {
        match self {
            Self::Login => 0,
            Self::Note => 1,
            Self::Card => 2,
            Self::Identity => 3,
            Self::SshKey => 4,
        }
    }
}

/// A website/app login. All text is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Login {
    /// Display title.
    pub title: String,
    /// Account name.
    pub username: String,
    /// Account password.
    pub password: String,
    /// URLs the login applies to; the first is the primary one.
    pub urls: Vec<String>,
    /// Free-form notes.
    pub notes: String,
    /// `otpauth://` URI or bare base32 secret, stored as given.
    pub totp: Option<String>,
    /// Pinned by the user.
    pub favorite: bool,
    /// Creation time, Unix milliseconds.
    pub created_ms: i64,
    /// Last modification time, Unix milliseconds.
    pub modified_ms: i64,
    /// Time moved to trash, Unix milliseconds, or `None` if not trashed.
    pub trashed_ms: Option<i64>,
    /// Fields this version does not know, as their current values by field id. Only entries
    /// whose value changed are written back on update; a missing entry is never cleared.
    pub extra: Vec<(u64, Value)>,
    /// The passkey stored on this login (field 22), if any. Not part of the flat Milestone A
    /// payload.
    pub passkey: Option<keylet_passkey::Passkey>,
}

impl Login {
    /// A login with the given title/username/password and everything else empty.
    pub fn new(title: &str, username: &str, password: &str) -> Self {
        Self {
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: Vec::new(),
            notes: String::new(),
            totp: None,
            favorite: false,
            created_ms: 0,
            modified_ms: 0,
            trashed_ms: None,
            extra: Vec::new(),
            passkey: None,
        }
    }
}

impl core::fmt::Debug for Login {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Login { [redacted] }")
    }
}

/// The content of an item, by kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemData {
    /// A login.
    Login(Login),
    /// A secure note.
    Note(Note),
    /// A payment card.
    Card(Card),
    /// An identity.
    Identity(Identity),
    /// An SSH key.
    SshKey(SshKey),
}

impl ItemData {
    /// The kind of this data.
    pub fn kind(&self) -> ItemKind {
        match self {
            Self::Login(_) => ItemKind::Login,
            Self::Note(_) => ItemKind::Note,
            Self::Card(_) => ItemKind::Card,
            Self::Identity(_) => ItemKind::Identity,
            Self::SshKey(_) => ItemKind::SshKey,
        }
    }

    /// The title.
    pub fn title(&self) -> &str {
        match self {
            Self::Login(l) => &l.title,
            Self::Note(n) => &n.common.title,
            Self::Card(c) => &c.common.title,
            Self::Identity(i) => &i.common.title,
            Self::SshKey(k) => &k.common.title,
        }
    }

    /// The notes (a note's body).
    pub fn notes(&self) -> &str {
        match self {
            Self::Login(l) => &l.notes,
            Self::Note(n) => &n.common.notes,
            Self::Card(c) => &c.common.notes,
            Self::Identity(i) => &i.common.notes,
            Self::SshKey(k) => &k.common.notes,
        }
    }

    /// Pinned by the user.
    pub fn favorite(&self) -> bool {
        match self {
            Self::Login(l) => l.favorite,
            Self::Note(n) => n.common.favorite,
            Self::Card(c) => c.common.favorite,
            Self::Identity(i) => i.common.favorite,
            Self::SshKey(k) => k.common.favorite,
        }
    }

    /// Creation time, Unix milliseconds.
    pub fn created_ms(&self) -> i64 {
        match self {
            Self::Login(l) => l.created_ms,
            Self::Note(n) => n.common.created_ms,
            Self::Card(c) => c.common.created_ms,
            Self::Identity(i) => i.common.created_ms,
            Self::SshKey(k) => k.common.created_ms,
        }
    }

    /// Last modification time, Unix milliseconds.
    pub fn modified_ms(&self) -> i64 {
        match self {
            Self::Login(l) => l.modified_ms,
            Self::Note(n) => n.common.modified_ms,
            Self::Card(c) => c.common.modified_ms,
            Self::Identity(i) => i.common.modified_ms,
            Self::SshKey(k) => k.common.modified_ms,
        }
    }

    /// Time moved to trash, or `None`.
    pub fn trashed_ms(&self) -> Option<i64> {
        match self {
            Self::Login(l) => l.trashed_ms,
            Self::Note(n) => n.common.trashed_ms,
            Self::Card(c) => c.common.trashed_ms,
            Self::Identity(i) => i.common.trashed_ms,
            Self::SshKey(k) => k.common.trashed_ms,
        }
    }

    /// Sets the creation, modification and trash times (the vault's, not the caller's).
    pub(crate) fn set_times(&mut self, created: i64, modified: i64, trashed: Option<i64>) {
        match self {
            Self::Login(l) => {
                l.created_ms = created;
                l.modified_ms = modified;
                l.trashed_ms = trashed;
            }
            Self::Note(Note { common })
            | Self::Card(Card { common, .. })
            | Self::Identity(Identity { common, .. })
            | Self::SshKey(SshKey { common, .. }) => {
                common.created_ms = created;
                common.modified_ms = modified;
                common.trashed_ms = trashed;
            }
        }
    }

    /// Sets the trash time.
    pub(crate) fn set_trashed(&mut self, t: Option<i64>) {
        let (c, m) = (self.created_ms(), self.modified_ms());
        self.set_times(c, m, t);
    }

    /// The unknown fields of the item (membership registers included).
    pub fn extra(&self) -> &[(u64, Value)] {
        match self {
            Self::Login(l) => &l.extra,
            Self::Note(n) => &n.common.extra,
            Self::Card(c) => &c.common.extra,
            Self::Identity(i) => &i.common.extra,
            Self::SshKey(k) => &k.common.extra,
        }
    }

    /// The unknown fields, mutable (the importer moves memberships out of them).
    pub fn extra_mut(&mut self) -> &mut Vec<(u64, Value)> {
        match self {
            Self::Login(l) => &mut l.extra,
            Self::Note(n) => &mut n.common.extra,
            Self::Card(c) => &mut c.common.extra,
            Self::Identity(i) => &mut i.common.extra,
            Self::SshKey(k) => &mut k.common.extra,
        }
    }

    /// Every field of the item by id, type (field 0) first: what an archive stores. Contains
    /// secrets; the values zeroize on drop.
    pub fn to_fields(&self) -> Vec<(u64, Value)> {
        crate::fields::writes_for_new_item(self)
    }

    /// The item an archive's field list describes, or `None` for a type this version does not
    /// list (collections, unknown types) or a missing type. Lenient like every reader: a
    /// wrong-typed value reads as empty and a grouped value this version cannot decode is kept
    /// in `extra`.
    pub fn from_fields(fields: Vec<(u64, Value)>) -> Option<Self> {
        crate::fields::item_from_fields(fields)
    }

    /// The note, if this is one.
    pub fn as_note(&self) -> Option<&Note> {
        match self {
            Self::Note(n) => Some(n),
            _ => None,
        }
    }

    /// The card, if this is one.
    pub fn as_card(&self) -> Option<&Card> {
        match self {
            Self::Card(c) => Some(c),
            _ => None,
        }
    }

    /// The identity, if this is one.
    pub fn as_identity(&self) -> Option<&Identity> {
        match self {
            Self::Identity(i) => Some(i),
            _ => None,
        }
    }

    /// The SSH key, if this is one.
    pub fn as_ssh_key(&self) -> Option<&SshKey> {
        match self {
            Self::SshKey(k) => Some(k),
            _ => None,
        }
    }

    /// Normalises and checks the item against the API limits (ADR 0011 §6): card numbers lose
    /// spaces and dashes, an SSH public key is derived or checked, and every cap is enforced.
    /// Logins have no caps here.
    ///
    /// # Errors
    /// [`crate::Error::InvalidItem`] naming (without content) what is wrong.
    pub fn normalize_and_check(&mut self) -> Result<(), crate::Error> {
        match self {
            Self::Login(_) => Ok(()),
            Self::Note(n) => n.check(),
            Self::Card(c) => c.normalize_and_check(),
            Self::Identity(i) => i.check(),
            Self::SshKey(k) => k.normalize_and_check(),
        }
    }
}

/// A decrypted item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// 16-byte random identifier.
    pub id: [u8; 16],
    /// The content.
    pub data: ItemData,
}

impl Item {
    /// The login inside, if this is one.
    pub fn as_login(&self) -> Option<&Login> {
        match &self.data {
            ItemData::Login(l) => Some(l),
            _ => None,
        }
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Serialises an item's data to the Milestone A flat payload.
pub(crate) fn encode_flat(data: &ItemData) -> zeroize::Zeroizing<Vec<u8>> {
    let ItemData::Login(l) = data else {
        return zeroize::Zeroizing::new(Vec::new());
    };
    let k = |n: u64| Value::Int(i128::from(n));
    let mut m = vec![
        (k(key::TYPE), Value::Int(TYPE_LOGIN)),
        (k(key::TITLE), text(&l.title)),
        (k(key::USERNAME), text(&l.username)),
        (k(key::PASSWORD), text(&l.password)),
        (
            k(key::URLS),
            Value::Array(l.urls.iter().map(|u| text(u)).collect()),
        ),
        (k(key::NOTES), text(&l.notes)),
        (k(key::FAVORITE), Value::Bool(l.favorite)),
        (k(key::CREATED), Value::Int(i128::from(l.created_ms))),
        (k(key::MODIFIED), Value::Int(i128::from(l.modified_ms))),
    ];
    if let Some(t) = &l.totp {
        m.push((k(key::TOTP), text(t)));
    }
    if let Some(t) = l.trashed_ms {
        m.push((k(key::TRASHED), Value::Int(i128::from(t))));
    }
    m.extend(l.extra.iter().map(|(n, v)| (k(*n), v.clone())));
    let mut v = Value::Map(m);
    let out = zeroize::Zeroizing::new(cbor::encode(&v));
    v.zeroize();
    out
}

/// Parses a Milestone A flat item payload. Fails unless the bytes are canonical and well-typed.
pub(crate) fn decode_flat(bytes: &[u8]) -> Result<ItemData, Error> {
    let mut v = cbor::decode(bytes).map_err(|_| Error::Corrupt)?;
    let r = from_value(&mut v);
    v.zeroize();
    let data = r?;
    // Defence in depth: the decoder is strict, but re-encoding must reproduce the input.
    if encode_flat(&data).as_slice() != bytes {
        return Err(Error::Corrupt);
    }
    Ok(data)
}

fn from_value(v: &mut Value) -> Result<ItemData, Error> {
    let Value::Map(entries) = v else {
        return Err(Error::Corrupt);
    };
    let mut l = Login::new("", "", "");
    let (mut ty, mut seen) = (None, 0u32);
    for (k, val) in entries.iter_mut() {
        let Value::Int(n) = k else {
            return Err(Error::Corrupt);
        };
        let Ok(n) = u64::try_from(*n) else {
            return Err(Error::Corrupt);
        };
        let take_str = |val: &mut Value| match val {
            Value::Text(s) => Ok(std::mem::take(s)),
            _ => Err(Error::Corrupt),
        };
        let take_int = |val: &Value| match val {
            Value::Int(i) => i64::try_from(*i).map_err(|_| Error::Corrupt),
            _ => Err(Error::Corrupt),
        };
        let bit = match n {
            key::TYPE => {
                let Value::Int(t) = val else {
                    return Err(Error::Corrupt);
                };
                ty = Some(*t);
                1
            }
            key::TITLE => {
                l.title = take_str(val)?;
                2
            }
            key::USERNAME => {
                l.username = take_str(val)?;
                4
            }
            key::PASSWORD => {
                l.password = take_str(val)?;
                8
            }
            key::URLS => {
                let Value::Array(a) = val else {
                    return Err(Error::Corrupt);
                };
                l.urls = a.iter_mut().map(take_str).collect::<Result<_, _>>()?;
                16
            }
            key::NOTES => {
                l.notes = take_str(val)?;
                32
            }
            key::TOTP => {
                l.totp = Some(take_str(val)?);
                0
            }
            key::FAVORITE => {
                let Value::Bool(b) = val else {
                    return Err(Error::Corrupt);
                };
                l.favorite = *b;
                64
            }
            key::CREATED => {
                l.created_ms = take_int(val)?;
                128
            }
            key::MODIFIED => {
                l.modified_ms = take_int(val)?;
                256
            }
            key::TRASHED => {
                l.trashed_ms = Some(take_int(val)?);
                0
            }
            other => {
                l.extra.push((other, std::mem::replace(val, Value::Null)));
                0
            }
        };
        seen |= bit;
    }
    if ty != Some(TYPE_LOGIN) || seen != 511 {
        return Err(Error::Corrupt);
    }
    Ok(ItemData::Login(l))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Login {
        let mut l = Login::new("GitHub", "octo", "hunter2");
        l.urls = vec![
            "https://github.com/login".into(),
            "https://www.github.com".into(),
        ];
        l.notes = "n".into();
        l.totp = Some("JBSWY3DPEHPK3PXP".into());
        l.favorite = true;
        l.created_ms = 1_700_000_000_000;
        l.modified_ms = 1_700_000_000_500;
        l.trashed_ms = Some(1_700_000_001_000);
        l
    }

    #[test]
    fn roundtrip() {
        let d = ItemData::Login(sample());
        let b = encode_flat(&d);
        assert_eq!(decode_flat(&b).unwrap(), d);
        assert_eq!(b[0], 0xab); // map of 11 entries
    }

    #[test]
    fn unknown_keys_roundtrip_unchanged() {
        let mut l = sample();
        l.extra = vec![
            (26, Value::Text("future".into())),
            (
                99,
                Value::Array(vec![Value::Int(-5), Value::Bytes(vec![1])]),
            ),
            (1000, Value::Map(vec![(Value::Int(1), Value::Null)])),
        ];
        let b = encode_flat(&ItemData::Login(l.clone()));
        let ItemData::Login(back) = decode_flat(&b).unwrap() else {
            panic!("not a login");
        };
        assert_eq!(back.extra, l.extra);
        assert_eq!(encode_flat(&ItemData::Login(back)).as_slice(), b.as_slice());
    }

    #[test]
    fn rejects_bad_payloads() {
        assert!(decode_flat(&[]).is_err());
        assert!(decode_flat(&[0xa0]).is_err()); // empty map: missing keys
        assert!(decode_flat(&[0x80]).is_err());
        let b = encode_flat(&ItemData::Login(sample()));
        for n in 0..b.len() {
            assert!(decode_flat(&b[..n]).is_err());
        }
    }
}
