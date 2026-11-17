//! The item model and its deterministic CBOR payload (CRYPTO §6.1, Milestone A key table).

use crate::Error;
use tuck_cbor::{self as cbor, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// CBOR map keys of the Milestone A flat payload. Keys 1-5 stay reserved for the §6.1 field
/// model; unknown keys are preserved in [`Login::extra`].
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

/// The kind of an item. More kinds slot in here later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// A website/app login.
    Login,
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
    /// Payload keys this version does not know, kept so newer clients' fields survive edits.
    pub extra: Vec<(u64, Value)>,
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
}

impl ItemData {
    /// The kind of this data.
    pub fn kind(&self) -> ItemKind {
        match self {
            Self::Login(_) => ItemKind::Login,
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
        }
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Serialises an item's data to deterministic CBOR.
pub(crate) fn encode(data: &ItemData) -> zeroize::Zeroizing<Vec<u8>> {
    let ItemData::Login(l) = data;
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

/// Parses an item payload. Fails unless the bytes are canonical and well-typed.
pub(crate) fn decode(bytes: &[u8]) -> Result<ItemData, Error> {
    let mut v = cbor::decode(bytes).map_err(|_| Error::Corrupt)?;
    let r = from_value(&mut v);
    v.zeroize();
    let data = r?;
    // Defence in depth: the decoder is strict, but re-encoding must reproduce the input.
    if encode(&data).as_slice() != bytes {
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
        let b = encode(&d);
        assert_eq!(decode(&b).unwrap(), d);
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
        let b = encode(&ItemData::Login(l.clone()));
        let ItemData::Login(back) = decode(&b).unwrap();
        assert_eq!(back.extra, l.extra);
        assert_eq!(encode(&ItemData::Login(back)).as_slice(), b.as_slice());
    }

    #[test]
    fn rejects_bad_payloads() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0xa0]).is_err()); // empty map: missing keys
        assert!(decode(&[0x80]).is_err());
        let b = encode(&ItemData::Login(sample()));
        for n in 0..b.len() {
            assert!(decode(&b[..n]).is_err());
        }
    }
}
