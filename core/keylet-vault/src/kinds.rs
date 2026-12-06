//! The typed views of the item kinds other than a login, and of a collection (ADR 0011 §3-§6).
//!
//! Every view is a lens over the sync engine's field registers: [`Note`], [`Card`], [`Identity`]
//! and [`SshKey`] read their known fields and keep every other field in `extra`, so a value this
//! version does not understand (a newer client's field, a map it cannot decode) travels
//! through an edit untouched. Writes are the difference to the previous view, like a login's.

use crate::fields::id;
use crate::ssh::{self, SshKeyError, SshKeyInfo};
use keylet_cbor::Value;
use keylet_sync::ItemState;
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Cap of a note body (every kind's `notes`), in bytes: 64 KiB, the import `MAX_FIELD`.
pub const MAX_NOTES: usize = 64 * 1024;
/// Cap of every other text field and every member of a grouped value, in bytes.
pub const MAX_TEXT: usize = 1024;
/// Cap of a collection name, in characters.
pub const MAX_COLLECTION_NAME: usize = 64;

/// A text field read from `state`: empty for a missing, null or wrong-typed value.
fn text_at(state: &ItemState, f: u64) -> String {
    match state.value(f) {
        Some(Value::Text(s)) => s.clone(),
        _ => String::new(),
    }
}

fn int_at(state: &ItemState, f: u64) -> Option<i64> {
    match state.value(f) {
        Some(Value::Int(i)) => i64::try_from(*i).ok(),
        _ => None,
    }
}

fn put_text(m: &mut BTreeMap<u64, Value>, f: u64, s: &str) {
    if !s.is_empty() {
        m.insert(f, Value::Text(s.to_owned()));
    }
}

/// A grouped value as a map of text members keyed `0..n`; `None` if it is anything else (the
/// caller then keeps the raw value as an unknown field).
fn group_of(v: &Value, n: usize) -> Option<Vec<String>> {
    let Value::Map(pairs) = v else {
        return None;
    };
    let mut out = vec![String::new(); n];
    for (k, val) in pairs {
        let (Value::Int(k), Value::Text(s)) = (k, val) else {
            return None;
        };
        let k = usize::try_from(*k).ok().filter(|k| *k < n)?;
        out[k].clone_from(s);
    }
    Some(out)
}

fn group_value(members: &[&str]) -> Option<Value> {
    let pairs: Vec<(Value, Value)> = members
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.is_empty())
        .map(|(i, s)| (Value::Int(i as i128), Value::Text((*s).to_owned())))
        .collect();
    (!pairs.is_empty()).then_some(Value::Map(pairs))
}

/// What every non-login kind has: the shared fields of ADR 0011 §3 and the fields this version
/// does not know. Zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Common {
    /// Display title (field 16).
    pub title: String,
    /// Free-form notes (field 20), capped at [`MAX_NOTES`].
    pub notes: String,
    /// Pinned by the user (field 1).
    pub favorite: bool,
    /// Creation time, Unix milliseconds (field 3).
    pub created_ms: i64,
    /// Last modification time, Unix milliseconds (field 4).
    pub modified_ms: i64,
    /// Time moved to trash, or `None` (field 2).
    pub trashed_ms: Option<i64>,
    /// Fields this version does not know, by field id (collection memberships included). Only
    /// entries whose value changed are written back; a missing entry is never cleared, and
    /// membership fields are never written through an item edit.
    pub extra: Vec<(u64, Value)>,
}

impl Common {
    /// A title and nothing else.
    pub fn new(title: &str) -> Self {
        Self {
            title: title.into(),
            notes: String::new(),
            favorite: false,
            created_ms: 0,
            modified_ms: 0,
            trashed_ms: None,
            extra: Vec::new(),
        }
    }

    /// Reads the shared fields; `own` are the kind's own field ids (not unknown). The caller
    /// may add undecodable values to `extra` afterwards.
    fn read(state: &ItemState, own: &[u64]) -> Self {
        let extra = state
            .fields()
            .filter(|(f, _)| !SHARED.contains(f) && !own.contains(f))
            .filter_map(|(f, r)| {
                let v = r.winner()?.value.get();
                (*v != Value::Null).then(|| (f, v.clone()))
            })
            .collect();
        Self {
            title: text_at(state, id::TITLE),
            notes: text_at(state, id::NOTES),
            favorite: matches!(state.value(id::FAVORITE), Some(Value::Bool(true))),
            created_ms: int_at(state, id::CREATED).unwrap_or(0),
            modified_ms: int_at(state, id::MODIFIED).unwrap_or(0),
            trashed_ms: int_at(state, id::TRASHED),
            extra,
        }
    }

    /// The shared fields as a field map (empty text omitted).
    fn map(&self) -> BTreeMap<u64, Value> {
        let mut m = BTreeMap::new();
        m.insert(id::FAVORITE, Value::Bool(self.favorite));
        m.insert(id::CREATED, Value::Int(i128::from(self.created_ms)));
        m.insert(id::MODIFIED, Value::Int(i128::from(self.modified_ms)));
        if let Some(t) = self.trashed_ms {
            m.insert(id::TRASHED, Value::Int(i128::from(t)));
        }
        put_text(&mut m, id::TITLE, &self.title);
        put_text(&mut m, id::NOTES, &self.notes);
        m
    }

    /// Adds the unknown fields to `m` unless a typed field already holds that id.
    fn overlay_extra(&self, m: &mut BTreeMap<u64, Value>) {
        for (k, v) in &self.extra {
            m.entry(*k).or_insert_with(|| v.clone());
        }
    }

    fn check(&self) -> Result<(), crate::Error> {
        if self.notes.len() > MAX_NOTES {
            return Err(crate::Error::InvalidItem("notes too long"));
        }
        if self.title.len() > MAX_TEXT {
            return Err(crate::Error::InvalidItem("title too long"));
        }
        Ok(())
    }
}

/// Ids every non-login kind reads as shared fields.
const SHARED: [u64; 7] = [
    id::TYPE,
    id::FAVORITE,
    id::TRASHED,
    id::CREATED,
    id::MODIFIED,
    id::TITLE,
    id::NOTES,
];

fn check_text(s: &str, what: &'static str) -> Result<(), crate::Error> {
    if s.len() > MAX_TEXT {
        Err(crate::Error::InvalidItem(what))
    } else {
        Ok(())
    }
}

/// A secure note (type 1): a title and a body. The body is the shared `notes` field.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Note {
    /// The shared fields; `common.notes` is the body.
    pub common: Common,
}

impl Note {
    /// A note with a title and a body.
    pub fn new(title: &str, body: &str) -> Self {
        let mut common = Common::new(title);
        common.notes = body.into();
        Self { common }
    }
}

/// The expiry of a card (field 27, one register): either part may be unknown.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct CardExpiry {
    /// Month, 1–12.
    pub month: Option<u8>,
    /// Year, four digits.
    pub year: Option<u16>,
}

impl CardExpiry {
    fn value(self) -> Option<Value> {
        let mut m = Vec::new();
        if let Some(mo) = self.month {
            m.push((Value::Int(0), Value::Int(i128::from(mo))));
        }
        if let Some(y) = self.year {
            m.push((Value::Int(1), Value::Int(i128::from(y))));
        }
        (!m.is_empty()).then_some(Value::Map(m))
    }

    fn of(v: &Value) -> Option<Self> {
        let Value::Map(pairs) = v else {
            return None;
        };
        let mut out = Self::default();
        for (k, val) in pairs {
            let (Value::Int(k), Value::Int(n)) = (k, val) else {
                return None;
            };
            match k {
                0 => out.month = Some(u8::try_from(*n).ok()?),
                1 => out.year = Some(u16::try_from(*n).ok()?),
                _ => return None,
            }
        }
        Some(out)
    }
}

/// A payment card (type 2). The number and the security code are secret fields.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    /// The shared fields.
    pub common: Common,
    /// Name on the card (field 24).
    pub holder: String,
    /// Brand (field 25), Bitwarden's strings ("Visa", "Amex", …); empty means "derive from the
    /// number" ([`Card::effective_brand`]).
    pub brand: String,
    /// Card number (field 26), digits only after normalising; secret.
    pub number: String,
    /// Expiry (field 27).
    #[zeroize(skip)]
    pub expiry: CardExpiry,
    /// Security code (field 28); secret.
    pub code: String,
}

impl Card {
    /// A card with a title and everything else empty.
    pub fn new(title: &str) -> Self {
        Self {
            common: Common::new(title),
            holder: String::new(),
            brand: String::new(),
            number: String::new(),
            expiry: CardExpiry::default(),
            code: String::new(),
        }
    }

    /// The brand shown: the stored one, else the one the number's leading digits name (offline,
    /// no BIN lookup), else empty.
    pub fn effective_brand(&self) -> String {
        if self.brand.is_empty() {
            brand_of_number(&self.number).unwrap_or("").to_owned()
        } else {
            self.brand.clone()
        }
    }

    /// The last four digits of the number, empty when it has fewer.
    pub fn last_four(&self) -> &str {
        let n = self.number.len();
        if n >= 4 && self.number.is_char_boundary(n - 4) {
            &self.number[n - 4..]
        } else {
            ""
        }
    }
}

/// Removes spaces and dashes from a card number.
pub fn normalize_card_number(s: &str) -> String {
    s.chars().filter(|c| *c != ' ' && *c != '-').collect()
}

/// Luhn check of a digit string; a warning for the UI, never a block (ADR 0011 §4).
pub fn luhn_valid(number: &str) -> bool {
    if number.len() < 2 || !number.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let sum: u32 = number
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            if i % 2 == 1 {
                let d2 = d * 2;
                if d2 > 9 { d2 - 9 } else { d2 }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// The brand the leading digits of `number` name, using Bitwarden's strings.
pub fn brand_of_number(number: &str) -> Option<&'static str> {
    let digits: Vec<u32> = number
        .bytes()
        .map_while(|b| b.is_ascii_digit().then(|| u32::from(b - b'0')))
        .collect();
    let prefix = |n: usize| -> u32 { digits.iter().take(n).fold(0, |a, d| a * 10 + d) };
    let len = digits.len();
    if len < 4 {
        return None;
    }
    let (p1, p2, p3, p4) = (prefix(1), prefix(2), prefix(3), prefix(4));
    Some(if p1 == 4 {
        "Visa"
    } else if p2 == 34 || p2 == 37 {
        "Amex"
    } else if (51..=55).contains(&p2) || (2221..=2720).contains(&p4) {
        "Mastercard"
    } else if p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) {
        "Discover"
    } else if (3528..=3589).contains(&p4) {
        "JCB"
    } else if (300..=305).contains(&p3) || p2 == 36 || p2 == 38 || p2 == 39 {
        "Diners Club"
    } else if p2 == 62 {
        "UnionPay"
    } else if [50, 56, 57, 58, 59, 60, 61, 63, 64, 67].contains(&p2) {
        "Maestro"
    } else {
        return None;
    })
}

/// The name part of an identity (field 32, one register).
#[derive(Clone, Default, PartialEq, Eq, Zeroize)]
pub struct IdentityName {
    /// Honorific ("Dr", "Ms").
    pub title: String,
    /// Given name.
    pub first: String,
    /// Middle name.
    pub middle: String,
    /// Family name.
    pub last: String,
}

impl IdentityName {
    fn is_empty(&self) -> bool {
        self.title.is_empty()
            && self.first.is_empty()
            && self.middle.is_empty()
            && self.last.is_empty()
    }

    /// "First Middle Last" without the honorific, single-spaced.
    pub fn display(&self) -> String {
        [&self.first, &self.middle, &self.last]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The postal address of an identity (field 33, one register).
#[derive(Clone, Default, PartialEq, Eq, Zeroize)]
pub struct IdentityAddress {
    /// First address line.
    pub line1: String,
    /// Second address line.
    pub line2: String,
    /// Third address line.
    pub line3: String,
    /// City.
    pub city: String,
    /// State or region.
    pub region: String,
    /// Postal code.
    pub postal_code: String,
    /// Country.
    pub country: String,
}

impl IdentityAddress {
    fn members(&self) -> [&str; 7] {
        [
            &self.line1,
            &self.line2,
            &self.line3,
            &self.city,
            &self.region,
            &self.postal_code,
            &self.country,
        ]
    }

    fn is_empty(&self) -> bool {
        self.members().iter().all(|s| s.is_empty())
    }
}

/// An identity (type 3). The national id, passport and licence numbers are secret fields.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    /// The shared fields.
    pub common: Common,
    /// Name (field 32).
    pub name: IdentityName,
    /// Address (field 33).
    pub address: IdentityAddress,
    /// Email (field 34).
    pub email: String,
    /// Phone (field 35).
    pub phone: String,
    /// Company (field 36).
    pub company: String,
    /// Username (field 37).
    pub username: String,
    /// National id / SSN (field 38); secret.
    pub national_id: String,
    /// Passport number (field 39); secret.
    pub passport: String,
    /// Licence number (field 40); secret.
    pub license: String,
}

impl Identity {
    /// An identity with a title and everything else empty.
    pub fn new(title: &str) -> Self {
        Self {
            common: Common::new(title),
            name: IdentityName::default(),
            address: IdentityAddress::default(),
            email: String::new(),
            phone: String::new(),
            company: String::new(),
            username: String::new(),
            national_id: String::new(),
            passport: String::new(),
            license: String::new(),
        }
    }

    /// True when no personal detail is filled in (the title and notes do not count).
    pub fn is_blank(&self) -> bool {
        self.name.is_empty()
            && self.address.is_empty()
            && [
                &self.email,
                &self.phone,
                &self.company,
                &self.username,
                &self.national_id,
                &self.passport,
                &self.license,
            ]
            .iter()
            .all(|s| s.is_empty())
    }
}

/// An SSH key (type 4). The private key is a secret field; the public line is derived from it
/// and checked on write.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SshKey {
    /// The shared fields.
    pub common: Common,
    /// The private key as an `openssh-key-v1` PEM with cipher `none` (field 48, member 0).
    pub private_key: String,
    /// The public key as an `authorized_keys` line (member 1); empty on input means "derive".
    pub public_key: String,
}

impl SshKey {
    /// An empty key record with a title; fill `private_key` (and optionally `public_key`).
    pub fn new(title: &str) -> Self {
        Self {
            common: Common::new(title),
            private_key: String::new(),
            public_key: String::new(),
        }
    }

    /// A key from material the `ssh` module produced.
    pub fn from_material(title: &str, m: ssh::SshKeyMaterial) -> Self {
        let (private, public) = m.into_parts();
        Self {
            common: Common::new(title),
            private_key: private.to_string(),
            public_key: public,
        }
    }

    /// What the public key says (kind, fingerprint, comment), or `None` when it does not parse.
    pub fn info(&self) -> Option<SshKeyInfo> {
        ssh::describe(&self.public_key).ok()
    }
}

/// A collection (type 64): a name, an icon key, a colour key and a sort key (ADR 0011 §5).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Collection {
    /// Name (field 16), 1–[`MAX_COLLECTION_NAME`] characters.
    pub name: String,
    /// Icon key from the fixed Keylet set (field 64); an unknown key shows the default.
    pub icon: String,
    /// Colour key from the fixed Keylet set (field 65).
    pub color: String,
    /// Fractional-index sort key (field 66); empty sorts by name.
    pub sort_key: String,
    /// Creation time, Unix milliseconds (field 3).
    pub created_ms: i64,
    /// Last modification time (field 4).
    pub modified_ms: i64,
    /// Time moved to trash (field 2), or `None`.
    pub trashed_ms: Option<i64>,
    /// Fields this version does not know.
    pub extra: Vec<(u64, Value)>,
}

impl Collection {
    /// A collection with the default icon and colour.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            icon: "folder".into(),
            color: "graphite".into(),
            sort_key: String::new(),
            created_ms: 0,
            modified_ms: 0,
            trashed_ms: None,
            extra: Vec::new(),
        }
    }

    pub(crate) fn check(&self) -> Result<(), crate::Error> {
        let n = self.name.chars().count();
        if n == 0 || n > MAX_COLLECTION_NAME || self.name.trim().is_empty() {
            return Err(crate::Error::InvalidItem(
                "collection name must be 1 to 64 characters",
            ));
        }
        check_text(&self.icon, "icon key too long")?;
        check_text(&self.color, "colour key too long")?;
        check_text(&self.sort_key, "sort key too long")
    }
}

impl core::fmt::Debug for Collection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Collection names can be sensitive ("Bank – divorce"): never printed.
        f.write_str("Collection { [redacted] }")
    }
}

macro_rules! redacted_debug {
    ($($t:ident),*) => {$(
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($t), " { [redacted] }"))
            }
        }
    )*};
}
redacted_debug!(Common, Note, Card, Identity, SshKey);

// ---- engine mapping ------------------------------------------------------------------------

/// Whether `f` is a field of the kind (not an unknown field).
pub(crate) fn card_ids() -> &'static [u64] {
    &[
        id::CARD_HOLDER,
        id::CARD_BRAND,
        id::CARD_NUMBER,
        id::CARD_EXPIRY,
        id::CARD_CODE,
    ]
}

pub(crate) fn identity_ids() -> &'static [u64] {
    &[
        id::ID_NAME,
        id::ID_ADDRESS,
        id::ID_EMAIL,
        id::ID_PHONE,
        id::ID_COMPANY,
        id::ID_USERNAME,
        id::ID_NATIONAL,
        id::ID_PASSPORT,
        id::ID_LICENSE,
    ]
}

impl Note {
    pub(crate) fn read(state: &ItemState) -> Self {
        Self {
            common: Common::read(state, &[]),
        }
    }

    pub(crate) fn field_map(&self) -> BTreeMap<u64, Value> {
        let mut m = self.common.map();
        self.common.overlay_extra(&mut m);
        m
    }

    pub(crate) fn check(&self) -> Result<(), crate::Error> {
        self.common.check()
    }
}

impl Card {
    pub(crate) fn read(state: &ItemState) -> Self {
        let mut common = Common::read(state, card_ids());
        let expiry = match state.value(id::CARD_EXPIRY) {
            None | Some(Value::Null) => CardExpiry::default(),
            Some(v) => CardExpiry::of(v).unwrap_or_else(|| {
                common.extra.push((id::CARD_EXPIRY, v.clone()));
                common.extra.sort_by_key(|(k, _)| *k);
                CardExpiry::default()
            }),
        };
        Self {
            holder: text_at(state, id::CARD_HOLDER),
            brand: text_at(state, id::CARD_BRAND),
            number: text_at(state, id::CARD_NUMBER),
            expiry,
            code: text_at(state, id::CARD_CODE),
            common,
        }
    }

    pub(crate) fn field_map(&self) -> BTreeMap<u64, Value> {
        let mut m = self.common.map();
        put_text(&mut m, id::CARD_HOLDER, &self.holder);
        put_text(&mut m, id::CARD_BRAND, &self.brand);
        put_text(&mut m, id::CARD_NUMBER, &self.number);
        if let Some(v) = self.expiry.value() {
            m.insert(id::CARD_EXPIRY, v);
        }
        put_text(&mut m, id::CARD_CODE, &self.code);
        self.common.overlay_extra(&mut m);
        m
    }

    /// Normalises the number and checks every limit.
    pub(crate) fn normalize_and_check(&mut self) -> Result<(), crate::Error> {
        self.common.check()?;
        let n = normalize_card_number(&self.number);
        self.number.zeroize();
        self.number = n;
        if !self.number.is_empty()
            && !(self.number.len() >= 8
                && self.number.len() <= 19
                && self.number.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(crate::Error::InvalidItem(
                "card number must be 8 to 19 digits",
            ));
        }
        check_text(&self.holder, "card holder too long")?;
        check_text(&self.brand, "card brand too long")?;
        check_text(&self.code, "security code too long")?;
        if let Some(m) = self.expiry.month
            && !(1..=12).contains(&m)
        {
            return Err(crate::Error::InvalidItem("expiry month must be 1 to 12"));
        }
        if let Some(y) = self.expiry.year
            && !(1000..=9999).contains(&y)
        {
            return Err(crate::Error::InvalidItem(
                "expiry year must have four digits",
            ));
        }
        Ok(())
    }
}

impl Identity {
    pub(crate) fn read(state: &ItemState) -> Self {
        let mut common = Common::read(state, identity_ids());
        let keep_raw = |f: u64, common: &mut Common| {
            if let Some(v) = state.value(f).filter(|v| **v != Value::Null) {
                common.extra.push((f, v.clone()));
                common.extra.sort_by_key(|(k, _)| *k);
            }
        };
        let name = match state.value(id::ID_NAME) {
            None | Some(Value::Null) => IdentityName::default(),
            Some(v) => match group_of(v, 4) {
                Some(mut g) => IdentityName {
                    last: g.pop().unwrap_or_default(),
                    middle: g.pop().unwrap_or_default(),
                    first: g.pop().unwrap_or_default(),
                    title: g.pop().unwrap_or_default(),
                },
                None => {
                    keep_raw(id::ID_NAME, &mut common);
                    IdentityName::default()
                }
            },
        };
        let address = match state.value(id::ID_ADDRESS) {
            None | Some(Value::Null) => IdentityAddress::default(),
            Some(v) => match group_of(v, 7) {
                Some(g) => {
                    let mut it = g.into_iter();
                    let mut next = || it.next().unwrap_or_default();
                    IdentityAddress {
                        line1: next(),
                        line2: next(),
                        line3: next(),
                        city: next(),
                        region: next(),
                        postal_code: next(),
                        country: next(),
                    }
                }
                None => {
                    keep_raw(id::ID_ADDRESS, &mut common);
                    IdentityAddress::default()
                }
            },
        };
        Self {
            name,
            address,
            email: text_at(state, id::ID_EMAIL),
            phone: text_at(state, id::ID_PHONE),
            company: text_at(state, id::ID_COMPANY),
            username: text_at(state, id::ID_USERNAME),
            national_id: text_at(state, id::ID_NATIONAL),
            passport: text_at(state, id::ID_PASSPORT),
            license: text_at(state, id::ID_LICENSE),
            common,
        }
    }

    pub(crate) fn field_map(&self) -> BTreeMap<u64, Value> {
        let mut m = self.common.map();
        if !self.name.is_empty()
            && let Some(v) = group_value(&[
                &self.name.title,
                &self.name.first,
                &self.name.middle,
                &self.name.last,
            ])
        {
            m.insert(id::ID_NAME, v);
        }
        if !self.address.is_empty()
            && let Some(v) = group_value(&self.address.members())
        {
            m.insert(id::ID_ADDRESS, v);
        }
        put_text(&mut m, id::ID_EMAIL, &self.email);
        put_text(&mut m, id::ID_PHONE, &self.phone);
        put_text(&mut m, id::ID_COMPANY, &self.company);
        put_text(&mut m, id::ID_USERNAME, &self.username);
        put_text(&mut m, id::ID_NATIONAL, &self.national_id);
        put_text(&mut m, id::ID_PASSPORT, &self.passport);
        put_text(&mut m, id::ID_LICENSE, &self.license);
        self.common.overlay_extra(&mut m);
        m
    }

    pub(crate) fn check(&self) -> Result<(), crate::Error> {
        self.common.check()?;
        for s in [
            &self.name.title,
            &self.name.first,
            &self.name.middle,
            &self.name.last,
            &self.email,
            &self.phone,
            &self.company,
            &self.username,
            &self.national_id,
            &self.passport,
            &self.license,
        ] {
            check_text(s, "identity field too long")?;
        }
        for s in self.address.members() {
            check_text(s, "address field too long")?;
        }
        Ok(())
    }
}

impl SshKey {
    pub(crate) fn read(state: &ItemState) -> Self {
        let mut common = Common::read(state, &[id::SSH_KEY]);
        let (mut private_key, mut public_key) = (String::new(), String::new());
        match state.value(id::SSH_KEY) {
            None | Some(Value::Null) => {}
            Some(v) => match group_of(v, 2) {
                Some(mut g) => {
                    public_key = g.pop().unwrap_or_default();
                    private_key = g.pop().unwrap_or_default();
                }
                None => {
                    common.extra.push((id::SSH_KEY, v.clone()));
                    common.extra.sort_by_key(|(k, _)| *k);
                }
            },
        }
        Self {
            common,
            private_key,
            public_key,
        }
    }

    pub(crate) fn field_map(&self) -> BTreeMap<u64, Value> {
        let mut m = self.common.map();
        if let Some(v) = group_value(&[&self.private_key, &self.public_key]) {
            m.insert(id::SSH_KEY, v);
        }
        self.common.overlay_extra(&mut m);
        m
    }

    /// Checks the caps, that the private key parses, and that the public line is its public key
    /// (derived when empty). Rewrites `public_key` to the canonical line.
    pub(crate) fn normalize_and_check(&mut self) -> Result<(), crate::Error> {
        self.common.check()?;
        if self.private_key.is_empty() {
            // A key without a private part is only legal as an untouched unknown value.
            return Err(crate::Error::InvalidItem("an SSH key needs a private key"));
        }
        self.public_key =
            ssh::normalize_pair(&self.private_key, &self.public_key).map_err(|e| match e {
                SshKeyError::Mismatch => crate::Error::InvalidItem("public key does not match"),
                SshKeyError::TooLarge => crate::Error::InvalidItem("SSH key too large"),
                _ => crate::Error::InvalidItem("not a valid OpenSSH private key"),
            })?;
        Ok(())
    }
}

impl Collection {
    pub(crate) fn read(state: &ItemState) -> Self {
        let extra = state
            .fields()
            .filter(|(f, _)| !COLLECTION_KNOWN.contains(f))
            .filter_map(|(f, r)| {
                let v = r.winner()?.value.get();
                (*v != Value::Null).then(|| (f, v.clone()))
            })
            .collect();
        Self {
            name: text_at(state, id::TITLE),
            icon: text_at(state, id::COLL_ICON),
            color: text_at(state, id::COLL_COLOR),
            sort_key: text_at(state, id::COLL_SORT),
            created_ms: int_at(state, id::CREATED).unwrap_or(0),
            modified_ms: int_at(state, id::MODIFIED).unwrap_or(0),
            trashed_ms: int_at(state, id::TRASHED),
            extra,
        }
    }

    pub(crate) fn field_map(&self) -> BTreeMap<u64, Value> {
        let mut m = BTreeMap::new();
        m.insert(id::CREATED, Value::Int(i128::from(self.created_ms)));
        m.insert(id::MODIFIED, Value::Int(i128::from(self.modified_ms)));
        if let Some(t) = self.trashed_ms {
            m.insert(id::TRASHED, Value::Int(i128::from(t)));
        }
        put_text(&mut m, id::TITLE, &self.name);
        put_text(&mut m, id::COLL_ICON, &self.icon);
        put_text(&mut m, id::COLL_COLOR, &self.color);
        put_text(&mut m, id::COLL_SORT, &self.sort_key);
        for (k, v) in &self.extra {
            m.entry(*k).or_insert_with(|| v.clone());
        }
        m
    }
}

/// Field ids a collection reads as its own.
const COLLECTION_KNOWN: [u64; 8] = [
    id::TYPE,
    id::TRASHED,
    id::CREATED,
    id::MODIFIED,
    id::TITLE,
    id::COLL_ICON,
    id::COLL_COLOR,
    id::COLL_SORT,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_and_brands() {
        assert!(luhn_valid("4242424242424242"));
        assert!(!luhn_valid("4242424242424241"));
        assert!(!luhn_valid("abcd"));
        assert_eq!(brand_of_number("4242424242424242"), Some("Visa"));
        assert_eq!(brand_of_number("378282246310005"), Some("Amex"));
        assert_eq!(brand_of_number("5555555555554444"), Some("Mastercard"));
        assert_eq!(brand_of_number("2223003122003222"), Some("Mastercard"));
        assert_eq!(brand_of_number("6011111111111117"), Some("Discover"));
        assert_eq!(brand_of_number("3530111333300000"), Some("JCB"));
        assert_eq!(brand_of_number("30569309025904"), Some("Diners Club"));
        assert_eq!(brand_of_number("1234"), None);
        assert_eq!(brand_of_number("42"), None);
        assert_eq!(
            normalize_card_number("4242 4242-4242 4242"),
            "4242424242424242"
        );
    }

    #[test]
    fn expiry_roundtrips_and_rejects_foreign_maps() {
        let e = CardExpiry {
            month: Some(7),
            year: Some(2031),
        };
        assert_eq!(CardExpiry::of(&e.value().unwrap()), Some(e));
        let only_year = CardExpiry {
            month: None,
            year: Some(2031),
        };
        assert_eq!(CardExpiry::of(&only_year.value().unwrap()), Some(only_year));
        assert_eq!(CardExpiry::default().value(), None);
        assert_eq!(CardExpiry::of(&Value::Text("07/31".into())), None);
        assert_eq!(
            CardExpiry::of(&Value::Map(vec![(Value::Int(5), Value::Int(1))])),
            None
        );
    }

    #[test]
    fn card_validation() {
        let mut c = Card::new("Visa");
        c.number = "4242 4242 4242 4242".into();
        c.expiry.month = Some(12);
        c.expiry.year = Some(2030);
        c.normalize_and_check().unwrap();
        assert_eq!(c.number, "4242424242424242");
        assert_eq!(c.last_four(), "4242");
        assert_eq!(c.effective_brand(), "Visa");
        c.brand = "Custom".into();
        assert_eq!(c.effective_brand(), "Custom");
        let mut bad = Card::new("x");
        bad.number = "12ab".into();
        assert!(bad.normalize_and_check().is_err());
        let mut bad = Card::new("x");
        bad.expiry.month = Some(13);
        assert!(bad.normalize_and_check().is_err());
        let mut bad = Card::new("x");
        bad.expiry.year = Some(31);
        assert!(bad.normalize_and_check().is_err());
        let mut bad = Card::new("x");
        bad.holder = "h".repeat(MAX_TEXT + 1);
        assert!(bad.normalize_and_check().is_err());
        // Luhn failure is not an error.
        let mut ok = Card::new("x");
        ok.number = "4242424242424241".into();
        ok.normalize_and_check().unwrap();
    }

    #[test]
    fn collection_names() {
        assert!(Collection::new("Bank").check().is_ok());
        assert!(Collection::new("").check().is_err());
        assert!(Collection::new("   ").check().is_err());
        assert!(Collection::new(&"é".repeat(64)).check().is_ok());
        assert!(Collection::new(&"é".repeat(65)).check().is_err());
    }
}
