//! Secure notes, cards, identities, SSH keys and collections over the FFI (ADR 0011).
//!
//! Field ids never cross the boundary: collections are named by their item id (hex), and the
//! memberships of an item are a list of those ids. An SSH private key is never part of a record:
//! `ssh_key_private` hands it out only after a fresh master-password check, and
//! `ssh_key_private_after_local_auth` is the call an app makes after its own fresh biometric
//! check (Touch ID, Windows Hello).

use crate::{KeyletError, KeyletVault, hex_id, parse_id};
use keylet_vault::ssh::{self, SshKeyError};
use keylet_vault::{
    Card, CardExpiry, Collection, CollectionInfo, Identity, ItemData, Note, SshKey,
    sort_key_between,
};
use zeroize::Zeroizing;

/// The kind of an item. It is written when the item is created and never changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
    SshKey,
}

impl From<keylet_vault::ItemKind> for ItemKind {
    fn from(k: keylet_vault::ItemKind) -> Self {
        use keylet_vault::ItemKind as K;
        match k {
            K::Login => Self::Login,
            K::Note => Self::Note,
            K::Card => Self::Card,
            K::Identity => Self::Identity,
            K::SshKey => Self::SshKey,
        }
    }
}

fn ids(list: &[[u8; 16]]) -> Vec<String> {
    list.iter().map(hex_id).collect()
}

fn parse_ids(list: &[String]) -> Result<Vec<[u8; 16]>, KeyletError> {
    list.iter().map(|s| parse_id(s)).collect()
}

impl From<SshKeyError> for KeyletError {
    fn from(e: SshKeyError) -> Self {
        match e {
            SshKeyError::PassphraseRequired => Self::SshPassphraseRequired,
            SshKeyError::WrongPassphrase => Self::SshWrongPassphrase,
            // The Display text of every other variant is fixed and secret-free.
            other => Self::InvalidItem {
                message: other.to_string(),
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Notes
// ---------------------------------------------------------------------------------------------

/// A secure note with its body.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoteRecord {
    pub id: String,
    pub title: String,
    /// The body, at most 64 KiB.
    pub body: String,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    pub collections: Vec<String>,
}

impl std::fmt::Debug for NoteRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoteRecord { [redacted] }")
    }
}

/// The editable fields of a note.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoteInput {
    pub title: String,
    pub body: String,
    pub favorite: bool,
}

impl std::fmt::Debug for NoteInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoteInput { [redacted] }")
    }
}

// ---------------------------------------------------------------------------------------------
// Cards
// ---------------------------------------------------------------------------------------------

/// A payment card, including its number and security code. Only returned by `get_card`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardRecord {
    pub id: String,
    pub title: String,
    pub holder: String,
    /// The stored brand, empty when the app should show the derived one (`brand_shown`).
    pub brand: String,
    /// The brand to show: the stored one, else the one the number's prefix says, else empty.
    pub brand_shown: String,
    /// Digits only.
    pub number: String,
    /// The last four digits of the number, for display.
    pub last_four: String,
    /// 1 to 12, or `None` when unknown.
    pub expiry_month: Option<u8>,
    /// Four digits, or `None` when unknown.
    pub expiry_year: Option<u16>,
    pub code: String,
    pub notes: String,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    pub collections: Vec<String>,
}

impl std::fmt::Debug for CardRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardRecord { [redacted] }")
    }
}

/// The editable fields of a card. Spaces and dashes in the number are removed; a number that is
/// not 8 to 19 digits is `InvalidItem`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardInput {
    pub title: String,
    pub holder: String,
    pub brand: String,
    pub number: String,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub code: String,
    pub notes: String,
    pub favorite: bool,
}

impl std::fmt::Debug for CardInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardInput { [redacted] }")
    }
}

fn apply_card(input: CardInput, mut c: Card) -> Card {
    c.common.title = input.title;
    c.common.notes = input.notes;
    c.common.favorite = input.favorite;
    c.holder = input.holder;
    c.brand = input.brand;
    c.number = input.number;
    c.expiry = CardExpiry {
        month: input.expiry_month,
        year: input.expiry_year,
    };
    c.code = input.code;
    c
}

// ---------------------------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------------------------

/// An identity, including its national id, passport and licence numbers.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityRecord {
    pub id: String,
    pub title: String,
    pub name_title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub email: String,
    pub phone: String,
    pub company: String,
    pub username: String,
    pub national_id: String,
    pub passport: String,
    pub license: String,
    pub notes: String,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    pub collections: Vec<String>,
}

impl std::fmt::Debug for IdentityRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityRecord { [redacted] }")
    }
}

/// The editable fields of an identity.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityInput {
    pub title: String,
    pub name_title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub email: String,
    pub phone: String,
    pub company: String,
    pub username: String,
    pub national_id: String,
    pub passport: String,
    pub license: String,
    pub notes: String,
    pub favorite: bool,
}

impl std::fmt::Debug for IdentityInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityInput { [redacted] }")
    }
}

fn apply_identity(input: IdentityInput, mut i: Identity) -> Identity {
    i.common.title = input.title;
    i.common.notes = input.notes;
    i.common.favorite = input.favorite;
    i.name.title = input.name_title;
    i.name.first = input.first_name;
    i.name.middle = input.middle_name;
    i.name.last = input.last_name;
    i.address.line1 = input.address1;
    i.address.line2 = input.address2;
    i.address.line3 = input.address3;
    i.address.city = input.city;
    i.address.region = input.region;
    i.address.postal_code = input.postal_code;
    i.address.country = input.country;
    i.email = input.email;
    i.phone = input.phone;
    i.company = input.company;
    i.username = input.username;
    i.national_id = input.national_id;
    i.passport = input.passport;
    i.license = input.license;
    i
}

// ---------------------------------------------------------------------------------------------
// SSH keys
// ---------------------------------------------------------------------------------------------

/// An SSH key without its private half: what the app shows and copies freely.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshKeyRecord {
    pub id: String,
    pub title: String,
    /// "ED25519", "ECDSA-P256", "RSA-4096", …; empty when the stored public key is unreadable.
    pub key_type: String,
    /// The `authorized_keys` line.
    pub public_key: String,
    /// `SHA256:` and the base64 of the SHA-256 of the public key, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    /// The key's comment (what `authorized_keys` shows after the key).
    pub comment: String,
    pub notes: String,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    pub collections: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------------------------

/// A collection and how many live items it holds.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CollectionRecord {
    pub id: String,
    pub name: String,
    /// An icon key; an unknown key shows the default `folder`.
    pub icon: String,
    /// A colour key; an unknown key shows the default `graphite`.
    pub color: String,
    pub sort_key: String,
    pub item_count: u32,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
}

impl From<CollectionInfo> for CollectionRecord {
    fn from(c: CollectionInfo) -> Self {
        Self {
            id: hex_id(&c.id),
            name: c.name,
            icon: c.icon,
            color: c.color,
            sort_key: c.sort_key,
            item_count: c.item_count,
            created_ms: c.created_ms,
            modified_ms: c.modified_ms,
            trashed_ms: c.trashed_ms,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------------------------

fn wrong_kind<T>() -> Result<T, keylet_vault::Error> {
    Err(keylet_vault::Error::WrongKind)
}

#[uniffi::export]
impl KeyletVault {
    /// The kind of an item.
    pub fn item_kind(&self, id: String) -> Result<ItemKind, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| Ok(v.get(&raw)?.data.kind().into()))
    }

    // ----- notes -----

    pub fn get_note(&self, id: String) -> Result<NoteRecord, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Note(n) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            let c = &n.common;
            Ok(NoteRecord {
                id: hex_id(&raw),
                title: c.title.clone(),
                body: c.notes.clone(),
                favorite: c.favorite,
                created_ms: c.created_ms,
                modified_ms: c.modified_ms,
                trashed_ms: c.trashed_ms,
                collections: ids(&v.collections_of(&raw)),
            })
        })
    }

    /// Adds a note (body at most 64 KiB, else `InvalidItem`) and returns its id.
    pub fn add_note(&self, input: NoteInput) -> Result<String, KeyletError> {
        let mut n = Note::new(&input.title, &input.body);
        n.common.favorite = input.favorite;
        self.with_unlocked(|v| v.add_item(ItemData::Note(n)).map(|id| hex_id(&id)))
    }

    /// Replaces the title, body and favourite flag of a note; `WrongItemKind` for any other kind.
    pub fn update_note(&self, id: String, input: NoteInput) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Note(old) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            let mut n = old.clone();
            n.common.title = input.title;
            n.common.notes = input.body;
            n.common.favorite = input.favorite;
            v.update_item(&raw, ItemData::Note(n))
        })
    }

    // ----- cards -----

    pub fn get_card(&self, id: String) -> Result<CardRecord, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Card(c) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            Ok(CardRecord {
                id: hex_id(&raw),
                title: c.common.title.clone(),
                holder: c.holder.clone(),
                brand: c.brand.clone(),
                brand_shown: c.effective_brand(),
                number: c.number.clone(),
                last_four: c.last_four().to_owned(),
                expiry_month: c.expiry.month,
                expiry_year: c.expiry.year,
                code: c.code.clone(),
                notes: c.common.notes.clone(),
                favorite: c.common.favorite,
                created_ms: c.common.created_ms,
                modified_ms: c.common.modified_ms,
                trashed_ms: c.common.trashed_ms,
                collections: ids(&v.collections_of(&raw)),
            })
        })
    }

    pub fn add_card(&self, input: CardInput) -> Result<String, KeyletError> {
        let c = apply_card(input, Card::new(""));
        self.with_unlocked(|v| v.add_item(ItemData::Card(c)).map(|id| hex_id(&id)))
    }

    pub fn update_card(&self, id: String, input: CardInput) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Card(old) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            v.update_item(&raw, ItemData::Card(apply_card(input, old.clone())))
        })
    }

    // ----- identities -----

    pub fn get_identity(&self, id: String) -> Result<IdentityRecord, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Identity(i) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            Ok(IdentityRecord {
                id: hex_id(&raw),
                title: i.common.title.clone(),
                name_title: i.name.title.clone(),
                first_name: i.name.first.clone(),
                middle_name: i.name.middle.clone(),
                last_name: i.name.last.clone(),
                address1: i.address.line1.clone(),
                address2: i.address.line2.clone(),
                address3: i.address.line3.clone(),
                city: i.address.city.clone(),
                region: i.address.region.clone(),
                postal_code: i.address.postal_code.clone(),
                country: i.address.country.clone(),
                email: i.email.clone(),
                phone: i.phone.clone(),
                company: i.company.clone(),
                username: i.username.clone(),
                national_id: i.national_id.clone(),
                passport: i.passport.clone(),
                license: i.license.clone(),
                notes: i.common.notes.clone(),
                favorite: i.common.favorite,
                created_ms: i.common.created_ms,
                modified_ms: i.common.modified_ms,
                trashed_ms: i.common.trashed_ms,
                collections: ids(&v.collections_of(&raw)),
            })
        })
    }

    pub fn add_identity(&self, input: IdentityInput) -> Result<String, KeyletError> {
        let i = apply_identity(input, Identity::new(""));
        self.with_unlocked(|v| v.add_item(ItemData::Identity(i)).map(|id| hex_id(&id)))
    }

    pub fn update_identity(&self, id: String, input: IdentityInput) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::Identity(old) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            v.update_item(&raw, ItemData::Identity(apply_identity(input, old.clone())))
        })
    }

    // ----- SSH keys -----

    /// The public side of an SSH key: type, public key, fingerprint, comment. Never the
    /// private key (`ssh_key_private`).
    pub fn get_ssh_key(&self, id: String) -> Result<SshKeyRecord, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::SshKey(k) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            let info = k.info();
            Ok(SshKeyRecord {
                id: hex_id(&raw),
                title: k.common.title.clone(),
                key_type: info.as_ref().map(|i| i.kind.label()).unwrap_or_default(),
                public_key: info
                    .as_ref()
                    .map_or_else(|| k.public_key.clone(), |i| i.public_key.clone()),
                fingerprint: info
                    .as_ref()
                    .map(|i| i.fingerprint.clone())
                    .unwrap_or_default(),
                comment: info.map(|i| i.comment).unwrap_or_default(),
                notes: k.common.notes.clone(),
                favorite: k.common.favorite,
                created_ms: k.common.created_ms,
                modified_ms: k.common.modified_ms,
                trashed_ms: k.common.trashed_ms,
                collections: ids(&v.collections_of(&raw)),
            })
        })
    }

    /// Generates an ed25519 key in the core and stores it. `comment` defaults to the title and
    /// is published wherever the public key goes, so the app shows it and lets the user edit it.
    pub fn ssh_key_generate(
        &self,
        title: String,
        comment: Option<String>,
    ) -> Result<String, KeyletError> {
        let material = ssh::generate_ed25519(comment.as_deref().unwrap_or(&title))?;
        let key = SshKey::from_material(&title, material);
        self.with_unlocked(|v| v.add_item(ItemData::SshKey(key)).map(|id| hex_id(&id)))
    }

    /// Imports an OpenSSH private key (ed25519, ECDSA P-256/384/521, RSA 2048 to 16384 bits).
    /// A protected key needs `passphrase` (`SshPassphraseRequired`, `SshWrongPassphrase`); it is
    /// decrypted once here and neither the passphrase nor the encrypted form is kept. Other
    /// formats, unsupported types and keys needing more than 1000 `bcrypt-pbkdf` rounds are
    /// `InvalidItem` with a fixed message. `comment` replaces the key's own.
    pub fn ssh_key_import(
        &self,
        title: String,
        private_key: String,
        passphrase: Option<String>,
        comment: Option<String>,
    ) -> Result<String, KeyletError> {
        let private_key = Zeroizing::new(private_key);
        let passphrase = passphrase.map(Zeroizing::new);
        let material = ssh::import(
            &private_key,
            passphrase.as_deref().map(String::as_str),
            comment.as_deref(),
        )?;
        let key = SshKey::from_material(&title, material);
        self.with_unlocked(|v| v.add_item(ItemData::SshKey(key)).map(|id| hex_id(&id)))
    }

    /// Replaces the title, notes and favourite flag of an SSH key and, when `comment` is given,
    /// its comment (the key itself never changes: import a new one instead).
    pub fn update_ssh_key(
        &self,
        id: String,
        title: String,
        notes: String,
        favorite: bool,
        comment: Option<String>,
    ) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::SshKey(old) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            let mut k = old.clone();
            k.common.title = title;
            k.common.notes = notes;
            k.common.favorite = favorite;
            if let Some(c) = comment {
                let (private, public) = ssh::with_comment(&k.private_key, &c)
                    .map_err(|_| keylet_vault::Error::InvalidItem("not a valid OpenSSH key"))?
                    .into_parts();
                k.private_key = private.to_string();
                k.public_key = public;
            }
            v.update_item(&raw, ItemData::SshKey(k))
        })
    }

    /// The private key as an OpenSSH PEM, after a fresh check of `master_password` (the same
    /// throttled check as every other password check: `WrongPassword`, `TooManyAttempts`).
    /// For "Copy" and "Save private key…" when the user answers with the password.
    pub fn ssh_key_private(
        &self,
        id: String,
        master_password: String,
    ) -> Result<String, KeyletError> {
        let master_password = Zeroizing::new(master_password);
        if !self.verify_password(master_password.to_string())? {
            return Err(KeyletError::WrongPassword);
        }
        self.ssh_key_private_after_local_auth(id)
    }

    /// The private key as an OpenSSH PEM, for an app that has just made the user pass its own
    /// fresh biometric check (Touch ID, Windows Hello). The core cannot verify that check: an
    /// app must never call this without one (ADR 0011 §11, owner answer 2).
    pub fn ssh_key_private_after_local_auth(&self, id: String) -> Result<String, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let ItemData::SshKey(k) = &v.get(&raw)?.data else {
                return wrong_kind();
            };
            if k.private_key.is_empty() {
                return Err(keylet_vault::Error::Corrupt);
            }
            Ok(k.private_key.clone())
        })
    }

    // ----- collections -----

    /// Every collection in sidebar order, trashed ones included (flagged), each with its count
    /// of live items.
    pub fn collections(&self) -> Result<Vec<CollectionRecord>, KeyletError> {
        self.with_unlocked(|v| Ok(v.collections().into_iter().map(Into::into).collect()))
    }

    /// Creates a collection at the end of the sidebar. The name is 1 to 64 characters; `icon`
    /// and `color` are keys from the fixed Keylet sets (empty means the default).
    /// `TooManyCollections` past 500.
    pub fn create_collection(
        &self,
        name: String,
        icon: String,
        color: String,
    ) -> Result<String, KeyletError> {
        let mut c = Collection::new(&name);
        if !icon.is_empty() {
            c.icon = icon;
        }
        if !color.is_empty() {
            c.color = color;
        }
        self.with_unlocked(|v| v.create_collection(c).map(|id| hex_id(&id)))
    }

    /// Changes a collection's name, icon and colour.
    pub fn update_collection(
        &self,
        id: String,
        name: String,
        icon: String,
        color: String,
    ) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let mut c = v.collection(&raw)?.clone();
            c.name = name;
            if !icon.is_empty() {
                c.icon = icon;
            }
            if !color.is_empty() {
                c.color = color;
            }
            v.update_collection(&raw, c)
        })
    }

    /// Moves a collection in the sidebar to just after `after`, or to the top when `after` is
    /// `None`. Only the moved collection is written.
    pub fn move_collection(&self, id: String, after: Option<String>) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        let after = after.as_deref().map(parse_id).transpose()?;
        self.with_unlocked(|v| {
            let others: Vec<CollectionInfo> = v
                .collections()
                .into_iter()
                .filter(|c| c.id != raw && c.trashed_ms.is_none())
                .collect();
            let (before_key, after_key) = match after {
                None => (None, others.first().map(|c| c.sort_key.as_str())),
                Some(a) => {
                    let i = others
                        .iter()
                        .position(|c| c.id == a)
                        .ok_or(keylet_vault::Error::NotFound)?;
                    (
                        Some(others[i].sort_key.as_str()),
                        others.get(i + 1).map(|c| c.sort_key.as_str()),
                    )
                }
            };
            // Keys that tie or are empty (a collection written by a peer) leave no room between
            // them: fall back to the end of the list.
            let key = match (before_key, after_key) {
                (Some(b), Some(a)) if b >= a => sort_key_between(Some(b), None)?,
                (b, a) => {
                    sort_key_between(b.filter(|s| !s.is_empty()), a.filter(|s| !s.is_empty()))
                        .or_else(|_| sort_key_between(b.filter(|s| !s.is_empty()), None))?
                }
            };
            let mut c = v.collection(&raw)?.clone();
            c.sort_key = key;
            v.update_collection(&raw, c)
        })
    }

    /// Moves a collection to the trash; its items stay where they are and its memberships are
    /// hidden until it is restored.
    pub fn trash_collection(&self, id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.trash_collection(&raw))
    }

    pub fn restore_collection(&self, id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.restore_collection(&raw))
    }

    /// Purges a collection for good. Its items are not touched; their leftover memberships are
    /// ignored and cleared on the next edit of each item.
    pub fn delete_collection_forever(&self, id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.delete_collection_forever(&raw))
    }

    /// The live items of a collection, sorted by title; empty for a trashed collection.
    pub fn items_in_collection(&self, id: String) -> Result<Vec<crate::ItemSummary>, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            Ok(v.items_in_collection(&raw)?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    /// Adds one item to a collection.
    pub fn add_to_collection(
        &self,
        item_id: String,
        collection_id: String,
    ) -> Result<(), KeyletError> {
        let (item, coll) = (parse_id(&item_id)?, parse_id(&collection_id)?);
        self.with_unlocked(|v| v.add_to_collection(&[item], &coll).map(|_| ()))
    }

    /// Removes one item from a collection.
    pub fn remove_from_collection(
        &self,
        item_id: String,
        collection_id: String,
    ) -> Result<(), KeyletError> {
        let (item, coll) = (parse_id(&item_id)?, parse_id(&collection_id)?);
        self.with_unlocked(|v| v.remove_from_collection(&[item], &coll).map(|_| ()))
    }

    /// The bulk form behind "Add to…": adds every item to every collection of `add` and removes
    /// it from every collection of `remove`, in one write per changed item. Returns how many
    /// items changed. `NotFound` for an unknown item or collection or a trashed `add` target,
    /// `TooManyMemberships` past 100 per item.
    pub fn set_collections(
        &self,
        item_ids: Vec<String>,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<u32, KeyletError> {
        let (items, add, remove) = (parse_ids(&item_ids)?, parse_ids(&add)?, parse_ids(&remove)?);
        self.with_unlocked(|v| v.set_memberships(&items, &add, &remove))
    }

    /// The collections an item is in (collection ids), in sidebar order; trashed and unknown
    /// ones are not listed.
    pub fn item_collections(&self, id: String) -> Result<Vec<String>, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            v.get(&raw)?;
            Ok(ids(&v.collections_of(&raw)))
        })
    }
}
