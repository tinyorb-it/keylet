//! Import and export between Keylet and other password managers and formats: Bitwarden (JSON and
//! CSV), Chrome/Edge/Brave, Firefox and Apple Passwords CSV. 1Password and the FIDO CXF format
//! are not implemented yet.
//!
//! Imported files are untrusted (`docs/THREAT_MODEL.md` §5.9): every parser returns an error or
//! skips the entry instead of panicking, input is capped ([`MAX_INPUT`], [`MAX_ENTRIES`],
//! [`MAX_FIELD`]), and nothing here touches the network. Errors never contain file content.
//!
//! Memory note: the caller owns the input buffer and should zeroize it; the JSON/CSV parsers keep
//! their own transient copies of the file's text that this crate cannot zeroize.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod archive;
mod bitwarden;
mod csv_formats;
mod entry;
mod export;
mod protected;
mod time;

pub use archive::{export_keylet, export_keylet_bundle, import_keylet};
pub use export::{
    BitwardenExport, CsvExport, export_bitwarden_json, export_bitwarden_json_bundle, export_csv,
    export_csv_bundle,
};
use keylet_vault::{Collection, ImportBundle, ImportItem, ItemData, Login};

/// The largest accepted input, in bytes (64 MiB).
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
/// The most entries one file may hold; more is [`ImportError::TooLarge`].
pub const MAX_ENTRIES: usize = 100_000;
/// The longest accepted single field in bytes (64 KiB); an entry with a longer one is skipped.
pub const MAX_FIELD: usize = 64 * 1024;

/// A file format this crate can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden password-protected encrypted JSON export (needs a password:
    /// [`import_with_password`]).
    BitwardenJsonProtected,
    /// Bitwarden CSV export.
    BitwardenCsv,
    /// Chrome, Edge or Brave password CSV.
    ChromeCsv,
    /// Firefox password CSV.
    FirefoxCsv,
    /// Apple Passwords CSV.
    AppleCsv,
    /// An encrypted Keylet `.keylet` archive (needs a password: [`import_keylet`]).
    KeyletArchive,
}

/// How many entries were not imported, by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Secure notes the format cannot carry (none for the formats that hold them).
    pub notes: u32,
    /// Payment cards the format cannot carry (Bitwarden CSV).
    pub cards: u32,
    /// Identities the format cannot carry (Bitwarden CSV).
    pub identities: u32,
    /// SSH keys the format cannot carry (Bitwarden CSV).
    pub ssh_keys: u32,
    /// Entries whose type-specific data is unusable: a card number that is not 8 to 19 digits,
    /// an SSH key that is not an OpenSSH private key, is passphrase-protected, has a public key
    /// that does not belong to it, or is of an unsupported type or size.
    pub invalid: u32,
    /// Single values dropped from entries that were kept: a card expiry that is not a month
    /// 1 to 12 and a four-digit year.
    pub fields_dropped: u32,
    /// Unknown item types and entries with wrong field types.
    pub other_types: u32,
    /// Entries with nothing in them.
    pub empty: u32,
    /// Entries with a field over [`MAX_FIELD`].
    pub too_large: u32,
    /// Passkeys that could not be imported (the login itself was kept).
    pub passkeys_unsupported: u32,
}

/// The result of an import.
#[derive(Debug, Clone)]
pub struct Imported {
    /// The detected format.
    pub format: Format,
    /// The imported logins (their `Debug` output is redacted).
    pub logins: Vec<Login>,
    /// The imported secure notes, cards, identities and SSH keys.
    pub items: Vec<ItemData>,
    /// Folders and collections of the file, by index (Bitwarden folders and organisation
    /// collections both become Keylet collections; "A/B" names stay flat).
    pub collections: Vec<Collection>,
    /// For each login in `logins`: the indexes into `collections` it joins.
    pub login_collections: Vec<Vec<usize>>,
    /// For each entry of `items`: the indexes into `collections` it joins.
    pub item_collections: Vec<Vec<usize>>,
    /// What was left out.
    pub skipped: Skipped,
}

impl Imported {
    /// A result with logins only and no collections.
    pub(crate) fn of_logins(format: Format, logins: Vec<Login>, skipped: Skipped) -> Self {
        let n = logins.len();
        Self {
            format,
            logins,
            items: Vec::new(),
            collections: Vec::new(),
            login_collections: vec![Vec::new(); n],
            item_collections: Vec::new(),
            skipped,
        }
    }

    /// Every imported entry, logins first, with its collections, for
    /// [`keylet_vault::UnlockedVault::import_bundle`].
    #[must_use]
    pub fn into_bundle(self) -> ImportBundle {
        let mut items = Vec::with_capacity(self.logins.len() + self.items.len());
        for (l, c) in self.logins.into_iter().zip(self.login_collections) {
            items.push(ImportItem {
                data: ItemData::Login(l),
                collections: c,
            });
        }
        for (d, c) in self.items.into_iter().zip(self.item_collections) {
            items.push(ImportItem {
                data: d,
                collections: c,
            });
        }
        ImportBundle {
            collections: self.collections,
            items,
        }
    }

    /// How many entries of every kind this holds.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.logins.len() + self.items.len()
    }
}

/// What an export wrote and what it left out. Every export path fills it in, so a caller can
/// always say "N items were not exported" (ADR 0011 §7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// Logins written.
    pub logins: u32,
    /// Secure notes written.
    pub notes: u32,
    /// Cards written.
    pub cards: u32,
    /// Identities written.
    pub identities: u32,
    /// SSH keys written.
    pub ssh_keys: u32,
    /// Collections written (as folders in Bitwarden JSON).
    pub collections: u32,
    /// Passkeys written.
    pub passkeys: u32,
    /// Passkeys the format cannot carry.
    pub passkeys_left_out: u32,
    /// Items of a kind the format cannot hold (Bitwarden CSV: cards, identities, SSH keys).
    pub items_left_out: u32,
    /// Collection memberships the format cannot hold: Bitwarden has one folder per item, so an
    /// item in several collections keeps the first by sidebar order.
    pub memberships_left_out: u32,
    /// Items carrying fields this version does not know, which no plain-text format writes.
    pub unknown_fields_left_out: u32,
    /// Trashed items (and collections) not exported.
    pub trashed_left_out: u32,
}

impl ExportReport {
    /// Counts one written item.
    pub(crate) fn count(&mut self, d: &ItemData) {
        match d {
            ItemData::Login(l) => {
                self.logins += 1;
                self.passkeys += u32::from(l.passkey.is_some());
            }
            ItemData::Note(_) => self.notes += 1,
            ItemData::Card(_) => self.cards += 1,
            ItemData::Identity(_) => self.identities += 1,
            ItemData::SshKey(_) => self.ssh_keys += 1,
        }
    }

    /// Every item written, of any kind.
    #[must_use]
    pub fn items_written(&self) -> u32 {
        self.logins + self.notes + self.cards + self.identities + self.ssh_keys
    }
}

/// Why an import failed as a whole. Never carries file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// The input is over [`MAX_INPUT`] or holds more than [`MAX_ENTRIES`] entries.
    #[error("input too large")]
    TooLarge,
    /// The file is not in a supported format.
    #[error("unrecognized format")]
    Unrecognized,
    /// A Bitwarden export encrypted with an account key or a password; export it unencrypted.
    #[error("encrypted Bitwarden export")]
    EncryptedBitwarden {
        /// True for a "password protected" export.
        password_protected: bool,
    },
    /// The file looks like a supported format but is broken.
    #[error("malformed input: {0}")]
    Malformed(&'static str),
    /// The file is an encrypted `.keylet` archive: call [`import_keylet`] with its password.
    #[error("password required")]
    PasswordRequired,
    /// The password is wrong or the archive is damaged (the two cannot be told apart).
    #[error("wrong password or damaged file")]
    WrongPassword,
    /// The export password is too weak (under 10 characters or a zxcvbn score under 3).
    #[error("export password too weak")]
    WeakPassword,
}

/// Validates size and encoding and strips a UTF-8 BOM.
fn prepare(bytes: &[u8]) -> Result<&str, ImportError> {
    if bytes.len() > MAX_INPUT {
        return Err(ImportError::TooLarge);
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| ImportError::Malformed("not UTF-8"))
}

fn looks_like_json(text: &str) -> bool {
    text.trim_start().starts_with('{')
}

fn parse_json(text: &str) -> Result<serde_json::Value, ImportError> {
    serde_json::from_str(text).map_err(|_| ImportError::Malformed("invalid JSON"))
}

/// Detects the format by content (never by file name).
///
/// # Errors
/// [`ImportError::TooLarge`], [`ImportError::Malformed`] (not UTF-8, broken JSON/CSV),
/// [`ImportError::EncryptedBitwarden`] and [`ImportError::Unrecognized`]. A `.keylet` archive is
/// detected by its magic as [`Format::KeyletArchive`].
pub fn detect(bytes: &[u8]) -> Result<Format, ImportError> {
    if bytes.starts_with(archive::MAGIC) {
        return Ok(Format::KeyletArchive);
    }
    let text = prepare(bytes)?;
    if looks_like_json(text) {
        bitwarden::detect(&parse_json(text)?)
    } else {
        csv_formats::detect(text)
    }
}

/// Detects the format and parses every login in `bytes`. A `.keylet` archive or a
/// password-protected Bitwarden export is [`ImportError::PasswordRequired`]; use
/// [`import_with_password`] for those.
///
/// # Errors
/// As for [`detect`], plus [`ImportError::TooLarge`] for more than [`MAX_ENTRIES`] entries.
pub fn import(bytes: &[u8]) -> Result<Imported, ImportError> {
    if bytes.starts_with(archive::MAGIC) {
        return Err(ImportError::PasswordRequired);
    }
    let text = prepare(bytes)?;
    let mut skipped = Skipped::default();
    if looks_like_json(text) {
        let value = parse_json(text)?;
        let format = bitwarden::detect(&value)?;
        if format == Format::BitwardenJsonProtected {
            return Err(ImportError::PasswordRequired);
        }
        let mut imported = bitwarden::parse(&value, &mut skipped)?;
        imported.format = format;
        imported.skipped = skipped;
        Ok(imported)
    } else {
        let mut imported = csv_formats::parse(text, &mut skipped)?;
        imported.skipped = skipped;
        Ok(imported)
    }
}

/// Like [`import`], but decrypts a `.keylet` archive or a Bitwarden password-protected export with
/// `password`. Any other format is imported as by [`import`] and the password is ignored.
///
/// # Errors
/// As for [`import`], plus [`ImportError::WrongPassword`] and [`ImportError::Malformed`] for a
/// damaged or unsupported encrypted file.
pub fn import_with_password(bytes: &[u8], password: &str) -> Result<Imported, ImportError> {
    if bytes.starts_with(archive::MAGIC) {
        return import_keylet(bytes, password);
    }
    let text = prepare(bytes)?;
    if looks_like_json(text) {
        let value = parse_json(text)?;
        if bitwarden::detect(&value) == Ok(Format::BitwardenJsonProtected) {
            let plain = protected::decrypt(&value, password)?;
            let mut skipped = Skipped::default();
            let inner = parse_json(&plain)?;
            if bitwarden::detect(&inner) != Ok(Format::BitwardenJson) {
                return Err(ImportError::Malformed("unexpected inner format"));
            }
            let mut imported = bitwarden::parse(&inner, &mut skipped)?;
            imported.format = Format::BitwardenJsonProtected;
            imported.skipped = skipped;
            return Ok(imported);
        }
    }
    import(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "keylet-import");
    }
}
