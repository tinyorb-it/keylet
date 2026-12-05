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

pub use archive::{export_keylet, import_keylet};
pub use export::{export_bitwarden_json, export_csv};
use keylet_vault::Login;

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
    /// Secure notes.
    pub notes: u32,
    /// Payment cards.
    pub cards: u32,
    /// Identities.
    pub identities: u32,
    /// SSH keys.
    pub ssh_keys: u32,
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
    /// What was left out.
    pub skipped: Skipped,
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
        let logins = bitwarden::parse(&value, &mut skipped)?;
        Ok(Imported {
            format,
            logins,
            skipped,
        })
    } else {
        let (format, logins) = csv_formats::parse(text, &mut skipped)?;
        Ok(Imported {
            format,
            logins,
            skipped,
        })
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
            let logins = bitwarden::parse(&inner, &mut skipped)?;
            return Ok(Imported {
                format: Format::BitwardenJsonProtected,
                logins,
                skipped,
            });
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
