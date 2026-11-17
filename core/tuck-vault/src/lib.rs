//! The Tuck vault: item model, encrypted persistence and the lock/unlock lifecycle.
//!
//! A [`LockedVault`] holds only a path. [`LockedVault::unlock`] derives the keys, decrypts every
//! item into memory and builds the search index; [`UnlockedVault::lock`] drops and zeroizes all
//! of it. Items are stored as two envelopes each (CRYPTO §4, §6.1) with Padmé-padded payloads.

#![forbid(unsafe_code)]

pub use tuck_cbor as cbor;
mod index;
mod model;
mod vault;

pub use index::host_of;
pub use model::{Item, ItemData, ItemKind, Login};
pub use vault::{CreatedVault, ItemSummary, LockedVault, UnlockedVault, Vault};

pub use tuck_crypto::{KdfClass, KdfParams};

/// Vault errors. Never contain key material or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The master password is wrong (or the password wrap was altered).
    #[error("wrong password")]
    WrongPassword,
    /// The Recovery Kit text is malformed (incomplete, bad character, bad checksum, too long).
    #[error("invalid recovery key: {0}")]
    RecoveryKey(tuck_crypto::RecoveryKeyError),
    /// The Recovery Kit is well-formed but is not the one for this vault.
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    /// This vault has no Recovery Key yet.
    #[error("this vault has no recovery key")]
    NoRecovery,
    /// `commit_recovery_rotation` was called with no pending Recovery Key.
    #[error("no recovery rotation in progress")]
    NoPendingRecovery,
    /// Stored data failed authentication or could not be parsed.
    #[error("vault data is corrupt")]
    Corrupt,
    /// No item with that id.
    #[error("item not found")]
    NotFound,
    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(tuck_crypto::Error),
    /// The database failed.
    #[error("storage error: {0}")]
    Store(#[from] tuck_store::Error),
}

impl From<tuck_crypto::Error> for Error {
    fn from(e: tuck_crypto::Error) -> Self {
        match e {
            tuck_crypto::Error::WrongPassword => Self::WrongPassword,
            other => Self::Crypto(other),
        }
    }
}

impl From<tuck_crypto::RecoveryKeyError> for Error {
    fn from(e: tuck_crypto::RecoveryKeyError) -> Self {
        Self::RecoveryKey(e)
    }
}
