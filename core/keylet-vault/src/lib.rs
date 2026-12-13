//! The Keylet vault: item model, encrypted persistence and the lock/unlock lifecycle.
//!
//! A [`LockedVault`] holds only a path. [`LockedVault::unlock`] derives the keys, decrypts every
//! item into memory and builds the search index; [`UnlockedVault::lock`] drops and zeroizes all
//! of it. Items live in the sync engine as field registers (ADR 0003); each item row holds the
//! item state as two envelopes (CRYPTO §4, §6.1) with Padmé-padded payloads.

#![forbid(unsafe_code)]

pub use keylet_cbor as cbor;
pub use keylet_sync;
mod devices;
pub mod fields;
mod index;
mod kinds;
mod model;
mod order;
mod passkeys;
pub mod ssh;
mod sync_round;
mod vault;
mod welcome;

pub use devices::{DeviceMeta, DeviceStatus, DeviceSummary};
pub use index::{host_of, registrable_domain};
pub use keylet_passkey;
pub use kinds::{
    Card, CardExpiry, Collection, Common, Identity, IdentityAddress, IdentityName,
    MAX_COLLECTION_NAME, MAX_NOTES, MAX_TEXT, Note, SshKey, brand_of_number, luhn_valid,
    normalize_card_number,
};
pub use model::{Item, ItemData, ItemKind, Login};
pub use order::sort_key_between;
pub use passkeys::{PasskeyCandidate, PasskeyDirectoryEntry};
pub use sync_round::{
    HttpMethod, HttpRequest, HttpResponse, SyncReport, SyncRound, wiped_report_requests,
};
pub use vault::{
    AdminKeyWarning, ChainDevice, CutoverPhase, CutoverStatus, MemQKeyStore, QDevice,
    QEntryOutcome, QKeySlot, QKeyStore, UnknownInvitee, UnknownInviteesQuestion, UpgradeBlock,
    UpgradePreview, device_record_q,
};
pub use vault::{
    ChainSponsored, CollectionInfo, CreatedVault, ExportBundle, ExportItem, GENERATOR_HISTORY_CAP,
    GeneratorEntry, GeneratorKind, HistoryEntry, HistoryField, ImportBundle, ImportItem,
    ImportOutcome, ItemSummary, LockedVault, PasswordChangeReport, Sponsored, UnlockedVault, Vault,
    delete_vault_files, device_record, device_record_with_meta, vault_files,
};
pub use welcome::{ExportRef, MAX_EXPORT_LEN, PwVerify, QWelcome, Welcome};

pub use keylet_crypto::{DeviceKeys, KdfClass, KdfParams, Luk};

/// Vault errors. Never contain key material or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The master password is wrong (or the password wrap was altered).
    #[error("wrong password")]
    WrongPassword,
    /// Too many wrong master passwords on this unlocked vault; no check was run.
    #[error("too many wrong passwords; retry in {retry_after_ms} ms")]
    TooManyAttempts { retry_after_ms: u64 },
    /// The Recovery Kit text is malformed (incomplete, bad character, bad checksum, too long).
    #[error("invalid recovery key: {0}")]
    RecoveryKey(keylet_crypto::RecoveryKeyError),
    /// The Recovery Kit is well-formed but is not the one for this vault.
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    /// This vault has no Recovery Key yet.
    #[error("this vault has no recovery key")]
    NoRecovery,
    /// `commit_recovery_rotation` was called with no pending Recovery Key.
    #[error("no recovery rotation in progress")]
    NoPendingRecovery,
    /// Starting a Recovery Key rotation needs the master password: this vault has an admin key
    /// and no recovery just proved it.
    #[error("the master password is required")]
    PasswordRequired,
    /// Stored data failed authentication or could not be parsed.
    #[error("vault data is corrupt")]
    Corrupt,
    /// No item with that id.
    #[error("item not found")]
    NotFound,
    /// This device can't make changes: its device keys don't match the key registered for it.
    #[error("this device can't make changes: its device keys don't match this vault")]
    ReadOnly,
    /// A device can't remove itself.
    #[error("a device can't remove itself")]
    SelfRemoval,
    /// The sponsor's record for this device states Argon2 parameters other than the ones this
    /// device is joining with.
    #[error("the sponsor's record for this device states other KDF parameters")]
    KdfMismatch,
    /// The Welcome or the export it pins is malformed, altered or not for this vault.
    #[error("invalid welcome")]
    InvalidWelcome,
    /// The Welcome is from a newer Keylet than this one (ADR 0013 V10).
    #[error("the other device runs a newer Keylet")]
    WelcomeNewer,
    /// The sponsor has moved this vault to its upgraded protection (a q-chain, ADR 0013 V10);
    /// a vault that lives only there is made in step 3e, so this build can't join it yet.
    #[error("this vault was upgraded; this build can't join it yet")]
    ChainWelcome,
    /// This device has an invite to the vault's upgraded protection but hasn't joined: it
    /// doesn't sponsor, because the new device would land on the closed chain (ADR 0013 V10).
    #[error("finish upgrading this vault on this device first")]
    UpgradePending,
    /// ADR 0013 3g (O1): this device hasn't joined an upgrade that is under way, so it doesn't
    /// change the master password (its invite would stop opening).
    #[error("finish the upgrade on this device first")]
    UpgradeUnfinished,
    /// This device has crossed to a q-chain: it pairs only onto that chain
    /// ([`crate::UnlockedVault::sponsor_on_chain`], ADR 0013 V10), never onto the old one.
    #[error("this vault was upgraded; pair with the upgraded flow")]
    ChainSponsorRequired,
    /// This device has no post-quantum keys: no real keystore is attached, or it holds no seed
    /// (ADR 0013 C10, step 3e).
    #[error("this device has no post-quantum keys yet")]
    QKeysUnavailable,
    /// "Upgrade vault protection" or "Reset vault keys" can't run now; the text says why.
    #[error("the vault upgrade can't run: {0}")]
    UpgradeUnavailable(&'static str),
    /// The device list changed since the owner confirmed it (CU1): show it again.
    #[error("the device list changed; review it again")]
    DeviceListChanged,
    /// The joiner can't take a q-chain pairing: its device record has no ML-DSA-65 key (an
    /// older Keylet, ADR 0013 V10).
    #[error("the other device needs a newer Keylet")]
    JoinerOutdated,
    /// An item was refused by an API limit or rule (ADR 0011 §6): the text says which, never
    /// with the content.
    #[error("invalid item: {0}")]
    InvalidItem(&'static str),
    /// The call needs an item of another kind (for example updating a card with login data).
    #[error("wrong item kind")]
    WrongKind,
    /// The vault already holds the most collections it may (500).
    #[error("too many collections")]
    TooManyCollections,
    /// An item may be in at most 100 collections.
    #[error("item is in too many collections")]
    TooManyMemberships,
    /// The item is too large to sync (its change would exceed the record size limit).
    #[error("this item is too large to sync")]
    ItemTooLarge,
    /// The sync engine failed (never carries secrets).
    #[error("sync error: {0}")]
    Sync(keylet_sync::Error),
    /// The sync server URL is not an `http://` or `https://` URL.
    #[error("invalid sync server url")]
    InvalidServerUrl,
    /// The sync server answered with an unexpected status; the round was abandoned.
    #[error("sync server answered {status}")]
    SyncServer { status: u16 },
    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(keylet_crypto::Error),
    /// A passkey operation was refused.
    #[error("passkey error: {0}")]
    Passkey(#[from] keylet_passkey::Error),
    /// A credential in the exclude list is already registered for this account.
    #[error("a passkey for this account already exists")]
    PasskeyExcluded,
    /// The chosen login already holds a passkey for a different account.
    #[error("this login already holds a passkey for another account")]
    PasskeyOccupied,
    /// The database failed.
    #[error("file error: {0}")]
    Io(String),

    #[error("storage error: {0}")]
    Store(#[from] keylet_store::Error),
}

impl From<keylet_crypto::Error> for Error {
    fn from(e: keylet_crypto::Error) -> Self {
        match e {
            keylet_crypto::Error::WrongPassword => Self::WrongPassword,
            other => Self::Crypto(other),
        }
    }
}

impl From<keylet_sync::Error> for Error {
    fn from(e: keylet_sync::Error) -> Self {
        match e {
            keylet_sync::Error::KeyMismatch
            | keylet_sync::Error::NotActive
            | keylet_sync::Error::Archived => Self::ReadOnly,
            keylet_sync::Error::RecordTooLarge => Self::ItemTooLarge,
            other => Self::Sync(other),
        }
    }
}

impl From<keylet_crypto::RecoveryKeyError> for Error {
    fn from(e: keylet_crypto::RecoveryKeyError) -> Self {
        Self::RecoveryKey(e)
    }
}
