//! Errors. None of them carries key material or plaintext.

use keylet_cbor::CborError;

/// Everything that can go wrong in the sync engine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A crypto primitive failed (open, seal, padding, randomness).
    #[error("crypto: {0}")]
    Crypto(#[from] keylet_crypto::Error),
    /// The bytes are not canonical CBOR.
    #[error("cbor: {0}")]
    Cbor(#[from] CborError),
    /// The structure is well-formed CBOR but not a valid object of the named kind.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The decrypted op repeats a different vault, epoch, device or seq than the record header.
    #[error("record header and op disagree")]
    HeaderMismatch,
    /// This device is not an active member in its own view.
    #[error("this device is not active")]
    NotActive,
    /// This device's keys differ from the key registered for it, so it cannot author ops.
    #[error("this device's keys don't match its registered key")]
    KeyMismatch,
    /// The named device is unknown or no longer active.
    #[error("unknown or inactive device")]
    UnknownDevice,
    /// The device is already in the registry (or was removed: removal beats add).
    #[error("device already known")]
    AlreadyKnown,
    /// The device's own sequence counter would overflow.
    #[error("sequence overflow")]
    SeqOverflow,
    /// A device can't remove itself.
    #[error("a device cannot remove itself")]
    SelfRemoval,
    /// The vault has no admin key yet, so devices can't be added or removed.
    #[error("the vault has no admin key")]
    NoAdminKey,
    /// The admin key given is not the vault's admin key.
    #[error("wrong admin key")]
    WrongAdminKey,
    /// The vault already has an admin key; it can be set only once.
    #[error("the vault already has an admin key")]
    AdminKeyAlreadySet,
    /// The op's record would exceed [`crate::MAX_RECORD`]; nothing was authored.
    #[error("the change is too large to sync")]
    RecordTooLarge,
    /// Too soon after the last request of this kind; try again after `retry_after_ms`.
    #[error("try again in {retry_after_ms} ms")]
    RateLimited {
        /// How long to wait.
        retry_after_ms: u64,
    },
    /// The old chain is a read-only archive after a clean cutover (ADR 0013 step 3c).
    #[error("the old chain is a read-only archive")]
    Archived,
    /// The export does not contain this device's own `device_add`.
    #[error("the export does not add this device")]
    NotAdded,
}
