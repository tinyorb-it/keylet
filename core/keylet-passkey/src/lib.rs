//! A WebAuthn/FIDO2 authenticator: passkey creation, assertion and storage of credential keys
//! inside the vault (`docs/CRYPTO.md` §12). Used by the platform credential providers and by the
//! browser extension's passkey shim.
//!
//! The RP ID check lives here, not in the shim: [`check_rp_id`] decides whether a caller may use an
//! RP ID (Public Suffix List, scheme, cross-origin consent). Keys are ES256 or EdDSA, attestation
//! is `"none"`, the sign counter is always 0 and credentials are flagged backup-eligible and
//! backed-up (synced). No secret ever appears in `Display` or `Debug` output.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod authenticator;
mod client_data;
mod passkey;
mod rp;

pub use authenticator::{Assertion, CreateRequest, Registration, create, get};
pub use client_data::{Ceremony, client_data_hash, client_data_json};
pub use passkey::{Algorithm, Passkey};
pub use rp::{Caller, check_rp_id, normalize_origin};

/// The Keylet authenticator AAGUID: `3d2db978-cf99-4798-a099-0e3bd5f417fc`.
pub const AAGUID: [u8; 16] = [
    0x3d, 0x2d, 0xb9, 0x78, 0xcf, 0x99, 0x47, 0x98, 0xa0, 0x99, 0x0e, 0x3b, 0xd5, 0xf4, 0x17, 0xfc,
];

/// Why a passkey operation was refused. Carries no secret or caller-supplied content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The origin is malformed, or not HTTPS (HTTP is allowed only for `localhost`).
    #[error("invalid origin")]
    InvalidOrigin,
    /// The RP ID is not a valid ASCII domain name.
    #[error("invalid RP ID")]
    InvalidRpId,
    /// The RP ID is neither the origin's host nor a registrable suffix of it.
    #[error("RP ID not allowed for this origin")]
    RpIdNotAllowed,
    /// The RP ID is a public suffix (for example `co.uk`).
    #[error("RP ID is a public suffix")]
    PublicSuffix,
    /// The call comes from a cross-origin frame and the user has not allowed that.
    #[error("cross-origin use not allowed")]
    CrossOriginNotAllowed,
    /// None of the requested algorithms is supported.
    #[error("no supported algorithm")]
    UnsupportedAlgorithm,
    /// The user handle is empty or longer than 64 bytes.
    #[error("invalid user handle")]
    InvalidUserHandle,
    /// User verification was required but not performed.
    #[error("user verification required")]
    UserVerificationRequired,
    /// The passkey belongs to a different relying party.
    #[error("passkey belongs to another relying party")]
    WrongRelyingParty,
    /// A stored passkey record is malformed.
    #[error("invalid passkey record: {0}")]
    InvalidPasskey(&'static str),
    /// The challenge is empty.
    #[error("empty challenge")]
    EmptyChallenge,
    /// The operating system random source failed.
    #[error("random source failure")]
    Random,
}
