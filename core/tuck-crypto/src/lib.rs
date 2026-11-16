//! Cryptographic primitives and key hierarchy for Tuck, symmetric half of suite 0x01
//! (`docs/CRYPTO.md` §3-§5): HKDF-derived keys, XChaCha20-Poly1305 envelopes, Argon2id master
//! password derivation, and Padmé padding. All secrets are zeroized on drop. No other crate
//! touches raw cryptographic libraries.
//!
//! Public-key parts (HPKE/X-Wing, Ed25519, CPace) are not in this crate yet.

#![forbid(unsafe_code)]

mod envelope;
mod error;
mod kdf;
mod keys;
pub mod padding;
#[cfg(any(test, feature = "test-vectors"))]
pub mod vectors;

#[cfg(any(test, feature = "test-vectors"))]
pub use envelope::seal_with_nonce;
pub use envelope::{Kind, aad, open, peek_header, seal};
pub use error::Error;
pub use kdf::{KdfClass, KdfParams, derive_luk, derive_mkey, unwrap_vk, wrap_vk};
pub use keys::{
    AeadKey, Bwt, DeviceId, DiscoveryKey, ItemId, ItemKey, Kwk, Luk, MKey, Mbid, Mbt, MetaKey, Olk,
    VaultId, VaultKey, derive, labels, random_bytes,
};
