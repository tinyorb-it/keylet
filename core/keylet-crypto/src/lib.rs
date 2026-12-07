//! Cryptographic primitives and key hierarchy for Keylet, symmetric half of suite 0x01
//! (`docs/CRYPTO.md` §3-§5): HKDF-derived keys, XChaCha20-Poly1305 envelopes, Argon2id master
//! password derivation, and Padmé padding. All secrets are zeroized on drop. No other crate
//! touches raw cryptographic libraries.
//!
//! Public-key parts: sealed boxes over HPKE/X-Wing and the Recovery Key (§4, §7.1). Device keys (Ed25519 + X-Wing)
//! are in `device`. CPace is not in this crate yet.

#![forbid(unsafe_code)]

mod admin;
pub mod agility;
mod delivery;
mod device;
mod envelope;
mod error;
mod kdf;
mod keys;
pub mod padding;
mod recovery;
mod sealed;
#[cfg(any(test, feature = "test-vectors"))]
pub mod vectors;

pub use admin::{AdminKey, Awk, aad_rk_admin, derive_awk, unwrap_admin, verify_admin, wrap_admin};
pub use agility::{
    AlgKey, KeyAlg, PolicyState, SUPPORTED_SIG_ALGS, SUPPORTED_SUITES, SigAlg, SigBlock, SigObject,
};
pub use delivery::{MAX_DELIVERY_KEYS, open_vk_delivery, seal_vk_delivery, vk_commit};
pub use device::{DEVICE_SECRET_LEN, DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, verify_strict};
#[cfg(any(test, feature = "test-vectors"))]
pub use envelope::seal_with_nonce;
pub use envelope::{Kind, aad, open, peek_header, seal};
pub use error::Error;
pub use kdf::{
    KdfClass, KdfParams, derive_export_key, derive_luk, derive_mkey, pw_verify_matches,
    pw_verify_tag, unwrap_vk, wrap_vk,
};
pub use keys::{
    AeadKey, Bwt, DeviceId, DiscoveryKey, ExportKey, ItemId, ItemKey, Kwk, Lrk, Luk, MKey, Mbid,
    Mbt, MetaKey, Olk, VaultId, VaultKey, derive, labels, mailbox_reader_id, random_bytes,
};
pub use recovery::{KIT_SYMBOLS, RecoveryKey, RecoveryKeyError, aad_rk_wrap, backup_id};
pub use sealed::{
    SealedKind, XWING_ENC_LEN, XWING_PK_LEN, XWING_SEED_LEN, XWingKeyPair, XWingPublicKey,
    open_sealed, seal_to,
};
