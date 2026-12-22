//! Key types and the §3 HKDF derivations from the vault key.

use crate::Error;
use hkdf::Hkdf;
use hmac::{Hmac, Mac, digest::KeyInit};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 16-byte random vault identifier (not secret).
pub type VaultId = [u8; 16];
/// 16-byte random device identifier (not secret).
pub type DeviceId = [u8; 16];
/// 16-byte random item identifier (not secret).
pub type ItemId = [u8; 16];

/// HKDF info labels from CRYPTO §3 and §5.1.
pub mod labels {
    /// Item-key wrapping key.
    pub const KWK: &[u8] = b"keylet/v1/kwk";
    /// Op-log and snapshot key.
    pub const OLK: &[u8] = b"keylet/v1/olk";
    /// Mailbox address (first 16 bytes used).
    pub const MAILBOX_ID: &[u8] = b"keylet/v1/mailbox-id";
    /// Mailbox bearer token.
    pub const MAILBOX_TOKEN: &[u8] = b"keylet/v1/mailbox-token";
    /// Backup-slot write token.
    pub const BACKUP_WRITE: &[u8] = b"keylet/v1/backup-write";
    /// Home-network discovery key.
    pub const DISCOVERY: &[u8] = b"keylet/v1/discovery";
    /// Device-list metadata key.
    pub const META: &[u8] = b"keylet/v1/meta";
    /// Local-only record key (CRYPTO §5.7).
    pub const LOCAL: &[u8] = b"keylet/v1/local";
    /// Local unlock key (derived from the Argon2id output, not from VK).
    pub const LUK: &[u8] = b"keylet/v1/luk";
    /// Password-check tag key (ADR 0003 §11), derived from `MKey`.
    pub const PW_VERIFY: &[u8] = b"keylet/v1/pw-verify";
    /// A q-chain's segment key (ADR 0013 step 3c), from VKq and the `chain_id`.
    pub const Q_OLK: &[u8] = b"keylet/v3/q-olk";
    /// A q-chain's mailbox address (first 16 bytes used).
    pub const Q_MAILBOX_ID: &[u8] = b"keylet/v3/q-mailbox-id";
    /// A q-chain's mailbox bearer token.
    pub const Q_MAILBOX_TOKEN: &[u8] = b"keylet/v3/q-mailbox-token";
}

/// A 32-byte AEAD key usable with [`crate::seal`] and [`crate::open`].
pub trait AeadKey {
    /// The raw key bytes.
    fn as_bytes(&self) -> &[u8; 32];
}

macro_rules! key_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Wraps raw key bytes.
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
            /// Generates a fresh random key from the OS CSPRNG.
            pub fn generate() -> Result<Self, Error> {
                let mut b = [0u8; 32];
                getrandom::fill(&mut b).map_err(|_| Error::Random)?;
                let key = Self(b);
                b.zeroize();
                Ok(key)
            }
        }
        impl AeadKey for $name {
            fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }
        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("[redacted]")
            }
        }
    };
}

key_type!(/// The vault key `VK`.
    VaultKey);
key_type!(/// A per-item key `IK`.
    ItemKey);
key_type!(/// The `.keylet` export key `EK` (CRYPTO §11), derived from an export password.
    ExportKey);
key_type!(/// Local unlock key `LUK` (CRYPTO §5.1).
    Luk);
key_type!(/// Argon2id output `MKey` (CRYPTO §5.1).
    MKey);

macro_rules! derived_key {
    ($(#[$doc:meta])* $name:ident, $label:expr) => {
        key_type!($(#[$doc])* $name);
        impl $name {
            /// Derives this key from `vk` for the given vault and epoch.
            pub fn derive(vk: &VaultKey, vault_id: &VaultId, epoch: u32) -> Self {
                Self(*derive(vk, vault_id, epoch, $label))
            }
        }
    };
}

derived_key!(/// `KWK`: wraps item keys.
    Kwk, labels::KWK);
derived_key!(/// `OLK`: encrypts op-log entries and snapshots.
    Olk, labels::OLK);
derived_key!(/// `MBT`: Keylet Sync mailbox bearer token.
    Mbt, labels::MAILBOX_TOKEN);
derived_key!(/// `BWT`: backup-slot write token.
    Bwt, labels::BACKUP_WRITE);
derived_key!(/// `DK`: home-network discovery key.
    DiscoveryKey, labels::DISCOVERY);
derived_key!(/// `MK`: encrypts device-list metadata.
    MetaKey, labels::META);
derived_key!(/// `LRK`: encrypts local-only records that are never synced (CRYPTO §5.7).
    Lrk, labels::LOCAL);

/// `MBID`: Keylet Sync mailbox address, the first 16 bytes of the derived key. Not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mbid(pub [u8; 16]);

impl Mbid {
    /// Derives the mailbox address from `vk`.
    pub fn derive(vk: &VaultKey, vault_id: &VaultId, epoch: u32) -> Self {
        let k = derive(vk, vault_id, epoch, labels::MAILBOX_ID);
        let mut id = [0u8; 16];
        id.copy_from_slice(&k[..16]);
        Self(id)
    }
}

/// A device's reader id in one mailbox (ADR 0003 §14):
/// `HMAC-SHA256(MBT, "keylet/v1/mb-reader" ‖ device_id)[0..16]`. A per-mailbox pseudonym.
pub fn mailbox_reader_id(mbt: &Mbt, device_id: &DeviceId) -> [u8; 16] {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&mbt.0).expect("hmac key length");
    mac.update(b"keylet/v1/mb-reader");
    mac.update(device_id);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub(crate) fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // Cannot fail: 32 bytes is far below the 255 * 32 limit.
    let _ = Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut *out);
    out
}

/// `HKDF-SHA256(ikm = VK, salt = vault_id, info = label ‖ u32_be(epoch), L = 32)`.
pub fn derive(vk: &VaultKey, vault_id: &VaultId, epoch: u32, label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(label.len() + 4);
    info.extend_from_slice(label);
    info.extend_from_slice(&epoch.to_be_bytes());
    hkdf32(&vk.0, vault_id, &info)
}

impl VaultKey {
    /// Access the raw bytes (for wrapping and for sending over a pairing channel).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ItemKey {
    /// Access the raw bytes (for wrapping under KWK).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl MKey {
    pub(crate) fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

/// `HKDF-SHA256(ikm = VKq, salt = vault_id, info = label ‖ chain_id ‖ u32_be(epoch), L = 32)`:
/// the v3 (q-chain) mailbox derivation (ADR 0013 step 3c). The `chain_id` makes every chain of a
/// vault its own mailbox even if two chains ever shared a key.
pub fn derive_q(
    vkq: &VaultKey,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    epoch: u32,
    label: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(label.len() + 36);
    info.extend_from_slice(label);
    info.extend_from_slice(chain_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    hkdf32(&vkq.0, vault_id, &info)
}

/// A q-chain's mailbox credentials (ADR 0013 step 3c): its segment key `OLKq`, address `MBIDq`
/// and bearer token `MBTq`, all from VKq and the `chain_id` under the v3 labels.
pub fn q_mailbox_keys(
    vkq: &VaultKey,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    epoch: u32,
) -> (Olk, Mbid, Mbt) {
    let olk = Olk(*derive_q(vkq, vault_id, chain_id, epoch, labels::Q_OLK));
    let k = derive_q(vkq, vault_id, chain_id, epoch, labels::Q_MAILBOX_ID);
    let mut id = [0u8; 16];
    id.copy_from_slice(&k[..16]);
    let mbt = Mbt(*derive_q(
        vkq,
        vault_id,
        chain_id,
        epoch,
        labels::Q_MAILBOX_TOKEN,
    ));
    (olk, Mbid(id), mbt)
}

/// `n` random bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

#[cfg(test)]
mod q_tests {
    use super::*;

    #[test]
    fn q_mailbox_keys_bind_chain_epoch_and_label() {
        let vk = VaultKey::from_bytes([1; 32]);
        let v = [2u8; 16];
        let (o, m, t) = q_mailbox_keys(&vk, &v, &[3; 32], 0);
        // The derivation as specified (CRYPTO §6.7), recomputed with HKDF directly.
        let mut info = b"keylet/v3/q-olk".to_vec();
        info.extend_from_slice(&[3; 32]);
        info.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(*hkdf32(&[1; 32], &v, &info), *o.as_bytes());
        let (o2, m2, t2) = q_mailbox_keys(&vk, &v, &[4; 32], 0);
        assert_ne!(o.as_bytes(), o2.as_bytes());
        assert_ne!(m, m2);
        assert_ne!(t.as_bytes(), t2.as_bytes());
        let (o3, _, _) = q_mailbox_keys(&vk, &v, &[3; 32], 1);
        assert_ne!(o.as_bytes(), o3.as_bytes());
        // Never the v1 keys of the same key and epoch.
        assert_ne!(o.as_bytes(), Olk::derive(&vk, &v, 0).as_bytes());
        assert_ne!(m, Mbid::derive(&vk, &v, 0));
        assert_ne!(t.as_bytes(), Mbt::derive(&vk, &v, 0).as_bytes());
        assert_ne!(o.as_bytes(), t.as_bytes());
    }
}
