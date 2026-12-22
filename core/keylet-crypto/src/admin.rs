//! The admin key (ADR 0003 §5): an Ed25519 key that signs device-list changes. It is wrapped
//! under the master password (`AWK`) and sealed to the Recovery Kit.

use crate::{
    AeadKey, DeviceId, Error, Kind, MKey, VaultId, aad, keys::hkdf32, open, random_bytes, seal,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

const ADMIN_WRAP_LABEL: &[u8] = b"keylet/v1/admin-wrap";

/// The admin signing key (a 32-byte Ed25519 seed). Zeroized on drop.
pub struct AdminKey {
    seed: [u8; 32],
}

impl Drop for AdminKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl core::fmt::Debug for AdminKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AdminKey { [redacted] }")
    }
}

impl AdminKey {
    /// A fresh random key from the OS CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        let mut b = random_bytes::<32>()?;
        let key = Self { seed: b };
        b.zeroize();
        Ok(key)
    }

    /// Wraps a 32-byte seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// The raw seed (for wrapping, sealing and the pairing Welcome).
    pub fn expose(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The public key `APK`.
    pub fn public(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }

    /// Signs `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig: Signature = SigningKey::from_bytes(&self.seed).sign(msg);
        sig.to_bytes()
    }
}

/// Strict check of an admin signature. False for a bad key, message or signature.
pub fn verify_admin(apk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(apk) else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
}

/// Admin wrapping key `AWK` (32 bytes). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Awk([u8; 32]);

impl Awk {
    /// Wraps raw key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AeadKey for Awk {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for Awk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// `AWK = HKDF(MKey, salt = vault_id, info = "keylet/v1/admin-wrap" ‖ device_id, 32)`.
pub fn derive_awk(mkey: &MKey, vault_id: &VaultId, device_id: &DeviceId) -> Awk {
    let info = [ADMIN_WRAP_LABEL, device_id].concat();
    Awk(*hkdf32(mkey.expose(), vault_id, &info))
}

/// Builds `admin_wrap = Envelope(0x0A, AWK, seed)` (envelope epoch 0).
pub fn wrap_admin(
    awk: &Awk,
    admin: &AdminKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    seal(
        Kind::AdminWrap,
        awk,
        0,
        admin.expose(),
        &aad::admin_wrap(vault_id, device_id),
    )
}

/// Opens `admin_wrap`. A wrong AWK or wrong ids give [`Error::Decrypt`].
pub fn unwrap_admin(
    awk: &Awk,
    wrap: &[u8],
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<AdminKey, Error> {
    let pt = open(
        Kind::AdminWrap,
        awk,
        0,
        wrap,
        &aad::admin_wrap(vault_id, device_id),
    )?;
    let mut seed: [u8; 32] = pt.as_slice().try_into().map_err(|_| Error::Malformed)?;
    let key = AdminKey::from_bytes(seed);
    seed.zeroize();
    Ok(key)
}

/// `ctx_aad` of `Sealed(RecoveryAdmin, to RPK, seed)`:
/// `"keylet/v1/rk-admin" ‖ vault_id ‖ device_id`.
pub fn aad_rk_admin(vault_id: &VaultId, device_id: &DeviceId) -> Vec<u8> {
    [b"keylet/v1/rk-admin".as_slice(), vault_id, device_id].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RecoveryKey, SealedKind, derive_luk, open_sealed, seal_to};

    const VID: VaultId = [1; 16];
    const DID: DeviceId = [2; 16];

    fn key() -> AdminKey {
        AdminKey::from_bytes([7; 32])
    }

    #[test]
    fn sign_verify_round_trip_and_failures() {
        let k = key();
        let sig = k.sign(b"hello");
        assert!(verify_admin(&k.public(), b"hello", &sig));
        let other = AdminKey::generate().unwrap();
        assert!(!verify_admin(&other.public(), b"hello", &sig));
        assert!(!verify_admin(&k.public(), b"hellO", &sig));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!verify_admin(&k.public(), b"hello", &bad));
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(!verify_admin(&id, b"hello", &sig));
    }

    #[test]
    fn awk_differs_from_luk() {
        let mk = MKey::from_bytes([3; 32]);
        let awk = derive_awk(&mk, &VID, &DID);
        let luk = derive_luk(&mk, &VID, &DID);
        assert_ne!(awk.as_bytes(), luk.as_bytes());
        assert_ne!(awk.as_bytes(), derive_awk(&mk, &VID, &[9; 16]).as_bytes());
    }

    #[test]
    fn wrap_round_trip_and_failures() {
        let awk = derive_awk(&MKey::from_bytes([3; 32]), &VID, &DID);
        let w = wrap_admin(&awk, &key(), &VID, &DID).unwrap();
        assert_eq!(crate::peek_header(&w).unwrap().0, Kind::AdminWrap);
        let k = unwrap_admin(&awk, &w, &VID, &DID).unwrap();
        assert_eq!(k.expose(), key().expose());
        let bad = derive_awk(&MKey::from_bytes([4; 32]), &VID, &DID);
        assert_eq!(
            unwrap_admin(&bad, &w, &VID, &DID).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            unwrap_admin(&awk, &w, &VID, &[9; 16]).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            unwrap_admin(&awk, &w, &[9; 16], &DID).err(),
            Some(Error::Decrypt)
        );
    }

    #[test]
    fn seal_to_recovery_key() {
        let rk = RecoveryKey::generate().unwrap();
        let ctx = aad_rk_admin(&VID, &DID);
        let s = seal_to(
            SealedKind::RecoveryAdmin,
            &rk.public_key(),
            key().expose(),
            &ctx,
        )
        .unwrap();
        assert_eq!(s[3], 0x15);
        let pt = open_sealed(SealedKind::RecoveryAdmin, &rk.keypair(), &s, &ctx).unwrap();
        assert_eq!(&pt[..], key().expose());
        let other = RecoveryKey::generate().unwrap();
        assert!(open_sealed(SealedKind::RecoveryAdmin, &other.keypair(), &s, &ctx).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", key()), "AdminKey { [redacted] }");
        assert_eq!(format!("{:?}", Awk::from_bytes([1; 32])), "[redacted]");
    }
}
