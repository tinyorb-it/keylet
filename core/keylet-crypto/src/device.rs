//! Device keys (ADR 0003 §1): the Ed25519 signing key DSK, the X-Wing key DKSK and the Ed25519
//! key NSK. The core never stores them; the platform keeps the 96-byte secret blob.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::{Error, XWingKeyPair, XWingPublicKey, random_bytes};

/// Length of the secret blob: DSK seed ‖ DKSK seed ‖ NSK seed.
pub const DEVICE_SECRET_LEN: usize = 96;
/// Ed25519 public key length.
pub const ED25519_PK_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;

/// One device's keys for one vault. Secrets are zeroized on drop.
pub struct DeviceKeys {
    dsk: SigningKey,
    dksk: XWingKeyPair,
    nsk: SigningKey,
}

impl core::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceKeys { [redacted] }")
    }
}

impl DeviceKeys {
    /// Fresh random keys from the OS CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        let blob = Zeroizing::new(random_bytes::<DEVICE_SECRET_LEN>()?);
        Ok(Self::from_secret_bytes(&blob))
    }

    /// Rebuilds the keys from the blob made by [`DeviceKeys::secret_bytes`].
    pub fn from_secret_bytes(bytes: &[u8; DEVICE_SECRET_LEN]) -> Self {
        let part = |i: usize| -> Zeroizing<[u8; 32]> {
            let mut s = Zeroizing::new([0u8; 32]);
            s.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            s
        };
        Self {
            dsk: SigningKey::from_bytes(&part(0)),
            dksk: XWingKeyPair::from_seed(&part(1)),
            nsk: SigningKey::from_bytes(&part(2)),
        }
    }

    /// The secret blob to hand to the platform keychain.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; DEVICE_SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; DEVICE_SECRET_LEN]);
        out[..32].copy_from_slice(self.dsk.as_bytes());
        out[32..64].copy_from_slice(self.dksk.seed());
        out[64..].copy_from_slice(self.nsk.as_bytes());
        out
    }

    /// Device signing public key (DPK).
    pub fn dpk(&self) -> [u8; ED25519_PK_LEN] {
        self.dsk.verifying_key().to_bytes()
    }

    /// Device key-agreement public key (DKPK, 1216 bytes).
    pub fn dkpk(&self) -> &XWingPublicKey {
        self.dksk.public()
    }

    /// Device key-agreement key pair, for opening sealed boxes.
    pub fn dkpk_pair(&self) -> &XWingKeyPair {
        &self.dksk
    }

    /// Network public key (NPK).
    pub fn npk(&self) -> [u8; ED25519_PK_LEN] {
        self.nsk.verifying_key().to_bytes()
    }

    /// Signs `msg` with DSK.
    pub fn sign(&self, msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.dsk.sign(msg).to_bytes()
    }
}

/// Strict Ed25519 verification: rejects malformed and small-order keys and non-canonical
/// signatures.
pub fn verify_strict(
    dpk: &[u8; ED25519_PK_LEN],
    msg: &[u8],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), Error> {
    let vk = VerifyingKey::from_bytes(dpk).map_err(|_| Error::BadSignature)?;
    let sig = Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig).map_err(|_| Error::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed() -> DeviceKeys {
        let mut b = [0u8; DEVICE_SECRET_LEN];
        for (i, x) in b.iter_mut().enumerate() {
            *x = i as u8;
        }
        DeviceKeys::from_secret_bytes(&b)
    }

    #[test]
    fn secret_bytes_round_trip() {
        let k = DeviceKeys::generate().unwrap();
        let blob = k.secret_bytes();
        let k2 = DeviceKeys::from_secret_bytes(&blob);
        assert_eq!(*k2.secret_bytes(), *blob);
        assert_eq!(k.dpk(), k2.dpk());
        assert_eq!(k.npk(), k2.npk());
        assert_eq!(k.dkpk().as_bytes(), k2.dkpk().as_bytes());
        assert_eq!(k.dkpk_pair().seed(), k2.dkpk_pair().seed());
    }

    #[test]
    fn deterministic_public_keys() {
        let (a, b) = (fixed(), fixed());
        assert_eq!(a.dpk(), b.dpk());
        assert_eq!(a.npk(), b.npk());
        assert_ne!(a.dpk(), a.npk());
        assert_eq!(a.dkpk().as_bytes(), b.dkpk().as_bytes());
        assert_eq!(a.dkpk().as_bytes().len(), 1216);
    }

    #[test]
    fn sign_verify_and_failures() {
        let k = fixed();
        let sig = k.sign(b"hello");
        verify_strict(&k.dpk(), b"hello", &sig).unwrap();
        assert_eq!(
            verify_strict(&k.dpk(), b"hellO", &sig),
            Err(Error::BadSignature)
        );
        let mut bad = sig;
        bad[10] ^= 1;
        assert_eq!(
            verify_strict(&k.dpk(), b"hello", &bad),
            Err(Error::BadSignature)
        );
        let other = DeviceKeys::generate().unwrap();
        assert_eq!(
            verify_strict(&other.dpk(), b"hello", &sig),
            Err(Error::BadSignature)
        );
        // The identity point (small order) is rejected.
        let mut id = [0u8; 32];
        id[0] = 1;
        assert_eq!(verify_strict(&id, b"hello", &sig), Err(Error::BadSignature));
    }

    #[test]
    fn rfc8032_test1() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let mut blob = [0u8; DEVICE_SECRET_LEN];
        blob[..32].copy_from_slice(&seed);
        let k = DeviceKeys::from_secret_bytes(&blob);
        assert_eq!(
            hex::encode(k.dpk()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = k.sign(b"");
        assert_eq!(
            hex::encode(sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        verify_strict(&k.dpk(), b"", &sig).unwrap();
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", fixed()), "DeviceKeys { [redacted] }");
    }
}
