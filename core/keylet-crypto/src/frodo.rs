//! FrodoKEM-976-SHAKE (ADR 0013 §4.6, Phase 4): the salted FrodoKEM of ISO/IEC 18033-2 Amd 2
//! and the FrodoKEM standard proposal, **not** eFrodoKEM, through `frodo-kem =0.2.0` (RustCrypto,
//! unaudited; passes the reference KATs, `tests/frodo_kat.rs`).
//!
//! Used only under X-Wing in suite 0x02 of the Recovery seals (`sealed::seal_to2`). Key
//! generation is deterministic from an 88-byte seed (`s[24] ‖ seedSE[48] ‖ z[16]`, read by the
//! crate in one call, exactly as the reference `crypto_kem_keypair` reads `randombytes`), so the
//! key pair comes from the Recovery Key like the X-Wing one.
//!
//! 0.1.0 marked its secret types `ZeroizeOnDrop` without a `Drop` impl (Phase 4 spike); 0.2.0
//! wipes them on drop (RustCrypto/KEMs#471). This module still zeroizes them itself, so the
//! guarantee doesn't depend on the crate's features.

use crate::Error;
use core::convert::Infallible;
use frodo_kem::dynamic::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

const ALG: Algorithm = Algorithm::FrodoKem976Shake;
/// FrodoKEM-976 public key length (FPK).
pub const FRODO_PK_LEN: usize = 15_632;
/// FrodoKEM-976 secret key length.
pub const FRODO_SK_LEN: usize = 31_296;
/// Salted FrodoKEM-976 ciphertext length (`c1 ‖ c2 ‖ salt`).
pub const FRODO_CT_LEN: usize = 15_792;
/// FrodoKEM-976 shared secret length.
pub const FRODO_SS_LEN: usize = 24;
/// Key-generation seed length: `s[24] ‖ seedSE[48] ‖ z[16]`.
pub const FRODO_SEED_LEN: usize = 88;
/// Encapsulation randomness: `mu[24]` and `salt[48]`.
pub(crate) const FRODO_MU_LEN: usize = 24;
pub(crate) const FRODO_SALT_LEN: usize = 48;

/// Hands a fixed seed to the crate's key generation; the crate reads all 88 bytes in one call.
struct SeedRng<'a> {
    seed: &'a [u8; FRODO_SEED_LEN],
    pos: usize,
}

impl TryRng for SeedRng<'_> {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        // The pinned crate reads exactly FRODO_SEED_LEN bytes once (spike; `seeded_keygen_*`
        // test). Reading past the seed would be a crate change: fail loudly rather than
        // produce a key that isn't a function of the seed alone.
        let end = self.pos + dst.len();
        assert!(
            end <= FRODO_SEED_LEN,
            "FrodoKEM key generation read past its seed"
        );
        dst.copy_from_slice(&self.seed[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}
impl TryCryptoRng for SeedRng<'_> {}

/// A FrodoKEM-976-SHAKE public key (15 632 bytes). Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct FrodoPublicKey {
    key: EncryptionKey,
}

impl core::fmt::Debug for FrodoPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FrodoPublicKey(..)")
    }
}

impl FrodoPublicKey {
    /// Parses a 15 632-byte public key (length is the only check FrodoKEM has).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != FRODO_PK_LEN {
            return Err(Error::InvalidKey);
        }
        let key = ALG
            .encryption_key_from_bytes(bytes)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Self { key })
    }

    /// The 15 632 encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.key.value()
    }

    /// Salted encapsulation with caller-given `mu` and `salt` (fresh random for each seal).
    pub(crate) fn encapsulate(
        &self,
        mu: &[u8; FRODO_MU_LEN],
        salt: &[u8; FRODO_SALT_LEN],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; FRODO_SS_LEN]>), Error> {
        // Fixed-size arrays: 0.1.0 panicked on a wrong salt length (0.2.0 returns an error).
        let (ct, mut ss) = ALG
            .encapsulate(&self.key, mu, salt)
            .map_err(|_| Error::Encrypt)?;
        let mut out = Zeroizing::new([0u8; FRODO_SS_LEN]);
        out.copy_from_slice(ss.value());
        ss.zeroize();
        Ok((ct.value().to_vec(), out))
    }
}

/// A FrodoKEM-976-SHAKE key pair derived from a seed. The secret key is zeroized on drop and
/// never shown by `Debug`.
pub struct FrodoKeyPair {
    sk: DecryptionKey,
    public: FrodoPublicKey,
}

impl Drop for FrodoKeyPair {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl core::fmt::Debug for FrodoKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FrodoKeyPair([redacted])")
    }
}

impl FrodoKeyPair {
    /// Deterministic key generation from an 88-byte seed (reference Algorithm 1 of the ISO
    /// annex, with `randombytes` replaced by the seed).
    pub fn from_seed(seed: &[u8; FRODO_SEED_LEN]) -> Self {
        // 0.2.0 returns (secret, public), the reverse of 0.1.0.
        let (sk, pk) = ALG.generate_keypair_from_rng(&mut SeedRng { seed, pos: 0 });
        Self {
            sk,
            public: FrodoPublicKey { key: pk },
        }
    }

    /// The public key.
    pub fn public(&self) -> &FrodoPublicKey {
        &self.public
    }

    /// Decapsulates a salted ciphertext. A ciphertext of the right length always gives a
    /// secret (implicit rejection: a tampered one gives a pseudo-random secret, in constant
    /// time); only a wrong length is an error.
    pub(crate) fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; FRODO_SS_LEN]>, Error> {
        if ct.len() != FRODO_CT_LEN {
            return Err(Error::Truncated);
        }
        let ct: Ciphertext = ALG.ciphertext_from_bytes(ct).map_err(|_| Error::Decrypt)?;
        // Since 0.2.0 the crate keeps mu' internal and wipes it (RustCrypto/KEMs#471).
        let mut ss = ALG.decapsulate(&self.sk, &ct).map_err(|_| Error::Decrypt)?;
        let mut out = Zeroizing::new([0u8; FRODO_SS_LEN]);
        out.copy_from_slice(ss.value());
        ss.zeroize();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_crate() {
        let p = ALG.params();
        assert_eq!(p.encryption_key_length, FRODO_PK_LEN);
        assert_eq!(p.decryption_key_length, FRODO_SK_LEN);
        assert_eq!(p.ciphertext_length, FRODO_CT_LEN);
        assert_eq!(p.shared_secret_length, FRODO_SS_LEN);
        assert_eq!(p.message_length, FRODO_MU_LEN);
        assert_eq!(p.salt_length, FRODO_SALT_LEN);
    }

    #[test]
    fn seeded_keygen_is_deterministic_and_reads_exactly_its_seed() {
        let seed = [7u8; FRODO_SEED_LEN];
        let a = FrodoKeyPair::from_seed(&seed);
        let b = FrodoKeyPair::from_seed(&seed);
        assert_eq!(a.public(), b.public());
        let mut r = SeedRng {
            seed: &seed,
            pos: 0,
        };
        let _ = ALG.generate_keypair_from_rng(&mut r);
        assert_eq!(r.pos, FRODO_SEED_LEN);
        let mut other = seed;
        other[FRODO_SEED_LEN - 1] ^= 1;
        assert_ne!(FrodoKeyPair::from_seed(&other).public(), a.public());
        assert_eq!(format!("{a:?}"), "FrodoKeyPair([redacted])");
    }

    #[test]
    fn roundtrip_lengths_and_implicit_rejection() {
        let k = FrodoKeyPair::from_seed(&[1u8; FRODO_SEED_LEN]);
        let (ct, ss) = k.public().encapsulate(&[2u8; 24], &[3u8; 48]).unwrap();
        assert_eq!(ct.len(), FRODO_CT_LEN);
        assert_eq!(*k.decapsulate(&ct).unwrap(), *ss);
        let mut bad = ct.clone();
        bad[FRODO_CT_LEN - 1] ^= 1; // the salt
        assert_ne!(*k.decapsulate(&bad).unwrap(), *ss);
        assert!(k.decapsulate(&ct[..FRODO_CT_LEN - 1]).is_err());
        assert!(k.decapsulate(&[ct.as_slice(), &[0]].concat()).is_err());
        let pk = k.public().as_bytes();
        assert!(FrodoPublicKey::from_bytes(pk).is_ok());
        assert!(FrodoPublicKey::from_bytes(&pk[..FRODO_PK_LEN - 1]).is_err());
        assert!(FrodoPublicKey::from_bytes(&[pk, &[0]].concat()).is_err());
    }
}
