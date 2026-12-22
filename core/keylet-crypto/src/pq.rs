//! Post-quantum signature keys (ADR 0013 Phase 3, clean cutover step 3a).
//!
//! * [`DevicePqKey`]: a device's ML-DSA-65 key (FIPS 204), made from a **fresh random** 32-byte
//!   seed ξ (owner answer O1, spike S1). Only ξ is stored, beside DSK under the same protection;
//!   the 4 032-byte expanded key is rebuilt from it on load and wiped on drop. ξ is generated only
//!   into a real device-key store and never regenerated (re-check C10): see [`PqSeedStore`] and
//!   [`ensure_pq_seed`].
//! * [`AdminKeyQ`]: the clean cutover's admin key ASKq = `rand(32)`. Its Ed25519 and
//!   SLH-DSA-SHA2-128s halves come from it by HKDF (ADR 0013 §4.4 B, the ASK2 construction):
//!   `HKDF(ASKq, salt = vault_id, info = "keylet/v2/admin-ed25519", 32)` and
//!   `HKDF(ASKq, salt = vault_id, info = "keylet/v2/admin-slh128s", 48)` split into
//!   `SK.seed ‖ SK.prf ‖ PK.seed` for FIPS 205 `slh_keygen_internal`. `APKq = ed_pk ‖ slh_pk`.
//!
//! Both PQ signatures are the pure (not pre-hash) FIPS 204/205 variants with a context string
//! and hedged randomness from the OS CSPRNG. They are only ever used as one half of an `HSig`
//! block ([`crate::agility`]); nothing verifies a PQ signature on its own.

use crate::{ED25519_PK_LEN, ED25519_SIG_LEN, Error, VaultId, random_bytes};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65};
use sha2::Sha256;
use slh_dsa::Sha2_128s;
use zeroize::{Zeroize, Zeroizing};

/// ML-DSA-65 public key length (FIPS 204 Table 2).
pub const MLDSA65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// SLH-DSA-SHA2-128s public key length (FIPS 205 Table 2).
pub const SLH128S_PK_LEN: usize = 32;
/// SLH-DSA-SHA2-128s signature length.
pub const SLH128S_SIG_LEN: usize = 7856;
/// The stored ML-DSA seed ξ.
pub const PQ_SEED_LEN: usize = 32;
/// `APKq = ed_pk[32] ‖ slh_pk[32]`.
pub const APKQ_LEN: usize = ED25519_PK_LEN + SLH128S_PK_LEN;
/// The device-key blob once ξ is added: `DSK ‖ DKSK ‖ NSK ‖ ξ` (ADR 0013 §4.4 A, 96 → 128).
pub const DEVICE_SECRET_LEN_PQ: usize = crate::DEVICE_SECRET_LEN + PQ_SEED_LEN;

const ADMIN_ED_INFO: &[u8] = b"keylet/v2/admin-ed25519";
const ADMIN_SLH_INFO: &[u8] = b"keylet/v2/admin-slh128s";

// ---- device ML-DSA-65 key ------------------------------------------------------------------

/// A device's ML-DSA-65 signing key, from its stored seed ξ. Zeroized on drop.
pub struct DevicePqKey {
    xi: Zeroizing<[u8; PQ_SEED_LEN]>,
    sk: ml_dsa::SigningKey<MlDsa65>,
}

impl core::fmt::Debug for DevicePqKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevicePqKey { [redacted] }")
    }
}

impl DevicePqKey {
    /// Rebuilds the key from a stored ξ (FIPS 204 `ML-DSA.KeyGen_internal(ξ)`, 0.17 ms on an M2).
    pub fn from_seed(xi: &[u8; PQ_SEED_LEN]) -> Self {
        let seed: Zeroizing<ml_dsa::B32> = Zeroizing::new((*xi).into());
        Self {
            xi: Zeroizing::new(*xi),
            sk: ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed),
        }
    }

    /// A fresh ξ from the OS CSPRNG. Crate-private on purpose: a device gets its ξ only through
    /// [`ensure_pq_seed`], which writes it to a real keystore and reads it back first (C10).
    pub(crate) fn generate() -> Result<Self, Error> {
        let mut xi = random_bytes::<PQ_SEED_LEN>()?;
        let k = Self::from_seed(&xi);
        xi.zeroize();
        Ok(k)
    }

    /// The 32-byte seed ξ, for the platform keystore.
    pub fn seed(&self) -> &[u8; PQ_SEED_LEN] {
        &self.xi
    }

    /// `DPK_pq`, the 1 952-byte public key.
    pub fn public(&self) -> Box<[u8; MLDSA65_PK_LEN]> {
        let enc = self.sk.verifying_key().encode();
        let mut out = Box::new([0u8; MLDSA65_PK_LEN]);
        out.copy_from_slice(enc.as_slice());
        out
    }

    /// Hedged FIPS 204 `ML-DSA.Sign` with context `ctx` (Algorithm 2:
    /// `M' = 0 ‖ |ctx| ‖ ctx ‖ M`), `rnd` from the OS CSPRNG.
    pub(crate) fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::Malformed)?;
        let rnd: Zeroizing<ml_dsa::B32> = Zeroizing::new(random_bytes::<32>()?.into());
        let sig = self
            .sk
            .expanded_key()
            .sign_internal(&[&[0u8, ctx_len], ctx, msg], &rnd);
        Ok(sig.encode().as_slice().to_vec())
    }
}

#[cfg(any(test, feature = "test-vectors"))]
impl DevicePqKey {
    /// The deterministic variant (`rnd = 0^32`), for test vectors only.
    pub(crate) fn sign_deterministic(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let ctx_len = u8::try_from(ctx.len()).expect("context of at most 255 bytes");
        let rnd = ml_dsa::B32::default();
        let sig = self
            .sk
            .expanded_key()
            .sign_internal(&[&[0u8, ctx_len], ctx, msg], &rnd);
        sig.encode().as_slice().to_vec()
    }
}

/// FIPS 204 `ML-DSA.Verify` with context. False for a malformed key or signature.
pub fn mldsa65_verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc_pk);
    let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(s) = ml_dsa::Signature::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &s)
}

// ---- admin key ASKq -----------------------------------------------------------------------

/// The clean cutover's hybrid admin key ASKq (Ed25519 + SLH-DSA-SHA2-128s). Zeroized on drop.
/// Never stored in a keystore: only password-wrapped (invite, local header) and sealed to RPK.
pub struct AdminKeyQ {
    askq: Zeroizing<[u8; 32]>,
    ed: ed25519_dalek::SigningKey,
    slh: slh_dsa::SigningKey<Sha2_128s>,
}

impl core::fmt::Debug for AdminKeyQ {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AdminKeyQ { [redacted] }")
    }
}

impl AdminKeyQ {
    /// A fresh ASKq for `vault_id`. SLH-DSA key generation takes about 10 ms on an M2.
    pub fn generate(vault_id: &VaultId) -> Result<Self, Error> {
        let mut b = random_bytes::<32>()?;
        let k = Self::from_bytes(&b, vault_id);
        b.zeroize();
        Ok(k)
    }

    /// Rebuilds both halves from the 32 ASKq bytes (an unwrapped invite or local wrap).
    pub fn from_bytes(askq: &[u8; 32], vault_id: &VaultId) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(vault_id), askq);
        let mut ed = Zeroizing::new([0u8; 32]);
        let mut s = Zeroizing::new([0u8; 48]);
        // Cannot fail: 32 and 48 bytes are far below the 255 * 32 limit.
        let _ = hk.expand(ADMIN_ED_INFO, &mut *ed);
        let _ = hk.expand(ADMIN_SLH_INFO, &mut *s);
        let slh = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
            &s[0..16],
            &s[16..32],
            &s[32..48],
        );
        Self {
            askq: Zeroizing::new(*askq),
            ed: ed25519_dalek::SigningKey::from_bytes(&ed),
            slh,
        }
    }

    /// The raw 32 bytes, for password wraps and the invite only.
    pub fn expose(&self) -> &[u8; 32] {
        &self.askq
    }

    /// `APKq = ed_pk ‖ slh_pk` (64 bytes).
    pub fn public(&self) -> [u8; APKQ_LEN] {
        let mut out = [0u8; APKQ_LEN];
        out[..32].copy_from_slice(self.ed.verifying_key().as_bytes());
        out[32..].copy_from_slice(&self.slh.as_ref().to_bytes());
        out
    }

    /// The Ed25519 half signs `msg`.
    pub(crate) fn sign_ed(&self, msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.ed.sign(msg).to_bytes()
    }

    /// Hedged FIPS 205 `slh_sign` with context `ctx` (fresh 16-byte `opt_rand`); ~75 ms.
    pub(crate) fn sign_slh(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        let r = Zeroizing::new(random_bytes::<16>()?);
        let s = self
            .slh
            .try_sign_with_context(msg, ctx, Some(&r[..]))
            .map_err(|_| Error::Malformed)?;
        Ok(s.to_bytes().to_vec())
    }
}

#[cfg(any(test, feature = "test-vectors"))]
impl AdminKeyQ {
    /// The deterministic variant (`opt_rand = PK.seed`), for test vectors only.
    pub(crate) fn sign_slh_deterministic(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        self.slh
            .try_sign_with_context(msg, ctx, None)
            .expect("context of at most 255 bytes")
            .to_bytes()
            .to_vec()
    }
}

/// FIPS 205 `slh_verify` (SHA2-128s) with context. False for a malformed key or signature.
pub fn slh128s_verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(pk) else {
        return false;
    };
    let Ok(s) = slh_dsa::Signature::<Sha2_128s>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &s).is_ok()
}

// ---- storing ξ (O1, C10) ------------------------------------------------------------------

/// Where a device keeps ξ: beside DSK, under the same protection (ADR 0013 "Key storage per
/// platform"). The core never persists keys itself (ADR 0003 §10); each platform implements
/// this over its device-key store.
///
/// TODO(ADR 0013 step 3e): implement per platform. Mac/iOS: the Keychain generic-password item
/// with DSK (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, AutoFill access group); while
/// the Mac still uses the `0600` development stopgap file, `is_real_keystore` is false and no ξ
/// is made. Windows: inside the DPAPI device-key blob. Android: inside the Keystore-wrapped blob.
/// Linux: the Secret Service item (false for the 0600 fallback file).
pub trait PqSeedStore {
    /// True only for a real platform keystore; false for any plain-file stopgap (C10).
    fn is_real_keystore(&self) -> bool;
    /// The stored ξ, or `None` if this device has none. A damaged store is an error, never
    /// `None` (a lost ξ must not be silently replaced).
    fn load_pq_seed(&self) -> Result<Option<Zeroizing<[u8; PQ_SEED_LEN]>>, Error>;
    /// Stores ξ. Must fail, not overwrite, if a seed is already stored.
    fn store_pq_seed(&mut self, xi: &[u8; PQ_SEED_LEN]) -> Result<(), Error>;
}

/// This device's ML-DSA key, creating ξ on first use (C10):
/// * a stored ξ is loaded and **never regenerated**;
/// * a new ξ is made only when the store is a real keystore ([`Error::KeystoreRequired`]
///   otherwise), written, and read back and compared before it is returned, so nothing is ever
///   signed (or bound) with a ξ the store doesn't hold.
pub fn ensure_pq_seed(store: &mut impl PqSeedStore) -> Result<DevicePqKey, Error> {
    if let Some(xi) = store.load_pq_seed()? {
        return Ok(DevicePqKey::from_seed(&xi));
    }
    if !store.is_real_keystore() {
        return Err(Error::KeystoreRequired);
    }
    let k = DevicePqKey::generate()?;
    store.store_pq_seed(k.seed())?;
    match store.load_pq_seed()? {
        Some(back) if *back == *k.seed() => Ok(k),
        _ => Err(Error::KeystoreReadBack),
    }
}

/// Splits a 128-byte device-key blob `DSK ‖ DKSK ‖ NSK ‖ ξ` into the classic keys and ξ.
pub fn split_pq_blob(blob: &[u8; DEVICE_SECRET_LEN_PQ]) -> (crate::DeviceKeys, DevicePqKey) {
    let mut classic = Zeroizing::new([0u8; crate::DEVICE_SECRET_LEN]);
    classic.copy_from_slice(&blob[..crate::DEVICE_SECRET_LEN]);
    let mut xi = Zeroizing::new([0u8; PQ_SEED_LEN]);
    xi.copy_from_slice(&blob[crate::DEVICE_SECRET_LEN..]);
    (
        crate::DeviceKeys::from_secret_bytes(&classic),
        DevicePqKey::from_seed(&xi),
    )
}

/// The 128-byte blob for the platform store: the 96-byte classic blob followed by ξ.
pub fn join_pq_blob(
    keys: &crate::DeviceKeys,
    pq: &DevicePqKey,
) -> Zeroizing<[u8; DEVICE_SECRET_LEN_PQ]> {
    let mut out = Zeroizing::new([0u8; DEVICE_SECRET_LEN_PQ]);
    out[..crate::DEVICE_SECRET_LEN].copy_from_slice(&*keys.secret_bytes());
    out[crate::DEVICE_SECRET_LEN..].copy_from_slice(pq.seed());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemStore {
        real: bool,
        seed: Option<[u8; 32]>,
        writes: usize,
        corrupt_read_back: bool,
    }

    impl PqSeedStore for MemStore {
        fn is_real_keystore(&self) -> bool {
            self.real
        }
        fn load_pq_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
            Ok(self.seed.map(|mut s| {
                if self.corrupt_read_back {
                    s[0] ^= 1;
                }
                Zeroizing::new(s)
            }))
        }
        fn store_pq_seed(&mut self, xi: &[u8; 32]) -> Result<(), Error> {
            if self.seed.is_some() {
                return Err(Error::KeystoreReadBack);
            }
            self.writes += 1;
            self.seed = Some(*xi);
            Ok(())
        }
    }

    #[test]
    fn seed_is_made_once_and_only_in_a_real_keystore() {
        // C10: the stopgap file never gets a ξ.
        let mut stopgap = MemStore::default();
        assert_eq!(
            ensure_pq_seed(&mut stopgap).err(),
            Some(Error::KeystoreRequired)
        );
        assert_eq!(stopgap.writes, 0);

        let mut real = MemStore {
            real: true,
            ..Default::default()
        };
        let a = ensure_pq_seed(&mut real).unwrap();
        let b = ensure_pq_seed(&mut real).unwrap();
        assert_eq!(real.writes, 1, "a stored seed is never regenerated");
        assert_eq!(a.seed(), b.seed());
        assert_eq!(*a.public(), *b.public());

        // A seed already in a stopgap store (written before C10) still loads: it is never
        // replaced, only never created there.
        let mut old = MemStore {
            seed: Some([5; 32]),
            ..Default::default()
        };
        assert_eq!(ensure_pq_seed(&mut old).unwrap().seed(), &[5; 32]);
    }

    #[test]
    fn seed_must_read_back_before_use() {
        let mut bad = MemStore {
            real: true,
            corrupt_read_back: true,
            ..Default::default()
        };
        assert_eq!(
            ensure_pq_seed(&mut bad).err(),
            Some(Error::KeystoreReadBack)
        );
    }

    #[test]
    fn pq_key_is_deterministic_from_xi_and_sizes_match() {
        let a = DevicePqKey::from_seed(&[9; 32]);
        let b = DevicePqKey::from_seed(&[9; 32]);
        assert_eq!(*a.public(), *b.public());
        assert_ne!(*a.public(), *DevicePqKey::from_seed(&[8; 32]).public());
        let s = a.sign(b"ctx", b"m").unwrap();
        assert_eq!(s.len(), MLDSA65_SIG_LEN);
        assert!(mldsa65_verify(&*a.public(), b"ctx", b"m", &s));
        assert!(!mldsa65_verify(&*a.public(), b"ctx2", b"m", &s));
        assert!(!mldsa65_verify(&*a.public(), b"ctx", b"n", &s));
        assert!(!mldsa65_verify(&a.public()[1..], b"ctx", b"m", &s));
        assert!(!mldsa65_verify(&*a.public(), b"ctx", b"m", &s[1..]));
        // Hedged: two signatures of one message differ.
        assert_ne!(s, a.sign(b"ctx", b"m").unwrap());
        assert!(a.sign(&[0; 256], b"m").is_err(), "context over 255 bytes");
        assert_eq!(format!("{a:?}"), "DevicePqKey { [redacted] }");
    }

    #[test]
    fn admin_key_q_derivation_and_signatures() {
        let v: VaultId = [1; 16];
        let a = AdminKeyQ::from_bytes(&[3; 32], &v);
        let b = AdminKeyQ::from_bytes(&[3; 32], &v);
        assert_eq!(a.public(), b.public());
        // Separated per vault and per seed.
        assert_ne!(
            a.public(),
            AdminKeyQ::from_bytes(&[3; 32], &[2; 16]).public()
        );
        assert_ne!(a.public(), AdminKeyQ::from_bytes(&[4; 32], &v).public());
        // The two halves are different keys.
        assert_ne!(a.public()[..32], a.public()[32..]);
        let s = a.sign_slh(b"ctx", b"m").unwrap();
        assert_eq!(s.len(), SLH128S_SIG_LEN);
        assert!(slh128s_verify(&a.public()[32..], b"ctx", b"m", &s));
        assert!(!slh128s_verify(&a.public()[32..], b"ctx", b"n", &s));
        assert!(!slh128s_verify(&a.public()[32..], b"other", b"m", &s));
        assert!(!slh128s_verify(&a.public()[..31], b"ctx", b"m", &s));
        assert_eq!(format!("{a:?}"), "AdminKeyQ { [redacted] }");
    }

    #[test]
    fn pq_blob_round_trip() {
        let mut blob = [0u8; DEVICE_SECRET_LEN_PQ];
        for (i, b) in blob.iter_mut().enumerate() {
            *b = i as u8;
        }
        let (k, pq) = split_pq_blob(&blob);
        assert_eq!(&*join_pq_blob(&k, &pq), &blob);
        assert_eq!(pq.seed(), &blob[96..]);
    }
}
