//! Public-key sealed boxes (CRYPTO §4 "Sealed box"): HPKE (RFC 9180) base mode with the X-Wing
//! KEM (ID 0x647A), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! ```text
//! Sealed := "TS" ‖ 0x01 ‖ kind ‖ 0x01 ‖ enc[1120] ‖ ct
//! info   = "keylet/v1/sealed/" ‖ kind
//! aad    = header(5) ‖ ctx_aad
//! ```
//!
//! Suite 0x02 (ADR 0013 §4.6, Phase 4: Recovery seals only) adds FrodoKEM-976-SHAKE through
//! HPKE **PSK mode** (RFC 9180 §5.1.2), so a box opens only for someone who breaks X25519,
//! ML-KEM-768 *and* plain LWE:
//!
//! ```text
//! (ct_f, ss_f) = FrodoKEM-976-SHAKE.Encaps(FPK)          (salted: ct_f = c1 ‖ c2 ‖ salt[48])
//! psk     = HKDF-SHA256(ss_f, salt = "keylet/v2/frodo-psk", info = SHA-256(ct_f) ‖ SHA-256(FPK), 32)
//! psk_id  = SHA-256(ct_f)
//! Sealed2 := "TS" ‖ 0x01 ‖ kind ‖ 0x02 ‖ ct_f[15792] ‖ enc[1120] ‖ HPKE_psk(to RPK, psk, psk_id)
//! info, aad as suite 0x01 (the suite byte is in the aad header)
//! ```
//!
//! The X-Wing private key is the 32-byte seed of draft-connolly-cfrg-xwing-kem-11; the public
//! key is 1216 bytes. The KEM code is pinned and checked against the draft's vectors
//! (`core/vectors/xwing-draft11.json`), see CRYPTO §14 Q1.

use crate::Error;
use crate::frodo::{FRODO_CT_LEN, FRODO_MU_LEN, FRODO_SALT_LEN, FrodoKeyPair, FrodoPublicKey};
use hpke::{
    Deserializable, OpModeR, OpModeS, PskBundle, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{Kem, XWing},
    single_shot_open, single_shot_seal,
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: [u8; 2] = *b"TS";
const VERSION: u8 = 0x01;
const SUITE: u8 = 0x01;
/// Suite 0x02: X-Wing + FrodoKEM-976-SHAKE (HPKE PSK mode), for seals to the Recovery Key.
pub const SUITE_XWING_FRODO: u8 = 0x02;
const PSK_SALT: &[u8] = b"keylet/v2/frodo-psk";
const HEADER_LEN: usize = 5;
/// X-Wing seed (private key) length.
pub const XWING_SEED_LEN: usize = 32;
/// X-Wing public key length.
pub const XWING_PK_LEN: usize = 1216;
/// X-Wing ciphertext (`enc`) length.
pub const XWING_ENC_LEN: usize = 1120;
const TAG_LEN: usize = 16;

/// Sealed-box kinds (CRYPTO §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SealedKind {
    /// VK delivery to a device.
    VkDelivery = 0x10,
    /// Password-wrap delivery (§5.3).
    PasswordWrapDelivery = 0x11,
    /// Encrypted backup (§7.3).
    Backup = 0x12,
    /// VK sealed to the recovery key (§7.1).
    RecoveryVk = 0x13,
    /// Share to a person (v1).
    Share = 0x14,
    /// Admin key sealed to the recovery key.
    RecoveryAdmin = 0x15,
    /// Pairing v2: the Welcome sealed to the joiner's device KEM key (ADR 0013 §4.1).
    PairingWelcome = 0x16,
    /// Pairing v2: the joiner's device record sealed to the sponsor's device KEM key.
    PairingJoinerRecord = 0x17,
    /// Clean cutover: an invite to a new chain, sealed to the invitee's DKPK (ADR 0013 V8).
    QInvite = 0x18,
}

impl SealedKind {
    fn from_u8(b: u8) -> Result<Self, Error> {
        Ok(match b {
            0x10 => Self::VkDelivery,
            0x11 => Self::PasswordWrapDelivery,
            0x12 => Self::Backup,
            0x13 => Self::RecoveryVk,
            0x14 => Self::Share,
            0x15 => Self::RecoveryAdmin,
            0x16 => Self::PairingWelcome,
            0x17 => Self::PairingJoinerRecord,
            0x18 => Self::QInvite,
            other => return Err(Error::UnknownKind(other)),
        })
    }
}

/// An X-Wing public key (1216 bytes). Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    bytes: Box<[u8; XWING_PK_LEN]>,
    key: <XWing as Kem>::PublicKey,
}

impl core::fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XWingPublicKey(..)")
    }
}

impl XWingPublicKey {
    /// Parses and validates a 1216-byte public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; XWING_PK_LEN] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let key = <XWing as Kem>::PublicKey::from_bytes(&arr).map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            bytes: Box::new(arr),
            key,
        })
    }

    /// The 1216 encoded bytes.
    pub fn as_bytes(&self) -> &[u8; XWING_PK_LEN] {
        &self.bytes
    }
}

/// An X-Wing key pair. The private half is the 32-byte seed; it is zeroized on drop and never
/// shown by `Debug`.
pub struct XWingKeyPair {
    seed: Zeroizing<[u8; XWING_SEED_LEN]>,
    public: XWingPublicKey,
}

impl core::fmt::Debug for XWingKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("XWingKeyPair([redacted])")
    }
}

impl XWingKeyPair {
    /// Expands a 32-byte seed (draft-connolly-cfrg-xwing-kem-11 derandomized key generation).
    pub fn from_seed(seed: &[u8; XWING_SEED_LEN]) -> Self {
        let seed = Zeroizing::new(*seed);
        let sk = <XWing as Kem>::PrivateKey::from_bytes(&*seed)
            .expect("a 32-byte seed is always a valid X-Wing private key");
        let pk = XWing::sk_to_pk(&sk);
        let mut enc = [0u8; XWING_PK_LEN];
        enc.copy_from_slice(&pk.to_bytes());
        Self {
            seed,
            public: XWingPublicKey {
                bytes: Box::new(enc),
                key: pk,
            },
        }
    }

    /// A fresh random key pair from the OS CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = crate::random_bytes::<XWING_SEED_LEN>()?;
        let kp = Self::from_seed(&seed);
        seed.zeroize();
        Ok(kp)
    }

    /// The public key.
    pub fn public(&self) -> &XWingPublicKey {
        &self.public
    }

    /// The 32-byte seed, for storing the key in a keystore.
    pub fn seed(&self) -> &[u8; XWING_SEED_LEN] {
        &self.seed
    }

    fn private(&self) -> <XWing as Kem>::PrivateKey {
        <XWing as Kem>::PrivateKey::from_bytes(&*self.seed)
            .expect("a 32-byte seed is always a valid X-Wing private key")
    }
}

fn header(kind: SealedKind) -> [u8; HEADER_LEN] {
    header_suite(kind, SUITE)
}

fn header_suite(kind: SealedKind, suite: u8) -> [u8; HEADER_LEN] {
    [MAGIC[0], MAGIC[1], VERSION, kind as u8, suite]
}

fn info(kind: SealedKind) -> Vec<u8> {
    [b"keylet/v1/sealed/".as_slice(), &[kind as u8]].concat()
}

fn aad_for(h: &[u8], ctx_aad: &[u8]) -> Vec<u8> {
    [h, ctx_aad].concat()
}

/// Seals `plaintext` to `pk`. `ctx_aad` binds the box to its slot (CRYPTO §4).
pub fn seal_to(
    kind: SealedKind,
    pk: &XWingPublicKey,
    plaintext: &[u8],
    ctx_aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let h = header(kind);
    let (enc, ct) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk.key,
        &info(kind),
        plaintext,
        &aad_for(&h, ctx_aad),
    )
    .map_err(|_| Error::Encrypt)?;
    let enc = enc.to_bytes();
    let mut out = Vec::with_capacity(HEADER_LEN + enc.len() + ct.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a sealed box addressed to `keypair`. Rejects other kinds, wrong keys, wrong context and
/// any malformed or tampered input with an error; never panics.
pub fn open_sealed(
    expected_kind: SealedKind,
    keypair: &XWingKeyPair,
    bytes: &[u8],
    ctx_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bytes.len() < HEADER_LEN + XWING_ENC_LEN + TAG_LEN {
        return Err(Error::Truncated);
    }
    if bytes[..2] != MAGIC {
        return Err(Error::BadMagic);
    }
    if bytes[2] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[2]));
    }
    let kind = SealedKind::from_u8(bytes[3])?;
    if bytes[4] != SUITE {
        return Err(Error::UnsupportedSuite(bytes[4]));
    }
    if kind != expected_kind {
        return Err(Error::WrongKind);
    }
    let (h, rest) = bytes.split_at(HEADER_LEN);
    let (enc, ct) = rest.split_at(XWING_ENC_LEN);
    let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Decrypt)?;
    let pt = single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &keypair.private(),
        &enc,
        &info(kind),
        ct,
        &aad_for(h, ctx_aad),
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// The suite byte of a sealed box, after checking magic and version. Lets a reader pick the
/// keys it needs before opening (Recovery seals are suite 0x01 or 0x02).
pub fn sealed_suite(bytes: &[u8]) -> Result<u8, Error> {
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if bytes[..2] != MAGIC {
        return Err(Error::BadMagic);
    }
    if bytes[2] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[2]));
    }
    Ok(bytes[4])
}

/// `psk` and `psk_id` of suite 0x02 from the Frodo shared secret, `ct_f` and `FPK`.
pub(crate) fn frodo_psk(
    ss_f: &[u8],
    ct_f: &[u8],
    fpk: &FrodoPublicKey,
) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    use sha2::{Digest, Sha256};
    let psk_id: [u8; 32] = Sha256::digest(ct_f).into();
    let fpk_hash: [u8; 32] = Sha256::digest(fpk.as_bytes()).into();
    let psk = crate::keys::hkdf32(ss_f, PSK_SALT, &[psk_id, fpk_hash].concat());
    (psk, psk_id)
}

/// The X-Wing half of a seal: HPKE in `mode` over `aad`, returning `(enc, ct)`.
type SealOut = Result<(Vec<u8>, Vec<u8>), Error>;

fn seal_to2_inner(
    kind: SealedKind,
    fpk: &FrodoPublicKey,
    ctx_aad: &[u8],
    mu: &[u8; FRODO_MU_LEN],
    salt: &[u8; FRODO_SALT_LEN],
    hpke_seal: impl FnOnce(&OpModeS<XWing>, &[u8]) -> SealOut,
) -> Result<Vec<u8>, Error> {
    let h = header_suite(kind, SUITE_XWING_FRODO);
    let (ct_f, ss_f) = fpk.encapsulate(mu, salt)?;
    let (psk, psk_id) = frodo_psk(&*ss_f, &ct_f, fpk);
    let bundle = PskBundle::new(&*psk, &psk_id).map_err(|_| Error::Encrypt)?;
    let (enc, ct) = hpke_seal(&OpModeS::Psk(bundle), &aad_for(&h, ctx_aad))?;
    let mut out = Vec::with_capacity(HEADER_LEN + FRODO_CT_LEN + enc.len() + ct.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(&ct_f);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Seals `plaintext` to the Recovery keys `(RPK, FPK)` with suite 0x02 (X-Wing + FrodoKEM-976,
/// HPKE PSK mode). `ctx_aad` binds the box to its slot, as for suite 0x01.
pub fn seal_to2(
    kind: SealedKind,
    pk: &XWingPublicKey,
    fpk: &FrodoPublicKey,
    plaintext: &[u8],
    ctx_aad: &[u8],
) -> Result<Vec<u8>, Error> {
    // `mu` is the Frodo message (with ct_f and FPK it gives ss_f): wiped on every path,
    // including a failed salt draw (Phase 4 security review S2).
    let mu = Zeroizing::new(crate::random_bytes::<FRODO_MU_LEN>()?);
    let salt = crate::random_bytes::<FRODO_SALT_LEN>()?;
    seal_to2_inner(kind, fpk, ctx_aad, &mu, &salt, |mode, aad| {
        single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
            mode,
            &pk.key,
            &info(kind),
            plaintext,
            aad,
        )
        .map(|(e, c)| (e.to_bytes().to_vec(), c))
        .map_err(|_| Error::Encrypt)
    })
}

/// Deterministic suite-0x02 seal for the vectors: fixed `mu`, `salt` and X-Wing randomness.
#[cfg(any(test, feature = "test-vectors"))]
#[allow(clippy::too_many_arguments)]
pub fn seal_to2_deterministic(
    kind: SealedKind,
    pk: &XWingPublicKey,
    fpk: &FrodoPublicKey,
    plaintext: &[u8],
    ctx_aad: &[u8],
    mu: &[u8; FRODO_MU_LEN],
    salt: &[u8; FRODO_SALT_LEN],
    xwing_rand: [u8; 32],
) -> Result<Vec<u8>, Error> {
    seal_to2_inner(kind, fpk, ctx_aad, mu, salt, |mode, aad| {
        let mut rng = test_rng::CounterRng::new(xwing_rand);
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
            mode,
            &pk.key,
            &info(kind),
            plaintext,
            aad,
            &mut rng,
        )
        .map(|(e, c)| (e.to_bytes().to_vec(), c))
        .map_err(|_| Error::Encrypt)
    })
}

#[cfg(any(test, feature = "test-vectors"))]
mod test_rng {
    use core::convert::Infallible;
    use rand_core::{TryCryptoRng, TryRng};
    use sha2::{Digest, Sha256};

    /// SHA-256(seed ‖ u64 counter) blocks: deterministic bytes for vectors only.
    pub struct CounterRng {
        seed: [u8; 32],
        ctr: u64,
        buf: Vec<u8>,
    }

    impl CounterRng {
        pub fn new(seed: [u8; 32]) -> Self {
            Self {
                seed,
                ctr: 0,
                buf: Vec::new(),
            }
        }
    }

    impl TryRng for CounterRng {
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
            while self.buf.len() < dst.len() {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.ctr.to_be_bytes());
                self.ctr += 1;
                self.buf.extend_from_slice(&h.finalize());
            }
            dst.copy_from_slice(&self.buf[..dst.len()]);
            self.buf.drain(..dst.len());
            Ok(())
        }
    }
    impl TryCryptoRng for CounterRng {}
}

/// Opens a suite-0x02 sealed box addressed to `(keypair, frodo)`. Rejects suite 0x01 (use
/// [`open_sealed`]), other kinds, wrong keys, wrong context, a swapped or truncated `ct_f`, and
/// any malformed or tampered input with an error; never panics.
pub fn open_sealed2(
    expected_kind: SealedKind,
    keypair: &XWingKeyPair,
    frodo: &FrodoKeyPair,
    bytes: &[u8],
    ctx_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bytes.len() < HEADER_LEN + FRODO_CT_LEN + XWING_ENC_LEN + TAG_LEN {
        return Err(Error::Truncated);
    }
    let suite = sealed_suite(bytes)?;
    let kind = SealedKind::from_u8(bytes[3])?;
    if suite != SUITE_XWING_FRODO {
        return Err(Error::UnsupportedSuite(suite));
    }
    if kind != expected_kind {
        return Err(Error::WrongKind);
    }
    let (h, rest) = bytes.split_at(HEADER_LEN);
    let (ct_f, rest) = rest.split_at(FRODO_CT_LEN);
    let (enc, ct) = rest.split_at(XWING_ENC_LEN);
    let ss_f = frodo.decapsulate(ct_f)?;
    let (psk, psk_id) = frodo_psk(&*ss_f, ct_f, frodo.public());
    let bundle = PskBundle::new(&*psk, &psk_id).map_err(|_| Error::Decrypt)?;
    let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Decrypt)?;
    let pt = single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Psk(bundle),
        &keypair.private(),
        &enc,
        &info(kind),
        ct,
        &aad_for(h, ctx_aad),
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(b: u8) -> XWingKeyPair {
        XWingKeyPair::from_seed(&[b; 32])
    }

    #[test]
    fn roundtrip() {
        let k = kp(1);
        let sealed = seal_to(SealedKind::RecoveryVk, k.public(), b"hello vault", b"ctx").unwrap();
        assert_eq!(sealed.len(), 5 + 1120 + 11 + 16);
        assert_eq!(&sealed[..5], &[b'T', b'S', 1, 0x13, 1]);
        let pt = open_sealed(SealedKind::RecoveryVk, &k, &sealed, b"ctx").unwrap();
        assert_eq!(&**pt, b"hello vault");
        // Public key parses back from its bytes.
        let pk2 = XWingPublicKey::from_bytes(k.public().as_bytes()).unwrap();
        assert_eq!(&pk2, k.public());
    }

    #[test]
    fn wrong_key_kind_and_ctx_fail() {
        let k = kp(1);
        let sealed = seal_to(SealedKind::Backup, k.public(), b"data", b"ctx").unwrap();
        assert_eq!(
            open_sealed(SealedKind::Backup, &kp(2), &sealed, b"ctx").unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            open_sealed(SealedKind::RecoveryVk, &k, &sealed, b"ctx").unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            open_sealed(SealedKind::Backup, &k, &sealed, b"other").unwrap_err(),
            Error::Decrypt
        );
        // A header rewritten to another kind still fails (kind is in info and aad).
        let mut forged = sealed.clone();
        forged[3] = SealedKind::RecoveryVk as u8;
        assert_eq!(
            open_sealed(SealedKind::RecoveryVk, &k, &forged, b"ctx").unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn malformed_input_never_panics() {
        let k = kp(3);
        let sealed = seal_to(SealedKind::Share, k.public(), b"x", b"").unwrap();
        for n in 0..sealed.len() {
            assert!(open_sealed(SealedKind::Share, &k, &sealed[..n], b"").is_err());
        }
        for i in (0..sealed.len())
            .step_by(7)
            .chain([0, 1, 2, 3, 4, sealed.len() - 1])
        {
            let mut f = sealed.clone();
            f[i] ^= 0x01;
            assert!(
                open_sealed(SealedKind::Share, &k, &f, b"").is_err(),
                "byte {i}"
            );
        }
        assert!(open_sealed(SealedKind::Share, &k, &[], b"").is_err());
        assert!(open_sealed(SealedKind::Share, &k, &[0xff; 2000], b"").is_err());
    }

    #[test]
    fn header_errors_are_typed() {
        let k = kp(3);
        let s = seal_to(SealedKind::Share, k.public(), b"x", b"").unwrap();
        let mut b = s.clone();
        b[0] = b'X';
        assert_eq!(
            open_sealed(SealedKind::Share, &k, &b, b"").unwrap_err(),
            Error::BadMagic
        );
        let mut b = s.clone();
        b[2] = 2;
        assert_eq!(
            open_sealed(SealedKind::Share, &k, &b, b"").unwrap_err(),
            Error::UnsupportedVersion(2)
        );
        let mut b = s.clone();
        b[3] = 0x99;
        assert_eq!(
            open_sealed(SealedKind::Share, &k, &b, b"").unwrap_err(),
            Error::UnknownKind(0x99)
        );
        let mut b = s;
        b[4] = 9;
        assert_eq!(
            open_sealed(SealedKind::Share, &k, &b, b"").unwrap_err(),
            Error::UnsupportedSuite(9)
        );
    }

    #[test]
    fn keys_are_redacted_and_validated() {
        let k = kp(5);
        assert!(!format!("{k:?}").contains("05"));
        assert!(XWingPublicKey::from_bytes(&[0u8; 10]).is_err());
        assert_eq!(k.public().as_bytes().len(), 1216);
        assert_eq!(k.seed(), &[5u8; 32]);
        assert!(XWingKeyPair::generate().is_ok());
    }

    // ---- suite 0x02 (ADR 0013 Phase 4, P4-2, P4-4) ----------------------------------------

    fn fk(b: u8) -> FrodoKeyPair {
        FrodoKeyPair::from_seed(&[b; crate::FRODO_SEED_LEN])
    }

    const S2_OVERHEAD: usize = 5 + FRODO_CT_LEN + 1120 + 16;

    #[test]
    fn suite2_roundtrip_and_layout() {
        let (k, f) = (kp(1), fk(1));
        let s = seal_to2(
            SealedKind::RecoveryVk,
            k.public(),
            f.public(),
            b"vault key",
            b"ctx",
        )
        .unwrap();
        assert_eq!(s.len(), S2_OVERHEAD + 9);
        assert_eq!(&s[..5], &[b'T', b'S', 1, 0x13, 2]);
        assert_eq!(sealed_suite(&s).unwrap(), SUITE_XWING_FRODO);
        let pt = open_sealed2(SealedKind::RecoveryVk, &k, &f, &s, b"ctx").unwrap();
        assert_eq!(&**pt, b"vault key");
        // Fresh randomness: two seals of the same plaintext differ in both KEM parts.
        let t = seal_to2(
            SealedKind::RecoveryVk,
            k.public(),
            f.public(),
            b"vault key",
            b"ctx",
        )
        .unwrap();
        assert_ne!(s[5..5 + FRODO_CT_LEN], t[5..5 + FRODO_CT_LEN]);
        assert_ne!(s[5 + FRODO_CT_LEN..][..1120], t[5 + FRODO_CT_LEN..][..1120]);
    }

    #[test]
    fn suite2_wrong_keys_kind_and_ctx_fail() {
        let (k, f) = (kp(1), fk(1));
        let s = seal_to2(SealedKind::Backup, k.public(), f.public(), b"data", b"ctx").unwrap();
        // Either half wrong is enough to fail.
        assert_eq!(
            open_sealed2(SealedKind::Backup, &kp(2), &f, &s, b"ctx").unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            open_sealed2(SealedKind::Backup, &k, &fk(2), &s, b"ctx").unwrap_err(),
            Error::Decrypt
        );
        assert_eq!(
            open_sealed2(SealedKind::RecoveryVk, &k, &f, &s, b"ctx").unwrap_err(),
            Error::WrongKind
        );
        assert_eq!(
            open_sealed2(SealedKind::Backup, &k, &f, &s, b"other").unwrap_err(),
            Error::Decrypt
        );
        let mut forged = s.clone();
        forged[3] = SealedKind::RecoveryVk as u8;
        assert_eq!(
            open_sealed2(SealedKind::RecoveryVk, &k, &f, &forged, b"ctx").unwrap_err(),
            Error::Decrypt
        );
    }

    #[test]
    fn suite2_swapped_frodo_ct_suite_byte_and_truncation_are_refused() {
        let (k, f) = (kp(4), fk(4));
        let a = seal_to2(SealedKind::RecoveryVk, k.public(), f.public(), b"a", b"").unwrap();
        let b = seal_to2(SealedKind::RecoveryVk, k.public(), f.public(), b"b", b"").unwrap();
        // ct_f of box b inside box a: the PSK and psk_id change, so HPKE fails.
        let mut swapped = a.clone();
        swapped[5..5 + FRODO_CT_LEN].copy_from_slice(&b[5..5 + FRODO_CT_LEN]);
        assert_eq!(
            open_sealed2(SealedKind::RecoveryVk, &k, &f, &swapped, b"").unwrap_err(),
            Error::Decrypt
        );
        // The X-Wing enc of b in a: fails too.
        let mut swapped = a.clone();
        swapped[5 + FRODO_CT_LEN..5 + FRODO_CT_LEN + 1120]
            .copy_from_slice(&b[5 + FRODO_CT_LEN..5 + FRODO_CT_LEN + 1120]);
        assert!(open_sealed2(SealedKind::RecoveryVk, &k, &f, &swapped, b"").is_err());
        // Suite byte rewritten to 0x01: suite 0x01 doesn't parse it as its own (wrong layout,
        // and the suite is in the aad), and the 0x02 opener refuses it.
        let mut down = a.clone();
        down[4] = 0x01;
        assert!(open_sealed(SealedKind::RecoveryVk, &k, &down, b"").is_err());
        assert_eq!(
            open_sealed2(SealedKind::RecoveryVk, &k, &f, &down, b"").unwrap_err(),
            Error::UnsupportedSuite(1)
        );
        // A suite-0x02 box handed to the suite-0x01 opener.
        assert_eq!(
            open_sealed(SealedKind::RecoveryVk, &k, &a, b"").unwrap_err(),
            Error::UnsupportedSuite(2)
        );
        // A suite-0x01 box handed to the suite-0x02 opener.
        let one = seal_to(SealedKind::RecoveryVk, k.public(), &[0u8; 20_000], b"").unwrap();
        assert_eq!(
            open_sealed2(SealedKind::RecoveryVk, &k, &f, &one, b"").unwrap_err(),
            Error::UnsupportedSuite(1)
        );
        // Truncated ct_f (one byte less, so everything after shifts) and one byte more.
        let mut short = a.clone();
        short.remove(5 + FRODO_CT_LEN - 1);
        assert!(open_sealed2(SealedKind::RecoveryVk, &k, &f, &short, b"").is_err());
        let mut long = a.clone();
        long.insert(5 + FRODO_CT_LEN, 0);
        assert!(open_sealed2(SealedKind::RecoveryVk, &k, &f, &long, b"").is_err());
        for n in [0, 4, 5, 100, 5 + FRODO_CT_LEN, S2_OVERHEAD - 1] {
            assert!(open_sealed2(SealedKind::RecoveryVk, &k, &f, &a[..n], b"").is_err());
        }
    }

    #[test]
    fn suite2_tampering_anywhere_fails_and_never_panics() {
        let (k, f) = (kp(6), fk(6));
        let s = seal_to2(SealedKind::Share, k.public(), f.public(), b"xyz", b"").unwrap();
        for i in (0..s.len()).step_by(997).chain([
            0,
            1,
            2,
            3,
            4,
            5,
            5 + FRODO_CT_LEN - 1,
            5 + FRODO_CT_LEN,
            s.len() - 1,
        ]) {
            let mut t = s.clone();
            t[i] ^= 0x01;
            assert!(
                open_sealed2(SealedKind::Share, &k, &f, &t, b"").is_err(),
                "byte {i}"
            );
        }
        assert!(open_sealed2(SealedKind::Share, &k, &f, &[], b"").is_err());
        assert!(open_sealed2(SealedKind::Share, &k, &f, &[0xff; 20_000], b"").is_err());
        assert!(sealed_suite(b"T").is_err());
    }

    #[test]
    fn suite2_deterministic_seal_opens_and_is_stable() {
        let (k, f) = (kp(8), fk(8));
        let a = seal_to2_deterministic(
            SealedKind::Backup,
            k.public(),
            f.public(),
            b"p",
            b"c",
            &[1; 24],
            &[2; 48],
            [3; 32],
        )
        .unwrap();
        let b = seal_to2_deterministic(
            SealedKind::Backup,
            k.public(),
            f.public(),
            b"p",
            b"c",
            &[1; 24],
            &[2; 48],
            [3; 32],
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            &**open_sealed2(SealedKind::Backup, &k, &f, &a, b"c").unwrap(),
            b"p"
        );
    }
}
