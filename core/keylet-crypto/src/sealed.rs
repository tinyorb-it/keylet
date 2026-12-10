//! Public-key sealed boxes (CRYPTO §4 "Sealed box"): HPKE (RFC 9180) base mode with the X-Wing
//! KEM (ID 0x647A), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! ```text
//! Sealed := "TS" ‖ 0x01 ‖ kind ‖ 0x01 ‖ enc[1120] ‖ ct
//! info   = "keylet/v1/sealed/" ‖ kind
//! aad    = header(5) ‖ ctx_aad
//! ```
//!
//! The X-Wing private key is the 32-byte seed of draft-connolly-cfrg-xwing-kem-11; the public
//! key is 1216 bytes. The KEM code is pinned and checked against the draft's vectors
//! (`core/vectors/xwing-draft11.json`), see CRYPTO §14 Q1.

use crate::Error;
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{Kem, XWing},
    single_shot_open, single_shot_seal,
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: [u8; 2] = *b"TS";
const VERSION: u8 = 0x01;
const SUITE: u8 = 0x01;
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
    [MAGIC[0], MAGIC[1], VERSION, kind as u8, SUITE]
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
}
