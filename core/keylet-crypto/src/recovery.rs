//! The Recovery Key (CRYPTO §7.1): 128 random bits shown once as a printed Kit.
//!
//! ```text
//! Kit text  = Crockford-Base32(RK ‖ crc16(RK)), 29 characters, groups of 4 joined by "-"
//! RSK, RPK  = X-Wing keypair from seed HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v1/recovery-kem", 32)
//! FSK, FPK  = FrodoKEM-976-SHAKE keypair from seed HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v2/recovery-frodo", 88)
//! backup_id = SHA-256("keylet/v1/backup-id" ‖ RPK)[0..16]
//! BRT       = HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v1/backup-read", 32)
//! ```
//!
//! The CRC is CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no xorout), appended
//! big-endian. 18 bytes = 144 bits fill 28 symbols plus 4 bits of a 29th; the 5th bit of that
//! symbol is zero padding and must be zero when parsing.

use crate::keys::hkdf32;
use crate::sealed::{SUITE_XWING_FRODO, SealedKind, open_sealed, open_sealed2, sealed_suite};
use crate::{
    DeviceId, Error, FRODO_SEED_LEN, FrodoKeyPair, FrodoPublicKey, VaultId, XWingKeyPair,
    XWingPublicKey,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Number of Base32 symbols in a Kit (without separators).
pub const KIT_SYMBOLS: usize = 29;
const RK_LEN: usize = 16;
const SALT: &[u8] = b"keylet/v1/rk";

/// Why a typed or scanned Kit was rejected. `position` is the 0-based index among the symbols
/// (spaces and hyphens are not counted), so a UI can point at the offending character.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKeyError {
    /// Fewer than 29 symbols so far (still typing).
    #[error("recovery key is incomplete")]
    Incomplete,
    /// A character that cannot be part of a Kit (for example `U`), or a non-zero padding bit in
    /// the last symbol.
    #[error("invalid character at position {position}")]
    BadCharacter {
        /// 0-based symbol index.
        position: usize,
    },
    /// All 29 symbols are valid but the checksum does not match: a typo somewhere.
    #[error("recovery key checksum does not match")]
    BadChecksum,
    /// More than 29 symbols.
    #[error("recovery key is too long")]
    TooLong,
}

/// The Recovery Key `RK`. Zeroized on drop; `Debug` is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; RK_LEN]);

impl core::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// CRC-16/CCITT-FALSE.
pub(crate) fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn symbol_value(c: char) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        'I' | 'L' => '1',
        'O' => '0',
        other => other,
    };
    if !c.is_ascii() {
        return None;
    }
    ALPHABET.iter().position(|&a| a == c as u8).map(|p| p as u8)
}

impl RecoveryKey {
    /// A fresh random Recovery Key from the OS CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(crate::random_bytes()?))
    }

    /// Wraps raw bytes (tests, vectors).
    pub fn from_bytes(bytes: [u8; RK_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw 16 bytes.
    pub fn expose(&self) -> &[u8; RK_LEN] {
        &self.0
    }

    /// The Kit text without separators: 29 Crockford Base32 characters.
    pub fn kit_compact(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new([0u8; RK_LEN + 2]);
        data[..RK_LEN].copy_from_slice(&self.0);
        data[RK_LEN..].copy_from_slice(&crc16(&self.0).to_be_bytes());
        let mut out = Zeroizing::new(String::with_capacity(KIT_SYMBOLS));
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in data.iter() {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
        }
        acc.zeroize();
        out
    }

    /// The Kit text as printed: groups of 4 separated by `-` (the last group has one character).
    pub fn kit_text(&self) -> Zeroizing<String> {
        let compact = self.kit_compact();
        let mut out = Zeroizing::new(String::with_capacity(KIT_SYMBOLS + KIT_SYMBOLS / 4));
        for (i, c) in compact.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// Parses a typed or scanned Kit. Case-insensitive; spaces, other whitespace and hyphens are
    /// ignored; `I`/`L` read as `1` and `O` as `0` (Crockford); `U` is rejected.
    pub fn parse(text: &str) -> Result<Self, RecoveryKeyError> {
        let mut vals = Zeroizing::new(Vec::<u8>::with_capacity(KIT_SYMBOLS + 1));
        let mut bad = None;
        let mut count = 0usize;
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            match symbol_value(c) {
                Some(v) => vals.push(v),
                None => {
                    // Keep scanning: a bad character wins over a later "too long".
                    if bad.is_none() && count < KIT_SYMBOLS {
                        bad = Some(count);
                    }
                    vals.push(0);
                }
            }
            count += 1;
        }
        if let Some(position) = bad {
            return Err(RecoveryKeyError::BadCharacter { position });
        }
        if count > KIT_SYMBOLS {
            return Err(RecoveryKeyError::TooLong);
        }
        if count < KIT_SYMBOLS {
            return Err(RecoveryKeyError::Incomplete);
        }
        let mut data = Zeroizing::new([0u8; RK_LEN + 2]);
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        for (i, &v) in vals.iter().enumerate() {
            if i == KIT_SYMBOLS - 1 {
                // 4 data bits and one zero padding bit.
                if v & 1 != 0 {
                    return Err(RecoveryKeyError::BadCharacter { position: i });
                }
                acc = (acc << 4) | u32::from(v >> 1);
                bits += 4;
            } else {
                acc = (acc << 5) | u32::from(v);
                bits += 5;
            }
            while bits >= 8 {
                bits -= 8;
                data[n] = (acc >> bits) as u8;
                n += 1;
            }
            acc &= (1 << bits) - 1;
        }
        acc.zeroize();
        let want = crc16(&data[..RK_LEN]).to_be_bytes();
        if data[RK_LEN..] != want {
            return Err(RecoveryKeyError::BadChecksum);
        }
        let mut rk = [0u8; RK_LEN];
        rk.copy_from_slice(&data[..RK_LEN]);
        Ok(Self(rk))
    }

    /// `RSK, RPK`: the recovery X-Wing key pair.
    pub fn keypair(&self) -> XWingKeyPair {
        let seed = hkdf32(&self.0, SALT, b"keylet/v1/recovery-kem");
        XWingKeyPair::from_seed(&seed)
    }

    /// `RPK` only (what a device stores and seals to).
    pub fn public_key(&self) -> XWingPublicKey {
        self.keypair().public().clone()
    }

    /// `FSK, FPK`: the recovery FrodoKEM-976-SHAKE key pair (ADR 0013 §4.6, suite 0x02).
    pub fn frodo_keypair(&self) -> FrodoKeyPair {
        let mut seed = Zeroizing::new([0u8; FRODO_SEED_LEN]);
        // Cannot fail: 88 bytes is far below the 255 * 32 limit.
        let _ = Hkdf::<Sha256>::new(Some(SALT), &self.0)
            .expand(b"keylet/v2/recovery-frodo", &mut *seed);
        FrodoKeyPair::from_seed(&seed)
    }

    /// `FPK` only (published in the chain's `kit_set`, sealed to by every member).
    pub fn frodo_public_key(&self) -> FrodoPublicKey {
        self.frodo_keypair().public().clone()
    }

    /// Opens a Recovery seal (kinds 0x12, 0x13, 0x15) of either suite: 0x01 (X-Wing) with RSK,
    /// 0x02 (X-Wing + FrodoKEM) with RSK and FSK. Both come from this key, so the reader needs
    /// nothing else.
    pub fn open(
        &self,
        kind: SealedKind,
        bytes: &[u8],
        ctx_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed_suite(bytes)? == SUITE_XWING_FRODO {
            open_sealed2(kind, &self.keypair(), &self.frodo_keypair(), bytes, ctx_aad)
        } else {
            open_sealed(kind, &self.keypair(), bytes, ctx_aad)
        }
    }

    /// `BRT`: the backup read token.
    pub fn backup_read_token(&self) -> Zeroizing<[u8; 32]> {
        hkdf32(&self.0, SALT, b"keylet/v1/backup-read")
    }
}

/// Seals to the Recovery Kit: suite 0x02 when the Kit's `FPK` is known (ADR 0013 Phase 4: a
/// device never writes a suite-0x01 Recovery seal once it holds FPK), suite 0x01 otherwise
/// (a Kit made before Phase 4, or an old-chain Kit received without FPK).
pub fn seal_to_recovery(
    kind: SealedKind,
    rpk: &XWingPublicKey,
    fpk: Option<&FrodoPublicKey>,
    plaintext: &[u8],
    ctx_aad: &[u8],
) -> Result<Vec<u8>, Error> {
    match fpk {
        Some(f) => crate::seal_to2(kind, rpk, f, plaintext, ctx_aad),
        None => crate::seal_to(kind, rpk, plaintext, ctx_aad),
    }
}

/// `backup_id = SHA-256("keylet/v1/backup-id" ‖ RPK)[0..16]`.
pub fn backup_id(rpk: &XWingPublicKey) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"keylet/v1/backup-id");
    h.update(rpk.as_bytes());
    let d = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    id
}

/// `ctx_aad` of the recovery wrap (sealed kind 0x13) stored in a device's local header:
/// `"keylet/v1/rk-wrap" ‖ vault_id ‖ device_id`.
pub fn aad_rk_wrap(vault_id: &VaultId, device_id: &DeviceId) -> Vec<u8> {
    [b"keylet/v1/rk-wrap".as_slice(), vault_id, device_id].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_value() {
        // CRC-16/CCITT-FALSE catalogue check value.
        assert_eq!(crc16(b"123456789"), 0x29B1);
    }

    #[test]
    fn kit_roundtrip_and_shape() {
        let rk = RecoveryKey::generate().unwrap();
        let text = rk.kit_text();
        assert_eq!(text.len(), 29 + 7);
        let groups: Vec<_> = text.split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups[..7].iter().all(|g| g.len() == 4));
        assert_eq!(groups[7].len(), 1);
        assert_eq!(RecoveryKey::parse(&text).unwrap().expose(), rk.expose());
        assert_eq!(format!("{rk:?}"), "[redacted]");
    }

    #[test]
    fn parse_is_forgiving_and_typed() {
        let rk = RecoveryKey::from_bytes([0x5a; 16]);
        let compact = rk.kit_compact().to_string();
        let spaced: String = compact
            .to_lowercase()
            .chars()
            .flat_map(|c| [c, ' '])
            .collect();
        assert_eq!(RecoveryKey::parse(&spaced).unwrap().expose(), rk.expose());
        let messy = format!(" {} - {} ", compact[..10].to_lowercase(), &compact[10..]);
        assert_eq!(RecoveryKey::parse(&messy).unwrap().expose(), rk.expose());
        // Crockford substitutions: a key containing '0' or '1' reads the same with O/o/I/i/L/l.
        let k0 = RecoveryKey::from_bytes([0u8; 16]);
        let t0 = k0.kit_compact().to_string();
        assert!(t0.contains('0'));
        assert_eq!(
            RecoveryKey::parse(&t0.replace('0', "o")).unwrap().expose(),
            k0.expose()
        );
        assert_eq!(
            RecoveryKey::parse(&compact[..28]).unwrap_err(),
            RecoveryKeyError::Incomplete
        );
        assert_eq!(
            RecoveryKey::parse("").unwrap_err(),
            RecoveryKeyError::Incomplete
        );
        assert_eq!(
            RecoveryKey::parse(&format!("{compact}0")).unwrap_err(),
            RecoveryKeyError::TooLong
        );
        let mut u = compact.clone();
        u.replace_range(3..4, "U");
        assert_eq!(
            RecoveryKey::parse(&u).unwrap_err(),
            RecoveryKeyError::BadCharacter { position: 3 }
        );
        assert_eq!(
            RecoveryKey::parse("AB-U").unwrap_err(),
            RecoveryKeyError::BadCharacter { position: 2 }
        );
        assert_eq!(
            RecoveryKey::parse("ÄÄÄ").unwrap_err(),
            RecoveryKeyError::BadCharacter { position: 0 }
        );
    }

    #[test]
    fn single_wrong_character_is_caught() {
        let compact = RecoveryKey::from_bytes([0xc3; 16])
            .kit_compact()
            .to_string();
        for i in 0..28 {
            let mut b = compact.clone().into_bytes();
            b[i] = if b[i] == b'2' { b'3' } else { b'2' };
            let t = String::from_utf8(b).unwrap();
            assert_eq!(
                RecoveryKey::parse(&t).unwrap_err(),
                RecoveryKeyError::BadChecksum,
                "position {i}"
            );
        }
        // Last symbol: flipping the padding bit is a bad character, flipping data a bad checksum.
        let last = compact.as_bytes()[28];
        let v = symbol_value(last as char).unwrap();
        let mut t = compact.clone();
        t.replace_range(28..29, &(ALPHABET[(v ^ 1) as usize] as char).to_string());
        assert_eq!(
            RecoveryKey::parse(&t).unwrap_err(),
            RecoveryKeyError::BadCharacter { position: 28 }
        );
        t.replace_range(28..29, &(ALPHABET[(v ^ 2) as usize] as char).to_string());
        assert_eq!(
            RecoveryKey::parse(&t).unwrap_err(),
            RecoveryKeyError::BadChecksum
        );
    }

    #[test]
    fn derivations_are_deterministic_and_distinct() {
        let a = RecoveryKey::from_bytes([1; 16]);
        let b = RecoveryKey::from_bytes([2; 16]);
        assert_eq!(a.public_key(), a.public_key());
        assert_ne!(a.public_key(), b.public_key());
        assert_ne!(backup_id(&a.public_key()), backup_id(&b.public_key()));
        assert_ne!(*a.backup_read_token(), *b.backup_read_token());
    }

    #[test]
    fn frodo_keys_come_from_rk_and_open_either_suite() {
        let a = RecoveryKey::from_bytes([1; 16]);
        let b = RecoveryKey::from_bytes([2; 16]);
        assert_eq!(a.frodo_public_key(), a.frodo_public_key());
        assert_ne!(a.frodo_public_key(), b.frodo_public_key());
        assert_eq!(a.frodo_public_key().as_bytes().len(), crate::FRODO_PK_LEN);
        let (rpk, fpk) = (a.public_key(), a.frodo_public_key());
        let one = seal_to_recovery(SealedKind::RecoveryVk, &rpk, None, b"k1", b"x").unwrap();
        let two = seal_to_recovery(SealedKind::RecoveryVk, &rpk, Some(&fpk), b"k2", b"x").unwrap();
        assert_eq!((one[4], two[4]), (0x01, 0x02));
        assert_eq!(
            &**a.open(SealedKind::RecoveryVk, &one, b"x").unwrap(),
            b"k1"
        );
        assert_eq!(
            &**a.open(SealedKind::RecoveryVk, &two, b"x").unwrap(),
            b"k2"
        );
        assert!(b.open(SealedKind::RecoveryVk, &two, b"x").is_err());
        assert!(a.open(SealedKind::RecoveryAdmin, &two, b"x").is_err());
    }
}
