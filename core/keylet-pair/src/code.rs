//! Pairing codes (CRYPTO 8.2, 8.3, 8.7): the QR payload, the 6-word fallback code, the BLE service
//! UUID and the LAN fallback instance name.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// QR text prefix.
pub const QR_PREFIX: &str = "KEYLET1:";
/// Length of the one-time secret in the QR.
pub const SECRET_LEN: usize = 16;
/// Number of words in the fallback code.
pub const CODE_WORDS: usize = 6;

/// Flag bit 0: the displayer is the sponsor.
pub const FLAG_DISPLAYER_SPONSOR: u8 = 0b01;
/// Flag bit 1: the displayer accepts the LAN fallback.
pub const FLAG_LAN_FALLBACK: u8 = 0b10;
/// Flag bit 2: the displayer speaks pairing protocol v2 (ADR 0013 section 4.1). Always set by this
/// version. It only saves a round trip: a QR without it is refused up front, and having it relaxes
/// nothing (the version is enforced again inside the authenticated Hello).
pub const FLAG_PAIRING_V2: u8 = 0b100;
const KNOWN_FLAGS: u8 = FLAG_DISPLAYER_SPONSOR | FLAG_LAN_FALLBACK | FLAG_PAIRING_V2;

/// Why a code failed to parse. Carries no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Missing `KEYLET1:` prefix.
    #[error("bad QR prefix")]
    BadPrefix,
    /// A character outside the RFC 4648 Base32 alphabet (uppercase).
    #[error("bad QR character")]
    BadChar,
    /// Wrong length, or non-zero trailing padding bits.
    #[error("bad QR length")]
    BadLength,
    /// CRC-16 mismatch.
    #[error("bad QR checksum")]
    BadChecksum,
    /// A flag bit this version does not know.
    #[error("unknown QR flags")]
    UnknownFlags,
    /// A word that is not on the EFF short list.
    #[error("unknown word")]
    UnknownWord,
    /// Not exactly six words.
    #[error("wrong number of words")]
    WrongWordCount,
    /// The OS random number generator failed.
    #[error("random number generator failure")]
    Random,
    /// The QR comes from a device that speaks an older pairing protocol (no v2 flag).
    #[error("Update Keylet on the other device first.")]
    PeerOutdated,
}

/// CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no xorout).
fn crc16(data: &[u8]) -> u16 {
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

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes unpadded Base32 into exactly `n` bytes; trailing bits must be zero.
fn b32_decode(s: &str, n: usize) -> Result<Zeroizing<Vec<u8>>, CodeError> {
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c).ok_or(CodeError::BadChar)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if out.len() != n || acc != 0 {
        return Err(CodeError::BadLength);
    }
    Ok(out)
}

/// The one-time secret from a QR code plus its flags.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct QrPayload {
    /// 16 random bytes: the CPace `PRS` and the source of the BLE UUID.
    pub secret: [u8; SECRET_LEN],
    /// Flag bits ([`FLAG_DISPLAYER_SPONSOR`], [`FLAG_LAN_FALLBACK`], [`FLAG_PAIRING_V2`]).
    pub flags: u8,
}

impl core::fmt::Debug for QrPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "QrPayload {{ flags: {:#04b}, secret: [redacted] }}",
            self.flags
        )
    }
}

impl QrPayload {
    /// A fresh random secret.
    pub fn generate(displayer_is_sponsor: bool, lan_fallback: bool) -> Result<Self, CodeError> {
        let secret = keylet_crypto::random_bytes::<SECRET_LEN>().map_err(|_| CodeError::Random)?;
        Ok(Self::new(secret, displayer_is_sponsor, lan_fallback))
    }

    /// A payload from a given secret.
    pub fn new(secret: [u8; SECRET_LEN], displayer_is_sponsor: bool, lan_fallback: bool) -> Self {
        let mut flags = FLAG_PAIRING_V2;
        if displayer_is_sponsor {
            flags |= FLAG_DISPLAYER_SPONSOR;
        }
        if lan_fallback {
            flags |= FLAG_LAN_FALLBACK;
        }
        Self { secret, flags }
    }

    /// Whether the displayer is the sponsor.
    pub fn displayer_is_sponsor(&self) -> bool {
        self.flags & FLAG_DISPLAYER_SPONSOR != 0
    }

    /// Whether the displayer accepts the LAN fallback.
    pub fn lan_fallback(&self) -> bool {
        self.flags & FLAG_LAN_FALLBACK != 0
    }

    /// `"KEYLET1:" ‖ Base32(secret ‖ flags ‖ crc16)`. The result contains the secret.
    pub fn encode(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new(Vec::with_capacity(SECRET_LEN + 3));
        data.extend_from_slice(&self.secret);
        data.push(self.flags);
        let crc = crc16(&data);
        data.extend_from_slice(&crc.to_be_bytes());
        let mut s = Zeroizing::new(String::from(QR_PREFIX));
        s.push_str(&b32_encode(&data));
        s
    }

    /// Parses a QR text; rejects bad prefix, character, length, CRC and unknown flag bits, and a
    /// QR without the pairing-v2 flag ([`CodeError::PeerOutdated`]).
    pub fn decode(text: &str) -> Result<Self, CodeError> {
        let body = text.strip_prefix(QR_PREFIX).ok_or(CodeError::BadPrefix)?;
        let data = b32_decode(body, SECRET_LEN + 3)?;
        let crc = u16::from_be_bytes([data[SECRET_LEN + 1], data[SECRET_LEN + 2]]);
        if crc16(&data[..SECRET_LEN + 1]) != crc {
            return Err(CodeError::BadChecksum);
        }
        let flags = data[SECRET_LEN];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(CodeError::UnknownFlags);
        }
        if flags & FLAG_PAIRING_V2 == 0 {
            return Err(CodeError::PeerOutdated);
        }
        let mut secret = [0u8; SECRET_LEN];
        secret.copy_from_slice(&data[..SECRET_LEN]);
        Ok(Self { secret, flags })
    }
}

/// A 6-word fallback code, stored in normalized form (single spaces, lowercase).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WordCode(String);

impl core::fmt::Debug for WordCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WordCode([redacted])")
    }
}

impl WordCode {
    /// Six uniformly random words from the EFF short list (OS randomness, rejection sampling).
    pub fn generate() -> Result<Self, CodeError> {
        let words = keylet_gen::eff_short_1_words();
        let n = words.len() as u32;
        let limit = u32::MAX - (u32::MAX % n);
        let mut picked = Vec::with_capacity(CODE_WORDS);
        while picked.len() < CODE_WORDS {
            let r = u32::from_le_bytes(
                keylet_crypto::random_bytes::<4>().map_err(|_| CodeError::Random)?,
            );
            if r < limit {
                picked.push(words[(r % n) as usize]);
            }
        }
        Ok(Self(picked.join(" ")))
    }

    /// Normalizes user input (trim, lowercase, collapse whitespace) and validates every word.
    pub fn parse(input: &str) -> Result<Self, CodeError> {
        let words = keylet_gen::eff_short_1_words();
        let lowered = Zeroizing::new(input.to_lowercase());
        let parts: Vec<&str> = lowered.split_whitespace().collect();
        if parts.len() != CODE_WORDS {
            return Err(CodeError::WrongWordCount);
        }
        if parts.iter().any(|p| !words.contains(p)) {
            return Err(CodeError::UnknownWord);
        }
        Ok(Self(parts.join(" ")))
    }

    /// The normalized text to show the user.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The CPace `PRS`: UTF-8 of the normalized words.
    pub fn prs(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The first word, the only part that feeds the LAN instance name.
    pub fn first_word(&self) -> &str {
        self.0.split(' ').next().unwrap_or_default()
    }
}

/// `UUIDv8(HKDF-SHA256(ikm = secret, salt = "keylet/v1/ble", info = "svc", 16))`, as the
/// lowercase 8-4-4-4-12 string. Version nibble 8, RFC 9562 variant bits `10`.
pub fn svc_uuid(secret: &[u8; SECRET_LEN]) -> String {
    let mut b = Zeroizing::new([0u8; 16]);
    let _ = Hkdf::<Sha256>::new(Some(b"keylet/v1/ble"), secret).expand(b"svc", &mut *b);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// mDNS instance name for the LAN fallback: hex of `HKDF-SHA256(ikm = first word, salt = none,
/// info = "keylet/v1/pair/lan", 8)`. Only the first word, on purpose (ADR 0003 section 9).
pub fn lan_instance_name(code: &WordCode) -> String {
    let mut out = [0u8; 8];
    let _ = Hkdf::<Sha256>::new(None, code.first_word().as_bytes())
        .expand(b"keylet/v1/pair/lan", &mut out);
    out.iter().map(|x| format!("{x:02x}")).collect()
}

/// LAN name for a scanned QR: hex of `HKDF-SHA256(ikm = secret, salt = none,
/// info = "keylet/v1/pair/lan-qr", 8)`. The secret has 128 bits, so the name leaks nothing usable.
pub fn lan_instance_name_qr(secret: &[u8; SECRET_LEN]) -> String {
    let mut out = [0u8; 8];
    let _ = Hkdf::<Sha256>::new(None, secret).expand(b"keylet/v1/pair/lan-qr", &mut out);
    out.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(b32_encode(b"f"), "MY");
        assert_eq!(b32_encode(b"fo"), "MZXQ");
        assert_eq!(b32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(&b32_decode("MZXW6YTBOI", 6).unwrap()[..], b"foobar");
    }

    #[test]
    fn qr_round_trip_and_shape() {
        for (s, l) in [(false, false), (true, false), (false, true), (true, true)] {
            let p = QrPayload::generate(s, l).unwrap();
            let text = p.encode();
            assert!(text.starts_with("KEYLET1:"));
            assert_eq!(text.len(), QR_PREFIX.len() + 31);
            assert!(
                text[QR_PREFIX.len()..]
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
            );
            let q = QrPayload::decode(&text).unwrap();
            assert_eq!(q, p);
            assert_eq!((q.displayer_is_sponsor(), q.lan_fallback()), (s, l));
        }
    }

    #[test]
    fn qr_rejects_bad_input() {
        let p = QrPayload::new([7; 16], true, false);
        let t = p.encode().to_string();
        assert_eq!(QrPayload::decode(&t[1..]), Err(CodeError::BadPrefix));
        assert_eq!(
            QrPayload::decode(&t.replace("KEYLET1:", "KEYLET2:")),
            Err(CodeError::BadPrefix)
        );
        let mut lower = t.clone();
        let pos = 6 + t[6..].find(|c: char| c.is_ascii_uppercase()).unwrap();
        lower.replace_range(pos..=pos, &t[pos..=pos].to_lowercase());
        assert_eq!(QrPayload::decode(&lower), Err(CodeError::BadChar));
        assert_eq!(
            QrPayload::decode(&format!("{t}A")),
            Err(CodeError::BadLength)
        );
        assert_eq!(
            QrPayload::decode(&t[..t.len() - 1]),
            Err(CodeError::BadLength)
        );
        // Flip a secret character: CRC must catch it.
        let mut bytes = t.clone().into_bytes();
        bytes[8] = if bytes[8] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            QrPayload::decode(&String::from_utf8(bytes).unwrap()),
            Err(CodeError::BadChecksum)
        );
        // Unknown flag bit with a valid CRC.
        let qr = |flags: u8| {
            let mut data = vec![7u8; 16];
            data.push(flags);
            let crc = crc16(&data);
            data.extend_from_slice(&crc.to_be_bytes());
            format!("KEYLET1:{}", b32_encode(&data))
        };
        assert_eq!(QrPayload::decode(&qr(0b1100)), Err(CodeError::UnknownFlags));
        // A v1 displayer's QR (no bit 2), whatever its other flags: refused up front.
        for f in 0..4 {
            assert_eq!(QrPayload::decode(&qr(f)), Err(CodeError::PeerOutdated));
            assert_eq!(
                CodeError::PeerOutdated.to_string(),
                "Update Keylet on the other device first."
            );
        }
        // With bit 2 it parses; the bit is set on every QR this version makes.
        assert!(QrPayload::decode(&qr(0b111)).is_ok());
        assert_ne!(p.flags & FLAG_PAIRING_V2, 0);
        // Non-zero trailing padding bits (last char changed to one with low bits set).
        let ok = p.encode().to_string();
        let last = ok.chars().last().unwrap();
        let idx = B32.iter().position(|&c| c as char == last).unwrap();
        let alt = B32[idx ^ 1] as char;
        let mut t2 = ok.clone();
        t2.pop();
        t2.push(alt);
        assert!(QrPayload::decode(&t2).is_err());
    }

    #[test]
    fn word_code_generate_and_normalize() {
        let c = WordCode::generate().unwrap();
        assert_eq!(c.as_str().split(' ').count(), 6);
        let words = keylet_gen::eff_short_1_words();
        assert!(c.as_str().split(' ').all(|w| words.contains(&w)));
        let messy = format!(
            "  {}\t\n{}  ",
            c.as_str().to_uppercase().replace(' ', "   "),
            ""
        );
        assert_eq!(WordCode::parse(&messy).unwrap(), c);
        assert_eq!(
            WordCode::parse(c.as_str()).unwrap().prs(),
            c.as_str().as_bytes()
        );
        assert_ne!(WordCode::generate().unwrap(), c);
    }

    #[test]
    fn word_code_rejects_bad_input() {
        let w = keylet_gen::eff_short_1_words();
        let five = w[..5].join(" ");
        assert_eq!(WordCode::parse(&five), Err(CodeError::WrongWordCount));
        let seven = w[..7].join(" ");
        assert_eq!(WordCode::parse(&seven), Err(CodeError::WrongWordCount));
        assert_eq!(WordCode::parse(""), Err(CodeError::WrongWordCount));
        let bad = format!("{} zzzzzz", w[..5].join(" "));
        assert_eq!(WordCode::parse(&bad), Err(CodeError::UnknownWord));
    }

    #[test]
    fn uuid_is_v8_variant_and_stable() {
        let u = svc_uuid(&[1; 16]);
        assert_eq!(u, svc_uuid(&[1; 16]));
        assert_ne!(u, svc_uuid(&[2; 16]));
        let b: Vec<&str> = u.split('-').collect();
        assert_eq!(
            b.iter().map(|x| x.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(b[2].starts_with('8'));
        assert!(matches!(b[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'));
    }

    #[test]
    fn lan_name_depends_only_on_first_word() {
        let w = keylet_gen::eff_short_1_words();
        let a = WordCode::parse(&w[..6].join(" ")).unwrap();
        let mut v: Vec<&str> = w[..6].to_vec();
        v[5] = w[10];
        v[3] = w[11];
        let b = WordCode::parse(&v.join(" ")).unwrap();
        let mut v2: Vec<&str> = w[..6].to_vec();
        v2[0] = w[20];
        let c = WordCode::parse(&v2.join(" ")).unwrap();
        let n = lan_instance_name(&a);
        assert_eq!(n.len(), 16);
        assert_eq!(n, lan_instance_name(&b));
        assert_ne!(n, lan_instance_name(&c));
    }

    #[test]
    fn qr_lan_name_depends_on_the_whole_secret() {
        let a = [7u8; SECRET_LEN];
        let mut b = a;
        b[SECRET_LEN - 1] ^= 1;
        let n = lan_instance_name_qr(&a);
        assert_eq!(n.len(), 16);
        assert_eq!(n, lan_instance_name_qr(&a));
        assert_ne!(n, lan_instance_name_qr(&b));
        // Not the same derivation as the words' name.
        let mut words = [0u8; 8];
        Hkdf::<Sha256>::new(None, &a)
            .expand(b"keylet/v1/pair/lan", &mut words)
            .unwrap();
        assert_ne!(n, words.map(|x| format!("{x:02x}")).concat());
    }
}
