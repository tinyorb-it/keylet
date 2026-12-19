//! SSH keys (ADR 0011 §4, §11): ed25519 generation and OpenSSH import. Everything that touches a
//! private key runs here, in the core; the apps only ever see the public parts.
//!
//! The stored private key is the `openssh-key-v1` PEM with cipher `none` (the vault is the
//! encryption). The public key line and the fingerprint are derived from it, never trusted from
//! an import. RSA and ECDSA keys are parsed and re-encoded, never used for arithmetic.

use ed25519_dalek::SigningKey;
use ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, Kdf, LineEnding, PrivateKey, PublicKey,
    private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData},
    public::Ed25519PublicKey,
};
use zeroize::{Zeroize, Zeroizing};

/// Largest accepted `bcrypt-pbkdf` round count of a passphrase-protected file. `ssh-keygen`'s
/// default is 16; the file carries the number, so an untrusted file could otherwise pin the CPU.
pub const MAX_BCRYPT_ROUNDS: u32 = 1_000;
/// Smallest accepted RSA modulus, in bits.
pub const MIN_RSA_BITS: u32 = 2_048;
/// Largest accepted RSA modulus, in bits.
pub const MAX_RSA_BITS: u32 = 16_384;
/// Cap of the SSH key register (private PEM plus public line), in bytes.
pub const MAX_KEY_BYTES: usize = 16 * 1024;
/// Cap of a key file handed to [`import`], in bytes. The re-encoded result is held to
/// [`MAX_KEY_BYTES`].
const MAX_IMPORT_BYTES: usize = 64 * 1024;
/// Longest comment, in bytes.
const MAX_COMMENT: usize = 256;

/// Why a key was refused. Never carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SshKeyError {
    /// Not an OpenSSH-format private key; convert it with `ssh-keygen -p -f <key>`.
    #[error("not an OpenSSH private key; convert it with ssh-keygen -p")]
    NotOpenSsh,
    /// The key file is passphrase-protected and no passphrase was given.
    #[error("the key is passphrase-protected")]
    PassphraseRequired,
    /// The passphrase does not open the key.
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The key's `bcrypt-pbkdf` rounds are above [`MAX_BCRYPT_ROUNDS`].
    #[error("too many key-derivation rounds; re-encrypt with ssh-keygen -p -a 100")]
    TooManyRounds,
    /// The key type is not ed25519, ECDSA P-256/384/521 or RSA.
    #[error("unsupported key type")]
    UnsupportedAlgorithm,
    /// The RSA modulus is under [`MIN_RSA_BITS`].
    #[error("RSA key under 2048 bits")]
    RsaTooSmall,
    /// The RSA modulus is over [`MAX_RSA_BITS`].
    #[error("RSA key over 16384 bits")]
    RsaTooLarge,
    /// The key is damaged or its parts do not belong together.
    #[error("malformed key")]
    Malformed,
    /// The public key does not belong to the private key.
    #[error("public key does not match the private key")]
    Mismatch,
    /// The key (or what we would store) is over the size cap.
    #[error("key too large")]
    TooLarge,
    /// The system random source failed.
    #[error("random source failed")]
    Random,
}

/// The kind of a key, for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyKind {
    /// ssh-ed25519.
    Ed25519,
    /// ecdsa-sha2-nistp256/384/521, with the curve size in bits.
    Ecdsa(u16),
    /// ssh-rsa, with the modulus size in bits.
    Rsa(u32),
}

impl SshKeyKind {
    /// "ED25519", "ECDSA-P256", "RSA-4096".
    pub fn label(self) -> String {
        match self {
            Self::Ed25519 => "ED25519".into(),
            Self::Ecdsa(b) => format!("ECDSA-P{b}"),
            Self::Rsa(b) => format!("RSA-{b}"),
        }
    }
}

/// What the public half of a key says. Safe to show and copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyInfo {
    /// The kind and size.
    pub kind: SshKeyKind,
    /// The SSH algorithm name ("ssh-ed25519", …).
    pub algorithm: String,
    /// `SHA256:` and the unpadded base64 of the SHA-256 of the public blob, as `ssh-keygen -l`.
    pub fingerprint: String,
    /// The comment (the key's label).
    pub comment: String,
    /// The `authorized_keys` line.
    pub public_key: String,
}

/// A key ready to store: the private PEM (cipher `none`) and the public line derived from it.
pub struct SshKeyMaterial {
    private_pem: Zeroizing<String>,
    public: String,
}

impl SshKeyMaterial {
    /// The private key as an `openssh-key-v1` PEM.
    pub fn private_pem(&self) -> &str {
        &self.private_pem
    }

    /// The `authorized_keys` line.
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// Takes the private PEM out (zeroized when dropped) and the public line.
    pub fn into_parts(self) -> (Zeroizing<String>, String) {
        (self.private_pem, self.public)
    }
}

impl core::fmt::Debug for SshKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SshKeyMaterial { [redacted] }")
    }
}

fn clean_comment(c: &str) -> String {
    c.chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_COMMENT)
        .collect()
}

fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn encode(key: &PrivateKey) -> Result<SshKeyMaterial, SshKeyError> {
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshKeyError::Malformed)?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|_| SshKeyError::Malformed)?;
    if pem.len() + public.len() > MAX_KEY_BYTES {
        return Err(SshKeyError::TooLarge);
    }
    Ok(SshKeyMaterial {
        private_pem: pem,
        public,
    })
}

/// An ed25519 key from a 32-byte seed (RFC 8032 §5.1.5).
pub(crate) fn ed25519_from_seed(
    seed: &[u8; 32],
    comment: &str,
) -> Result<SshKeyMaterial, SshKeyError> {
    let kp = Ed25519Keypair {
        public: Ed25519PublicKey(ed25519_public(seed)),
        private: Ed25519PrivateKey::from_bytes(seed),
    };
    let key = PrivateKey::new(KeypairData::Ed25519(kp), clean_comment(comment))
        .map_err(|_| SshKeyError::Malformed)?;
    encode(&key)
}

/// Generates an ed25519 key from a fresh OS-random seed. `comment` becomes the key's comment; it
/// is published wherever the public key goes, so the caller shows it for editing first.
///
/// # Errors
/// [`SshKeyError::Random`] if the system random source fails.
pub fn generate_ed25519(comment: &str) -> Result<SshKeyMaterial, SshKeyError> {
    let mut seed: [u8; 32] = keylet_crypto::random_bytes().map_err(|_| SshKeyError::Random)?;
    let r = ed25519_from_seed(&seed, comment);
    seed.zeroize();
    r
}

/// Rejects what v1 does not store: the wrong key types and RSA sizes.
fn kind_of(key: &PrivateKey) -> Result<SshKeyKind, SshKeyError> {
    match key.key_data() {
        KeypairData::Ed25519(_) => Ok(SshKeyKind::Ed25519),
        KeypairData::Ecdsa(_) => match key.algorithm() {
            Algorithm::Ecdsa { curve } => Ok(SshKeyKind::Ecdsa(match curve {
                EcdsaCurve::NistP256 => 256,
                EcdsaCurve::NistP384 => 384,
                EcdsaCurve::NistP521 => 521,
            })),
            _ => Err(SshKeyError::UnsupportedAlgorithm),
        },
        KeypairData::Rsa(kp) => {
            let bits = kp.key_size();
            if bits < MIN_RSA_BITS {
                Err(SshKeyError::RsaTooSmall)
            } else if bits > MAX_RSA_BITS {
                Err(SshKeyError::RsaTooLarge)
            } else {
                Ok(SshKeyKind::Rsa(bits))
            }
        }
        _ => Err(SshKeyError::UnsupportedAlgorithm),
    }
}

/// Checks that an unencrypted key's parts belong together: for ed25519, the public key is the one
/// the seed derives. (RSA and ECDSA are never used for arithmetic here; their embedded public
/// part is taken as written.)
fn check_consistency(key: &PrivateKey) -> Result<(), SshKeyError> {
    if let KeypairData::Ed25519(kp) = key.key_data() {
        let mut seed = kp.private.to_bytes();
        let derived = ed25519_public(&seed);
        seed.zeroize();
        if derived != kp.public.0 {
            return Err(SshKeyError::Malformed);
        }
    }
    Ok(())
}

fn parse(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey, SshKeyError> {
    if pem.len() > MAX_IMPORT_BYTES {
        return Err(SshKeyError::TooLarge);
    }
    let key = PrivateKey::from_openssh(pem.trim()).map_err(|_| SshKeyError::NotOpenSsh)?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    let Some(pass) = passphrase.filter(|p| !p.is_empty()) else {
        return Err(SshKeyError::PassphraseRequired);
    };
    match key.kdf() {
        Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS => {
            return Err(SshKeyError::TooManyRounds);
        }
        Kdf::Bcrypt { .. } => {}
        _ => return Err(SshKeyError::Malformed),
    }
    key.decrypt(pass.as_bytes())
        .map_err(|_| SshKeyError::WrongPassphrase)
}

/// Reads an OpenSSH private key (PEM text), decrypting it once with `passphrase` when it is
/// protected; the passphrase is not kept. Accepts ed25519, ECDSA P-256/384/521 and RSA from
/// 2048 to 16 384 bits. `comment` replaces the file's comment when given.
///
/// # Errors
/// See [`SshKeyError`].
pub fn import(
    pem: &str,
    passphrase: Option<&str>,
    comment: Option<&str>,
) -> Result<SshKeyMaterial, SshKeyError> {
    let mut key = parse(pem, passphrase)?;
    kind_of(&key)?;
    check_consistency(&key)?;
    if let Some(c) = comment {
        key.set_comment(clean_comment(c));
    }
    encode(&key)
}

/// The private key of a stored PEM, which must be unencrypted.
fn load_stored(pem: &str) -> Result<PrivateKey, SshKeyError> {
    let key = PrivateKey::from_openssh(pem).map_err(|_| SshKeyError::Malformed)?;
    if key.is_encrypted() {
        return Err(SshKeyError::Malformed);
    }
    Ok(key)
}

/// Checks a stored pair: `private_pem` parses (cipher `none`) and `public` is its public key.
/// An empty `public` is derived. Returns the canonical public line to store.
///
/// # Errors
/// [`SshKeyError::Mismatch`] when `public` is another key, plus the parse errors.
pub fn normalize_pair(private_pem: &str, public: &str) -> Result<String, SshKeyError> {
    if private_pem.len() + public.len() > MAX_KEY_BYTES {
        return Err(SshKeyError::TooLarge);
    }
    let key = load_stored(private_pem)?;
    kind_of(&key)?;
    check_consistency(&key)?;
    let own = key.public_key();
    let derived = own.to_openssh().map_err(|_| SshKeyError::Malformed)?;
    if public.trim().is_empty() {
        return Ok(derived);
    }
    let given = PublicKey::from_openssh(public.trim()).map_err(|_| SshKeyError::Malformed)?;
    if given.key_data() != own.key_data() {
        return Err(SshKeyError::Mismatch);
    }
    given.to_openssh().map_err(|_| SshKeyError::Malformed)
}

/// Re-encodes a stored key with another comment: returns the new private PEM and public line.
///
/// # Errors
/// See [`SshKeyError`].
pub fn with_comment(private_pem: &str, comment: &str) -> Result<SshKeyMaterial, SshKeyError> {
    let mut key = load_stored(private_pem)?;
    key.set_comment(clean_comment(comment));
    encode(&key)
}

/// What the public line says: kind, size, fingerprint, comment. Parses the public line only, so
/// callers that must not hold the private key (summaries, lists) use this.
///
/// # Errors
/// [`SshKeyError::Malformed`] for a line that is not a public key.
pub fn describe(public_line: &str) -> Result<SshKeyInfo, SshKeyError> {
    let key = PublicKey::from_openssh(public_line.trim()).map_err(|_| SshKeyError::Malformed)?;
    let kind = match key.algorithm() {
        Algorithm::Ed25519 => SshKeyKind::Ed25519,
        Algorithm::Ecdsa { curve } => SshKeyKind::Ecdsa(match curve {
            EcdsaCurve::NistP256 => 256,
            EcdsaCurve::NistP384 => 384,
            EcdsaCurve::NistP521 => 521,
        }),
        Algorithm::Rsa { .. } => SshKeyKind::Rsa(
            key.key_data()
                .rsa()
                .map(ssh_key::public::RsaPublicKey::key_size)
                .ok_or(SshKeyError::Malformed)?,
        ),
        _ => return Err(SshKeyError::UnsupportedAlgorithm),
    };
    Ok(SshKeyInfo {
        kind,
        algorithm: key.algorithm().to_string(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        comment: key.comment().to_string(),
        public_key: key.to_openssh().map_err(|_| SshKeyError::Malformed)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 §7.1 test 1.
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PUB: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    #[test]
    fn rfc8032_vector_1_public_key() {
        assert_eq!(ed25519_public(&SEED), PUB);
        let m = ed25519_from_seed(&SEED, "rfc8032").unwrap();
        let info = describe(m.public_key()).unwrap();
        assert_eq!(info.kind, SshKeyKind::Ed25519);
        assert_eq!(info.comment, "rfc8032");
        // The blob inside the line is the algorithm name and the 32 public bytes.
        let parsed = PublicKey::from_openssh(m.public_key()).unwrap();
        assert_eq!(parsed.key_data().ed25519().unwrap().0, PUB);
    }

    #[test]
    fn generated_key_roundtrips_and_normalizes() {
        let m = generate_ed25519("laptop").unwrap();
        assert!(
            m.private_pem()
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        let again = import(m.private_pem(), None, None).unwrap();
        assert_eq!(again.public_key(), m.public_key());
        assert_eq!(normalize_pair(m.private_pem(), "").unwrap(), m.public_key());
        assert_eq!(
            normalize_pair(m.private_pem(), m.public_key()).unwrap(),
            m.public_key()
        );
        let other = generate_ed25519("x").unwrap();
        assert_eq!(
            normalize_pair(m.private_pem(), other.public_key()).unwrap_err(),
            SshKeyError::Mismatch
        );
        let info = describe(m.public_key()).unwrap();
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert_eq!(info.kind.label(), "ED25519");
    }

    #[test]
    fn comment_is_replaced_and_sanitised() {
        let m = generate_ed25519("a\nb").unwrap();
        assert_eq!(describe(m.public_key()).unwrap().comment, "ab");
        let n = with_comment(m.private_pem(), "work laptop").unwrap();
        assert_eq!(describe(n.public_key()).unwrap().comment, "work laptop");
        let i = import(m.private_pem(), None, Some("renamed")).unwrap();
        assert_eq!(describe(i.public_key()).unwrap().comment, "renamed");
    }

    #[test]
    fn rejects_garbage_and_non_openssh() {
        assert_eq!(
            import("hello", None, None).unwrap_err(),
            SshKeyError::NotOpenSsh
        );
        assert_eq!(
            import(
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
                None,
                None
            )
            .unwrap_err(),
            SshKeyError::NotOpenSsh
        );
        assert_eq!(
            import(&"x".repeat(MAX_IMPORT_BYTES + 1), None, None).unwrap_err(),
            SshKeyError::TooLarge
        );
        assert_eq!(describe("nope").unwrap_err(), SshKeyError::Malformed);
    }

    #[test]
    fn passphrase_protected_key_is_decrypted_once_and_rounds_are_capped() {
        let m = generate_ed25519("p").unwrap();
        let key = PrivateKey::from_openssh(m.private_pem()).unwrap();
        // The crate's own encryption (rounds fixed at 16 by `encrypt`).
        let enc = {
            let mut rng = TestRng(1);
            key.encrypt(&mut rng, b"hunter2").unwrap()
        };
        let pem = enc.to_openssh(LineEnding::LF).unwrap();
        assert_eq!(
            import(&pem, None, None).unwrap_err(),
            SshKeyError::PassphraseRequired
        );
        assert_eq!(
            import(&pem, Some("wrong"), None).unwrap_err(),
            SshKeyError::WrongPassphrase
        );
        let ok = import(&pem, Some("hunter2"), None).unwrap();
        assert_eq!(ok.public_key(), m.public_key());
        // The stored form has cipher none.
        assert!(
            !PrivateKey::from_openssh(ok.private_pem())
                .unwrap()
                .is_encrypted()
        );
    }

    #[test]
    fn bcrypt_rounds_above_the_cap_are_refused_before_any_work() {
        use data_encoding::BASE64;
        let m = generate_ed25519("p").unwrap();
        let key = PrivateKey::from_openssh(m.private_pem()).unwrap();
        let kdf = Kdf::Bcrypt {
            salt: vec![7; 16],
            rounds: 2,
        };
        let pem = key
            .encrypt_with(ssh_key::Cipher::Aes256Ctr, kdf, 1, b"pw")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();
        assert!(import(&pem, Some("pw"), None).is_ok());
        // Patch the stored round count (the u32 right after the 16-byte salt) in the file.
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut raw = BASE64.decode(body.as_bytes()).unwrap();
        let at = raw.windows(16).position(|w| w == [7u8; 16]).unwrap() + 16;
        assert_eq!(raw[at..at + 4], 2u32.to_be_bytes());
        let patched = |rounds: u32| {
            let mut r = raw.clone();
            r[at..at + 4].copy_from_slice(&rounds.to_be_bytes());
            let b64 = BASE64.encode(&r);
            let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
            for chunk in b64.as_bytes().chunks(70) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
            out
        };
        let start = std::time::Instant::now();
        for rounds in [MAX_BCRYPT_ROUNDS + 1, 100_000, 1_048_576] {
            // Even the wrong passphrase gets TooManyRounds: nothing was derived.
            assert_eq!(
                import(&patched(rounds), Some("wrong"), None).unwrap_err(),
                SshKeyError::TooManyRounds
            );
        }
        assert!(start.elapsed().as_secs() < 2);
        raw.clear();
    }

    /// A deterministic RNG for the crate's `encrypt` (test only).
    struct TestRng(u64);

    impl ssh_key::rand_core::TryRng for TestRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            Ok(self.0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for b in dst {
                *b = self.try_next_u64()? as u8;
            }
            Ok(())
        }
    }

    impl ssh_key::rand_core::TryCryptoRng for TestRng {}
}
