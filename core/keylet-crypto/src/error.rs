/// Errors from `keylet-crypto`. Never contain key material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Input shorter than the smallest possible envelope.
    #[error("envelope truncated")]
    Truncated,
    /// The first two bytes are not `"TK"`.
    #[error("bad envelope magic")]
    BadMagic,
    /// Unknown envelope version.
    #[error("unsupported envelope version {0:#04x}")]
    UnsupportedVersion(u8),
    /// Unknown envelope suite.
    #[error("unsupported cipher suite {0:#04x}")]
    UnsupportedSuite(u8),
    /// Unknown envelope kind byte.
    #[error("unknown envelope kind {0:#04x}")]
    UnknownKind(u8),
    /// The envelope has a different kind than the caller expected.
    #[error("unexpected envelope kind")]
    WrongKind,
    /// The envelope is from an epoch the caller has no key for.
    #[error("unexpected epoch {found}, expected {expected}")]
    WrongEpoch {
        /// Epoch the caller holds a key for.
        expected: u32,
        /// Epoch found in the envelope header.
        found: u32,
    },
    /// AEAD authentication failed (wrong key, wrong context, or tampered data).
    #[error("decryption failed")]
    Decrypt,
    /// AEAD encryption failed (input too large).
    #[error("encryption failed")]
    Encrypt,
    /// The master password did not open `wrap_pw`.
    #[error("wrong password")]
    WrongPassword,
    /// KDF parameters are below the class floor or rejected by Argon2.
    #[error("invalid KDF parameters")]
    InvalidKdfParams,
    /// Argon2 failed (for example it could not allocate its memory).
    #[error("key derivation failed")]
    Kdf,
    /// Padding bytes are malformed or not of canonical length.
    #[error("malformed padding")]
    BadPadding,
    /// The OS random number generator failed.
    #[error("random number generator failure")]
    Random,
    /// Unwrapped data had an unexpected shape.
    #[error("malformed plaintext")]
    Malformed,
    /// A public key or key seed is malformed.
    #[error("invalid public key")]
    InvalidKey,
    /// An Ed25519 signature or verifying key did not verify.
    #[error("bad signature")]
    BadSignature,
    /// A signature block names an algorithm this build does not know or cannot verify.
    #[error("unsupported signature algorithm {0:#04x}")]
    UnsupportedAlgorithm(u8),
    /// The verifier policy does not accept this signature's algorithm for this object
    /// (ADR 0013 §4.7 rule 1).
    #[error("signature algorithm refused by policy")]
    PolicyRefused,
    /// A new ML-DSA seed ξ may be created only in a real platform keystore, not in a plain-file
    /// stopgap (ADR 0013 re-check C10).
    #[error("a real device keystore is required")]
    KeystoreRequired,
    /// The device keystore did not return the ML-DSA seed just written to it.
    #[error("the device keystore did not keep the key")]
    KeystoreReadBack,
    /// An invite asks for more Argon2 memory than the cap (ADR 0013 review fix V8: 256 MiB);
    /// refused before any Argon2 runs.
    #[error("invite key-derivation parameters exceed the cap")]
    InviteKdfTooLarge,
}
