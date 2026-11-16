//! Cryptographic primitives and key hierarchy for Tuck: Argon2id master-key derivation, HKDF,
//! XChaCha20-Poly1305 envelopes, and the hybrid X25519/ML-KEM HPKE used between devices.
//! Every envelope is versioned for crypto agility, and all secrets are zeroized on drop. No
//! other crate touches raw cryptographic libraries.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-crypto");
    }
}
