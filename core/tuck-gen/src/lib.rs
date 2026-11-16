//! Password and passphrase generation, plus strength estimation (zxcvbn). Randomness comes
//! from the operating system only, and the generator has no network access.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-gen");
    }
}
