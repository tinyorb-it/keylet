//! TOTP and HOTP code generation, `otpauth://` URI parsing and the authenticator features
//! that ship free on every device. Parsers here are fuzzed.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-otp");
    }
}
