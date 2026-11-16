//! A WebAuthn/FIDO2 authenticator: passkey creation, assertion and storage of credential keys
//! inside the vault. Used by the platform credential providers and by the browser extension's
//! passkey shim.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-passkey");
    }
}
