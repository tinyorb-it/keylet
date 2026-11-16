//! Import and export between Tuck and other password managers and formats (CSV, 1Password,
//! Bitwarden, Chrome, the FIDO CXF format). Every parser is fuzzed, and malformed input must
//! never panic.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-import");
    }
}
