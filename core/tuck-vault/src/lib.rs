//! The vault data model: item types, fields, per-item keys and the Vault Key lifecycle. Items
//! are encrypted with the AAD `vault_id || item_id || schema_version`, and concurrent edits
//! keep history rather than losing data. This crate contains no I/O.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-vault");
    }
}
