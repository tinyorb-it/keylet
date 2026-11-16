//! Encrypted persistence on SQLite (WAL) through rusqlite, plus the search index. Every value
//! is encrypted except opaque IDs and clocks, so domains, titles and usernames are never
//! readable on disk.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-store");
    }
}
