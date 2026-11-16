//! The sync engine: an encrypted, signed op-log with field-level last-writer-wins on hybrid
//! logical clocks. It exchanges version vectors, applies missing operations and compacts into
//! snapshots. Transports (iroh for direct paths, Tuck Sync as a drop box) sit behind a common
//! interface.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-sync");
    }
}
