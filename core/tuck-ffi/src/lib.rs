//! The UniFFI boundary that exposes the core to Swift and Kotlin. It is the only place where
//! foreign-function glue is allowed, so unsafe code is denied by default and must be
//! justified locally if ever needed.

#![deny(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-ffi");
    }
}
