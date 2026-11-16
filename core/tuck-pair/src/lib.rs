//! Device pairing: a QR code carrying a one-time secret, a PAKE handshake over Bluetooth LE
//! (BLE is only a pipe, never trusted), emoji confirmation, and the 6-word fallback code over
//! the local network. It also handles the extension-to-app first-connection code.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tuck-pair");
    }
}
