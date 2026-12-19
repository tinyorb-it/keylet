//! Bluetooth LE central-role support for Windows and Linux desktops, built on btleplug. Used
//! by pairing, where the phone advertises and the desktop scans and connects. Platform
//! bindings may need audited unsafe code, so it is denied by default rather than forbidden.

#![deny(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_compiles() {
        assert_eq!(env!("CARGO_PKG_NAME"), "keylet-ble-desktop");
    }
}
