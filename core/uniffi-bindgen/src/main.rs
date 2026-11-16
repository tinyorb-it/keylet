//! Thin wrapper so `cargo run -p uniffi-bindgen -- generate ...` uses the pinned UniFFI.

fn main() {
    uniffi::uniffi_bindgen_main();
}
