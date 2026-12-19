//! Device pairing: a QR code carrying a one-time secret, a PAKE handshake over Bluetooth LE
//! (BLE is only a pipe, never trusted), emoji confirmation, and the 6-word fallback code over
//! the local network. It also handles the extension-to-app first-connection code.
//!
//! The wire protocol is ADR 0003 section 9; this crate is sans-IO (bytes in, bytes out).
//!
//! * [`cpace`]: CPACE-RISTR255-SHA512 (draft-irtf-cfrg-cpace-21).
//! * [`code`]: QR payload, 6-word code, BLE service UUID, LAN instance name.
//! * [`handshake`]: the state machine.

#![forbid(unsafe_code)]

pub mod code;
pub mod cpace;
mod emoji;
pub mod handshake;

pub use emoji::{SAS_EMOJI, SasEmoji};
pub use handshake::{
    HELLO_NONCE_LEN, Handshake, HelloFields, PAIRING_VERSION, PairError, PeerHello, Role, State,
    hello_commit, joiner_record_ctx_aad, sas_indices, t_final, welcome_ctx_aad,
};
