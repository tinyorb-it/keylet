//! Windows and Linux platform glue for the Keylet desktop app (docs/adr/0007-windows-linux-desktop.md).
//!
//! No C dependencies: `cargo check --target x86_64-pc-windows-msvc` and
//! `--target x86_64-unknown-linux-gnu` both work from any host.
//!
//! - [`paths`]: vault folder, native-messaging manifest folder, local socket name.
//! - [`clipboard`]: copy that stays out of clipboard history, and auto-clear by hash compare.
//! - [`session`]: a stream of "lock now" events (screen lock, sleep).
//! - [`nmhost`]: installs the browser native-messaging manifests.
//! - [`devkeys`]: this device's keys for a vault (DPAPI blob, Secret Service item, or a 0600 file).
//! - [`pqkeys`]: this device's post-quantum seeds for a vault (DPAPI blobs, or 0600 files).
//! - [`quick`]: quick unlock (Windows Hello, DPAPI session, Linux keyring) and its blob format.
//! - [`win_passkey`]: the Windows 11 passkey plugin. `win_passkey::ctap` (CTAP2 bridge) builds everywhere;
//!   the COM server and `webauthn.dll` bindings are Windows only.
#![deny(unsafe_code)]

pub mod clipboard;
pub mod devkeys;
pub mod keyring_wipe;
pub mod nmhost;
pub mod paths;
pub mod pqkeys;
pub mod quick;
pub mod session;
pub mod win_passkey;

use std::io;

/// Errors from this crate. Messages never contain secrets.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The method can't be used here (no Hello, no Secret Service, not this OS).
    #[error("not available on this system")]
    Unavailable,
    /// There is no wrap for this vault and method.
    #[error("quick unlock is not set up")]
    NotSet,
    /// The user cancelled the prompt. Nothing was deleted.
    #[error("cancelled")]
    Cancelled,
    /// The wrap is corrupt or its key is gone. It was deleted; ask for the master password.
    #[error("quick unlock is no longer valid")]
    Invalidated,
    /// A vault id that is not 32 lowercase hex characters.
    #[error("invalid vault id")]
    InvalidVaultId,
    /// A key slot that already holds a key; it is never overwritten.
    #[error("the key slot is already in use")]
    Occupied,
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    /// An OS API failed. The text is the OS error, never a secret.
    #[error("platform: {0}")]
    Platform(String),
}

pub type Result<T> = std::result::Result<T, Error>;
