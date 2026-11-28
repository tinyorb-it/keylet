//! What the app tells Windows about its passkey plugin (ADR 0007 section 7). The calls are Windows
//! only (`keylet_platform::win_passkey::register`); everywhere else they report `unsupported`.
//! Behind a trait so the logic around them is testable on any OS.

use crate::error::{ApiError, ApiResult};
use keylet_platform::win_passkey::ctap::CredentialMeta;

/// The name Windows shows in its passkey list.
pub const AUTHENTICATOR_NAME: &str = "Keylet";

pub trait PluginRegistry: Send + Sync {
    /// Registers (`true`) or unregisters Keylet as a passkey provider in Windows.
    fn set_registered(&self, on: bool) -> ApiResult<()>;
    /// Replaces everything Windows knows about the passkeys (rp id, user name, credential id).
    fn sync(&self, items: &[CredentialMeta]) -> ApiResult<()>;
}

/// The real thing: Windows' `webauthn.dll`.
pub struct SystemRegistry;

#[cfg(windows)]
impl PluginRegistry for SystemRegistry {
    fn set_registered(&self, on: bool) -> ApiResult<()> {
        use keylet_platform::win_passkey::{register, sys};
        if on && !sys::plugin_api_available() {
            return Err(ApiError::unsupported(
                "This version of Windows can't use other apps for passkeys. It needs Windows 11 with the 2025 passkey update.",
            ));
        }
        let r = if on {
            register::add_authenticator(AUTHENTICATOR_NAME, &[])
        } else {
            register::remove_authenticator()
        };
        r.map_err(|e| {
            eprintln!("keylet: passkey plugin: {e}");
            ApiError::unsupported(
                "Windows couldn't change this. It needs Keylet installed with its installer, on Windows 11.",
            )
        })
    }

    fn sync(&self, items: &[CredentialMeta]) -> ApiResult<()> {
        if !keylet_platform::win_passkey::sys::plugin_api_available() {
            return Ok(());
        }
        keylet_platform::win_passkey::register::sync_credentials(items).map_err(|e| {
            eprintln!("keylet: passkey list for Windows: {e}");
            ApiError::internal("Windows didn't take the passkey list.")
        })
    }
}

#[cfg(not(windows))]
impl PluginRegistry for SystemRegistry {
    fn set_registered(&self, _on: bool) -> ApiResult<()> {
        Err(ApiError::unsupported(
            "Passkeys in Windows are only for Windows.",
        ))
    }

    fn sync(&self, _items: &[CredentialMeta]) -> ApiResult<()> {
        Ok(())
    }
}
