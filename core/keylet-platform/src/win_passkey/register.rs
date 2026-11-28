//! Registering the plugin with Windows (`webauthn.dll`) and serving it for `--plugin-activate`.
//!
//! App startup:
//! 1. `com::set_backend(Arc::new(MyBackend))`.
//! 2. If launched with [`super::PLUGIN_ACTIVATE_ARG`]: [`ComRegistration::register`] (keep it alive),
//!    start the vault/Pocket UI hidden, and run until COM stops asking.
//! 3. Otherwise, when packaged and the user turned the feature on: [`add_authenticator`], then
//!    [`sync_credentials`] after every passkey add or delete.
#![allow(unsafe_code)]

use super::ctap::{CredentialMeta, authenticator_info};
use super::sys::{
    WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS, WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
    WebAuthNPluginAddAuthenticator, WebAuthNPluginAuthenticatorAddCredentials,
    WebAuthNPluginAuthenticatorRemoveAllCredentials, WebAuthNPluginAuthenticatorRemoveCredentials,
    WebAuthNPluginFreeAddAuthenticatorResponse, WebAuthNPluginRemoveAuthenticator,
};
use super::{PLUGIN_CLSID_U128, com};
use crate::{Error, Result};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoInitializeEx, CoRegisterClassObject,
    CoRevokeClassObject, REGCLS_MULTIPLEUSE,
};
use windows::core::{GUID, HSTRING, PCWSTR};

/// The plugin CLSID as a `GUID`.
#[must_use]
pub fn clsid() -> GUID {
    GUID::from_u128(PLUGIN_CLSID_U128)
}

fn plat(what: &str, e: windows::core::Error) -> Error {
    Error::Platform(format!("{what}: {e}"))
}

/// Registers Keylet as a plugin authenticator. Needs package identity (the sparse package).
///
/// `rp_ids` are the relying parties it supports (empty means all).
///
/// # Errors
/// [`Error::Platform`] with the OS error, e.g. when the app has no package identity.
pub fn add_authenticator(name: &str, rp_ids: &[&str]) -> Result<()> {
    let name = HSTRING::from(name);
    let rps: Vec<HSTRING> = rp_ids.iter().map(|r| HSTRING::from(*r)).collect();
    let rp_ptrs: Vec<PCWSTR> = rps.iter().map(|h| PCWSTR(h.as_ptr())).collect();
    let info = authenticator_info();
    let id = clsid();
    let opts = WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
        pwszAuthenticatorName: PCWSTR(name.as_ptr()),
        rclsid: &id,
        pwszPluginRpId: PCWSTR::null(),
        pwszLightThemeLogoSvg: PCWSTR::null(),
        pwszDarkThemeLogoSvg: PCWSTR::null(),
        cbAuthenticatorInfo: info.len() as u32,
        pbAuthenticatorInfo: info.as_ptr(),
        cSupportedRpIds: rp_ptrs.len() as u32,
        ppwszSupportedRpIds: if rp_ptrs.is_empty() {
            std::ptr::null()
        } else {
            rp_ptrs.as_ptr()
        },
    };
    let mut resp = std::ptr::null_mut();
    // SAFETY: `opts` and everything it points at (`name`, `id`, `rps`, `info`) outlive the call; `resp`
    // receives an owned response that we free below.
    unsafe {
        let hr = WebAuthNPluginAddAuthenticator(&opts, &mut resp);
        if !resp.is_null() {
            WebAuthNPluginFreeAddAuthenticatorResponse(resp);
        }
        hr.ok().map_err(|e| plat("add plugin authenticator", e))
    }
}

/// Unregisters the plugin authenticator.
///
/// # Errors
/// [`Error::Platform`] with the OS error.
pub fn remove_authenticator() -> Result<()> {
    let id = clsid();
    // SAFETY: `id` is a valid GUID for the call.
    unsafe { WebAuthNPluginRemoveAuthenticator(&id) }
        .ok()
        .map_err(|e| plat("remove plugin authenticator", e))
}

struct Owned<'a> {
    rp: HSTRING,
    user: HSTRING,
    display: HSTRING,
    meta: &'a CredentialMeta,
}

fn with_details(
    items: &[CredentialMeta],
    f: impl FnOnce(&[WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS]) -> windows::core::HRESULT,
) -> windows::core::HRESULT {
    let owned: Vec<Owned> = items
        .iter()
        .map(|m| Owned {
            rp: HSTRING::from(m.rp_id.as_str()),
            user: HSTRING::from(m.user_name.as_str()),
            display: HSTRING::from(m.user_display_name.as_str()),
            meta: m,
        })
        .collect();
    let details: Vec<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS> = owned
        .iter()
        .map(|o| WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS {
            cbCredentialId: o.meta.credential_id.len() as u32,
            pbCredentialId: o.meta.credential_id.as_ptr(),
            pwszRpId: PCWSTR(o.rp.as_ptr()),
            // Required; the vault keeps no RP name, so the RP id stands in.
            pwszRpName: PCWSTR(o.rp.as_ptr()),
            cbUserId: o.meta.user_id.len() as u32,
            pbUserId: o.meta.user_id.as_ptr(),
            pwszUserName: PCWSTR(o.user.as_ptr()),
            pwszUserDisplayName: PCWSTR(o.display.as_ptr()),
        })
        .collect();
    f(&details)
}

/// Tells Windows about passkeys (rp id, user handle and names, credential id; never a key).
///
/// # Errors
/// [`Error::Platform`] with the OS error.
pub fn add_credentials(items: &[CredentialMeta]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let id = clsid();
    // SAFETY: the details array and the strings it points to live through the closure call.
    with_details(items, |d| unsafe {
        WebAuthNPluginAuthenticatorAddCredentials(&id, d.len() as u32, d.as_ptr())
    })
    .ok()
    .map_err(|e| plat("add credentials", e))
}

/// Removes passkeys Windows was told about.
///
/// # Errors
/// [`Error::Platform`] with the OS error.
pub fn remove_credentials(items: &[CredentialMeta]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let id = clsid();
    // SAFETY: as in `add_credentials`.
    with_details(items, |d| unsafe {
        WebAuthNPluginAuthenticatorRemoveCredentials(&id, d.len() as u32, d.as_ptr())
    })
    .ok()
    .map_err(|e| plat("remove credentials", e))
}

/// Replaces everything Windows knows with `items` (remove all, then add). Call after vault load
/// and after each passkey add or delete.
///
/// # Errors
/// [`Error::Platform`] with the OS error.
pub fn sync_credentials(items: &[CredentialMeta]) -> Result<()> {
    let id = clsid();
    // SAFETY: `id` is a valid GUID for the call.
    unsafe { WebAuthNPluginAuthenticatorRemoveAllCredentials(&id) }
        .ok()
        .map_err(|e| plat("clear credentials", e))?;
    add_credentials(items)
}

/// The live class registration for `--plugin-activate`. Dropping it revokes the class object.
pub struct ComRegistration {
    cookie: u32,
}

impl ComRegistration {
    /// Initializes COM (MTA) and registers the class factory for [`super::PLUGIN_CLSID`]. Call
    /// [`com::set_backend`] first.
    ///
    /// # Errors
    /// [`Error::Platform`] with the OS error.
    pub fn register() -> Result<Self> {
        let id = clsid();
        let factory = com::class_factory();
        // SAFETY: COM calls with a valid CLSID and factory; the cookie is revoked in `Drop`.
        // `CoInitializeEx` may report S_FALSE if COM is already initialised, which is fine.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let cookie =
                CoRegisterClassObject(&id, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE)
                    .map_err(|e| plat("register class object", e))?;
            Ok(Self { cookie })
        }
    }
}

impl Drop for ComRegistration {
    fn drop(&mut self) {
        // SAFETY: the cookie came from `CoRegisterClassObject`.
        let _ = unsafe { CoRevokeClassObject(self.cookie) };
    }
}
