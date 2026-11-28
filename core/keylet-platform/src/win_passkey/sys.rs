//! Hand-declared bindings for the Windows 11 plugin authenticator API (`webauthn.dll`,
//! `webauthnplugin.h`, Windows SDK 10.0.26100+). `windows` 0.62.2 and `windows-sys` 0.61.2 do not
//! contain `WebAuthNPlugin*` or `IPluginAuthenticator`, so they are declared here.
//!
//! These were written from memory of the header. Everything not yet checked against the real
//! header is marked `// UNVERIFIED:`; the Windows testing round must check each one (struct field
//! order and sizes first, because a mismatch is memory corruption, not a compile error).
#![allow(
    unsafe_code,
    non_snake_case,
    non_camel_case_types,
    clippy::upper_case_acronyms
)]

use std::ffi::c_void;
use windows::Win32::Foundation::HWND;
use windows::core::{GUID, HRESULT, IUnknown, IUnknown_Vtbl, PCWSTR, interface};

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS`.
// UNVERIFIED: field order, and that `pwszLightThemeLogoSvg` / `pwszDarkThemeLogoSvg` are base64 SVG strings.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
    pub pwszAuthenticatorName: PCWSTR,
    pub rclsid: GUID,
    pub pwszPluginRpId: PCWSTR,
    pub pwszLightThemeLogo: PCWSTR,
    pub pwszDarkThemeLogo: PCWSTR,
    pub cbAuthenticatorInfo: u32,
    pub pbAuthenticatorInfo: *const u8,
    pub cSupportedRpIds: u32,
    pub ppwszSupportedRpIds: *const PCWSTR,
}

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE`. Free with
/// [`WebAuthNPluginFreeAddAuthenticatorResponse`].
// UNVERIFIED: field order.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE {
    pub cbOpSignPubKey: u32,
    pub pbOpSignPubKey: *mut u8,
}

/// `WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS`.
// UNVERIFIED: field order, and which of the user fields Windows requires to be non-empty.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS {
    pub cbCredentialId: u32,
    pub pbCredentialId: *const u8,
    pub pwszRpId: PCWSTR,
    pub pwszRpName: PCWSTR,
    pub cbUserId: u32,
    pub pbUserId: *const u8,
    pub pwszUserName: PCWSTR,
    pub pwszUserDisplayName: PCWSTR,
}

/// `WEBAUTHN_PLUGIN_OPERATION_REQUEST` (passed to `MakeCredential` / `GetAssertion`).
// UNVERIFIED: field order; that `pbEncodedRequest` is the CTAP2 CBOR (with or without a command byte).
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_OPERATION_REQUEST {
    pub hWnd: HWND,
    pub transactionId: GUID,
    pub cbRequestSignature: u32,
    pub pbRequestSignature: *const u8,
    pub cbEncodedRequest: u32,
    pub pbEncodedRequest: *const u8,
}

/// `WEBAUTHN_PLUGIN_OPERATION_RESPONSE`. The plugin allocates `pbEncodedResponse`.
// UNVERIFIED: field order; that the buffer must come from `CoTaskMemAlloc`; that the CTAP2 response
// CBOR (int keys, as `ctap` encodes it) is what Windows expects rather than a WebAuthn attestation object.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_OPERATION_RESPONSE {
    pub cbEncodedResponse: u32,
    pub pbEncodedResponse: *mut u8,
}

/// `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST`.
// UNVERIFIED: field order.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST {
    pub transactionId: GUID,
    pub cbRequestSignature: u32,
    pub pbRequestSignature: *const u8,
}

/// `PLUGIN_LOCK_STATUS`.
// UNVERIFIED: numeric values.
pub const PLUGIN_LOCKED: i32 = 0;
pub const PLUGIN_UNLOCKED: i32 = 1;

/// `AUTHENTICATOR_STATE`, from `WebAuthNPluginGetAuthenticatorState`.
// UNVERIFIED: numeric values.
pub const AUTHENTICATOR_STATE_DISABLED: i32 = 0;
pub const AUTHENTICATOR_STATE_ENABLED: i32 = 1;

/// The COM interface Windows calls. IID `d26bcf6f-b54c-43ff-9f06-d5bf148625f7`.
// UNVERIFIED: the IID and the method order (MakeCredential, GetAssertion, CancelOperation, GetLockStatus).
#[interface("d26bcf6f-b54c-43ff-9f06-d5bf148625f7")]
pub unsafe trait IPluginAuthenticator: IUnknown {
    pub unsafe fn MakeCredential(
        &self,
        request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT;
    pub unsafe fn GetAssertion(
        &self,
        request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT;
    pub unsafe fn CancelOperation(
        &self,
        request: *const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST,
    ) -> HRESULT;
    pub unsafe fn GetLockStatus(&self, status: *mut i32) -> HRESULT;
}

#[link(name = "webauthn")]
unsafe extern "system" {
    // UNVERIFIED: every signature below (names are from the SDK docs; parameter lists from memory).
    pub fn WebAuthNPluginAddAuthenticator(
        options: *const WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
        response: *mut *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
    ) -> HRESULT;
    pub fn WebAuthNPluginFreeAddAuthenticatorResponse(
        response: *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
    );
    pub fn WebAuthNPluginRemoveAuthenticator(rclsid: *const GUID) -> HRESULT;
    pub fn WebAuthNPluginGetAuthenticatorState(rclsid: *const GUID, state: *mut i32) -> HRESULT;
    pub fn WebAuthNPluginAuthenticatorAddCredentials(
        rclsid: *const GUID,
        count: u32,
        details: *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
    ) -> HRESULT;
    pub fn WebAuthNPluginAuthenticatorRemoveCredentials(
        rclsid: *const GUID,
        count: u32,
        details: *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
    ) -> HRESULT;
    pub fn WebAuthNPluginAuthenticatorRemoveAllCredentials(rclsid: *const GUID) -> HRESULT;
}

/// Keeps `c_void` used for the raw vtable pointer in `CreateInstance`.
pub type RawPtr = *mut c_void;
