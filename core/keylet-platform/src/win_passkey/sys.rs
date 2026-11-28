//! Hand-declared bindings for the Windows 11 plugin authenticator API (`webauthn.dll`).
//! `windows` 0.62.2 and `windows-sys` 0.61.2 do not contain `WebAuthNPlugin*` or
//! `IPluginAuthenticator`, so they are declared here.
//!
//! Checked against Windows SDK 10.0.26100.0: `um/webauthnplugin.h` (functions, the add-authenticator
//! and credential structs) and `um/pluginauthenticator.idl` (the operation structs and the
//! `IPluginAuthenticator` interface). The x64 layouts are pinned by the `const` asserts at the
//! bottom, computed from the header by hand.
//!
//! The SDK's `webauthn.lib` exports none of the plugin functions, and `webauthn.dll` has them only
//! on Windows 11 builds with the plugin API. So they are resolved at run time with
//! `GetProcAddress`; a static import would stop `keylet.exe` from starting on older Windows.
//! Each wrapper returns `HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND)` when the function is missing.
#![allow(
    unsafe_code,
    non_snake_case,
    non_camel_case_types,
    clippy::upper_case_acronyms
)]

use std::sync::OnceLock;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{GUID, HRESULT, IUnknown, IUnknown_Vtbl, PCSTR, PCWSTR, interface, w};

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS`. In C, `REFCLSID` is `const CLSID*`: the CLSID is
/// a pointer here, not an inline GUID.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS {
    pub pwszAuthenticatorName: PCWSTR,
    pub rclsid: *const GUID,
    /// Needed only for nested WebAuthn calls from the plugin; null.
    pub pwszPluginRpId: PCWSTR,
    /// Base64-encoded SVG 1.1 (optional).
    pub pwszLightThemeLogoSvg: PCWSTR,
    /// Base64-encoded SVG 1.1 (optional).
    pub pwszDarkThemeLogoSvg: PCWSTR,
    /// CTAP CBOR `authenticatorGetInfo`.
    pub cbAuthenticatorInfo: u32,
    pub pbAuthenticatorInfo: *const u8,
    /// 0 / null means every RP.
    pub cSupportedRpIds: u32,
    pub ppwszSupportedRpIds: *const PCWSTR,
}

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE`. Free with
/// [`WebAuthNPluginFreeAddAuthenticatorResponse`].
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE {
    /// Verifies `pbRequestSignature` in each operation request.
    pub cbOpSignPubKey: u32,
    pub pbOpSignPubKey: *mut u8,
}

/// `WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS`. The header marks the credential id, RP id, RP name and
/// user id as required; the user name and display name are optional.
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

/// `WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR`: the only request type the IDL defines.
pub const WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR: i32 = 1;

/// `WEBAUTHN_PLUGIN_OPERATION_REQUEST` (passed to `MakeCredential` / `GetAssertion`).
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_OPERATION_REQUEST {
    pub hWnd: HWND,
    pub transactionId: GUID,
    /// Signed with the key from `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE::pbOpSignPubKey`.
    pub cbRequestSignature: u32,
    pub pbRequestSignature: *const u8,
    /// `WEBAUTHN_PLUGIN_REQUEST_TYPE` (a C enum, 4 bytes).
    pub requestType: i32,
    pub cbEncodedRequest: u32,
    pub pbEncodedRequest: *const u8,
}

/// `WEBAUTHN_PLUGIN_OPERATION_RESPONSE`. Caller-allocated; the plugin fills it and allocates
/// `pbEncodedResponse` with `CoTaskMemAlloc` (COM `[out]` buffers are freed with `CoTaskMemFree`).
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_OPERATION_RESPONSE {
    pub cbEncodedResponse: u32,
    pub pbEncodedResponse: *mut u8,
}

/// `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST`.
#[repr(C)]
pub struct WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST {
    pub transactionId: GUID,
    pub cbRequestSignature: u32,
    pub pbRequestSignature: *const u8,
}

/// `PLUGIN_LOCK_STATUS`.
pub const PLUGIN_LOCKED: i32 = 0;
pub const PLUGIN_UNLOCKED: i32 = 1;

/// `AUTHENTICATOR_STATE`, from `WebAuthNPluginGetAuthenticatorState`.
pub const AUTHENTICATOR_STATE_DISABLED: i32 = 0;
pub const AUTHENTICATOR_STATE_ENABLED: i32 = 1;

/// The COM interface Windows calls (`pluginauthenticator.idl`, version 1.0).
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

type AddAuthenticatorFn = unsafe extern "system" fn(
    *const WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
    *mut *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
) -> HRESULT;
type FreeAddResponseFn = unsafe extern "system" fn(*mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE);
type ClsidFn = unsafe extern "system" fn(*const GUID) -> HRESULT;
type GetStateFn = unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT;
type CredentialsFn = unsafe extern "system" fn(
    *const GUID,
    u32,
    *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
) -> HRESULT;

struct Api {
    add: AddAuthenticatorFn,
    free_add: FreeAddResponseFn,
    remove: ClsidFn,
    get_state: GetStateFn,
    add_credentials: CredentialsFn,
    remove_credentials: CredentialsFn,
    remove_all_credentials: ClsidFn,
}

/// `HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND)`: this Windows has no plugin API.
pub const HR_PROC_NOT_FOUND: HRESULT = HRESULT(0x8007_007F_u32 as i32);

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        // SAFETY: loads a system DLL from System32 only (no search-path hijack); the module is
        // never freed, so the function pointers stay valid for the life of the process. Each
        // pointer is cast to the signature declared in `webauthnplugin.h`.
        unsafe {
            let m = LoadLibraryExW(w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
            macro_rules! sym {
                ($name:literal, $ty:ty) => {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(
                        GetProcAddress(m, PCSTR(concat!($name, "\0").as_ptr()))?,
                    )
                };
            }
            Some(Api {
                add: sym!("WebAuthNPluginAddAuthenticator", AddAuthenticatorFn),
                free_add: sym!(
                    "WebAuthNPluginFreeAddAuthenticatorResponse",
                    FreeAddResponseFn
                ),
                remove: sym!("WebAuthNPluginRemoveAuthenticator", ClsidFn),
                get_state: sym!("WebAuthNPluginGetAuthenticatorState", GetStateFn),
                add_credentials: sym!("WebAuthNPluginAuthenticatorAddCredentials", CredentialsFn),
                remove_credentials: sym!(
                    "WebAuthNPluginAuthenticatorRemoveCredentials",
                    CredentialsFn
                ),
                remove_all_credentials: sym!(
                    "WebAuthNPluginAuthenticatorRemoveAllCredentials",
                    ClsidFn
                ),
            })
        }
    })
    .as_ref()
}

/// Whether this Windows has the plugin authenticator API (Windows 11 with the 2025 passkey
/// update or later).
#[must_use]
pub fn plugin_api_available() -> bool {
    api().is_some()
}

/// # Safety
/// `options` and everything it points to must be valid; `response` receives a buffer to free with
/// [`WebAuthNPluginFreeAddAuthenticatorResponse`].
pub unsafe fn WebAuthNPluginAddAuthenticator(
    options: *const WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
    response: *mut *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe { (a.add)(options, response) })
}

/// # Safety
/// `response` must come from [`WebAuthNPluginAddAuthenticator`] (or be null).
pub unsafe fn WebAuthNPluginFreeAddAuthenticatorResponse(
    response: *mut WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE,
) {
    if let Some(a) = api() {
        // SAFETY: forwarded under the caller's contract.
        unsafe { (a.free_add)(response) }
    }
}

/// # Safety
/// `rclsid` must point to a valid GUID.
pub unsafe fn WebAuthNPluginRemoveAuthenticator(rclsid: *const GUID) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe { (a.remove)(rclsid) })
}

/// # Safety
/// `rclsid` must point to a valid GUID and `state` to writable memory.
pub unsafe fn WebAuthNPluginGetAuthenticatorState(rclsid: *const GUID, state: *mut i32) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe {
        (a.get_state)(rclsid, state)
    })
}

/// # Safety
/// `rclsid` must point to a valid GUID and `details` to `count` valid entries.
pub unsafe fn WebAuthNPluginAuthenticatorAddCredentials(
    rclsid: *const GUID,
    count: u32,
    details: *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe {
        (a.add_credentials)(rclsid, count, details)
    })
}

/// # Safety
/// As [`WebAuthNPluginAuthenticatorAddCredentials`].
pub unsafe fn WebAuthNPluginAuthenticatorRemoveCredentials(
    rclsid: *const GUID,
    count: u32,
    details: *const WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS,
) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe {
        (a.remove_credentials)(rclsid, count, details)
    })
}

/// # Safety
/// `rclsid` must point to a valid GUID.
pub unsafe fn WebAuthNPluginAuthenticatorRemoveAllCredentials(rclsid: *const GUID) -> HRESULT {
    // SAFETY: forwarded under the caller's contract.
    api().map_or(HR_PROC_NOT_FOUND, |a| unsafe {
        (a.remove_all_credentials)(rclsid)
    })
}

// x64 layouts from the SDK header (pointers 8, DWORD/enum 4, GUID 16 with 4-byte alignment).
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{offset_of, size_of};
    type Opts = WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS;
    assert!(offset_of!(Opts, rclsid) == 8);
    assert!(offset_of!(Opts, cbAuthenticatorInfo) == 40);
    assert!(offset_of!(Opts, pbAuthenticatorInfo) == 48);
    assert!(offset_of!(Opts, cSupportedRpIds) == 56);
    assert!(offset_of!(Opts, ppwszSupportedRpIds) == 64);
    assert!(size_of::<Opts>() == 72);

    type Cred = WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS;
    assert!(offset_of!(Cred, pbCredentialId) == 8);
    assert!(offset_of!(Cred, cbUserId) == 32);
    assert!(offset_of!(Cred, pbUserId) == 40);
    assert!(size_of::<Cred>() == 64);

    type Req = WEBAUTHN_PLUGIN_OPERATION_REQUEST;
    assert!(offset_of!(Req, transactionId) == 8);
    assert!(offset_of!(Req, cbRequestSignature) == 24);
    assert!(offset_of!(Req, pbRequestSignature) == 32);
    assert!(offset_of!(Req, requestType) == 40);
    assert!(offset_of!(Req, cbEncodedRequest) == 44);
    assert!(offset_of!(Req, pbEncodedRequest) == 48);
    assert!(size_of::<Req>() == 56);

    assert!(size_of::<WEBAUTHN_PLUGIN_OPERATION_RESPONSE>() == 16);
    type Cancel = WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST;
    assert!(offset_of!(Cancel, cbRequestSignature) == 16);
    assert!(offset_of!(Cancel, pbRequestSignature) == 24);
    assert!(size_of::<Cancel>() == 32);
    assert!(size_of::<WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE>() == 16);
};
