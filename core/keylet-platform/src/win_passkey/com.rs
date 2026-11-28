//! The COM server Windows activates: a class factory and the `IPluginAuthenticator` object,
//! dispatching to the app's [`PasskeyBackend`].
#![allow(unsafe_code)]

use super::ctap::{CtapError, PasskeyBackend, handle_get_assertion, handle_make_credential};
use super::sys::{
    IPluginAuthenticator, IPluginAuthenticator_Impl, PLUGIN_LOCKED, PLUGIN_UNLOCKED,
    WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST, WEBAUTHN_PLUGIN_OPERATION_REQUEST,
    WEBAUTHN_PLUGIN_OPERATION_RESPONSE, WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR,
};
use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::{Arc, Mutex, OnceLock};
use windows::Win32::Foundation::{E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, S_OK};
use windows::Win32::System::Com::{CoTaskMemAlloc, IClassFactory, IClassFactory_Impl};
use windows::core::{BOOL, GUID, HRESULT, IUnknown, Interface, Ref, implement};

static BACKEND: OnceLock<Arc<dyn PasskeyBackend>> = OnceLock::new();
static CANCELLED: Mutex<Option<HashSet<u128>>> = Mutex::new(None);

/// Sets the backend all plugin objects dispatch to. The first call wins.
pub fn set_backend(b: Arc<dyn PasskeyBackend>) {
    let _ = BACKEND.set(b);
}

fn backend() -> Option<&'static Arc<dyn PasskeyBackend>> {
    BACKEND.get()
}

// UNVERIFIED: the HRESULTs Windows expects for cancel / no credentials / excluded. These are the
// NTE_* codes the Microsoft sample uses; the testing round should check what the UI shows.
const HR_CANCELLED: HRESULT = HRESULT(0x800704C7_u32 as i32); // HRESULT_FROM_WIN32(ERROR_CANCELLED)
const HR_NTE_USER_CANCELLED: HRESULT = HRESULT(0x80090036_u32 as i32);
const HR_NTE_NOT_FOUND: HRESULT = HRESULT(0x80090011_u32 as i32);
const HR_NTE_EXISTS: HRESULT = HRESULT(0x8009000F_u32 as i32);
const HR_NTE_NOT_SUPPORTED: HRESULT = HRESULT(0x80090029_u32 as i32);

/// Maps a CTAP error to the `HRESULT` returned to Windows.
pub fn hresult_for(e: CtapError) -> HRESULT {
    match e {
        CtapError::OperationDenied | CtapError::Locked | CtapError::UserActionTimeout => {
            HR_NTE_USER_CANCELLED
        }
        CtapError::NoCredentials => HR_NTE_NOT_FOUND,
        CtapError::CredentialExcluded => HR_NTE_EXISTS,
        CtapError::UnsupportedAlgorithm => HR_NTE_NOT_SUPPORTED,
        CtapError::InvalidCbor | CtapError::MissingParameter | CtapError::InvalidParameter => {
            E_INVALIDARG
        }
        CtapError::Other => E_FAIL,
    }
}

fn guid_key(g: &GUID) -> u128 {
    g.to_u128()
}

type OpFn = fn(&dyn PasskeyBackend, isize, &[u8]) -> Result<Vec<u8>, CtapError>;

/// Runs one operation: reads the request, calls `f`, then writes the CoTaskMem response.
///
/// # Safety
/// `request` and `response` must be the valid pointers Windows passed to the COM method.
unsafe fn run(
    request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
    response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    f: OpFn,
) -> HRESULT {
    if request.is_null() || response.is_null() {
        return E_POINTER;
    }
    let Some(b) = backend() else { return E_FAIL };
    // SAFETY: Windows passes a valid request that outlives this call; the encoded request is
    // `cbEncodedRequest` bytes at `pbEncodedRequest`.
    let (hwnd, tx, bytes) = unsafe {
        let r = &*request;
        if r.requestType != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR {
            return E_NOTIMPL;
        }
        if r.pbEncodedRequest.is_null() || r.cbEncodedRequest == 0 {
            return E_INVALIDARG;
        }
        (
            r.hWnd.0 as isize,
            r.transactionId,
            std::slice::from_raw_parts(r.pbEncodedRequest, r.cbEncodedRequest as usize),
        )
    };
    let out = f(b.as_ref(), hwnd, bytes);
    let was_cancelled = CANCELLED
        .lock()
        .ok()
        .and_then(|mut g| g.as_mut().map(|s| s.remove(&guid_key(&tx))))
        .unwrap_or(false);
    if was_cancelled {
        return HR_CANCELLED;
    }
    let out = match out {
        Ok(v) => v,
        Err(e) => return hresult_for(e),
    };
    let Ok(len) = u32::try_from(out.len()) else {
        return E_FAIL;
    };
    // SAFETY: `CoTaskMemAlloc` returns `len` writable bytes (or null); ownership passes to Windows,
    // which frees the buffer with `CoTaskMemFree`. `response` is valid per the contract above.
    unsafe {
        let p = CoTaskMemAlloc(out.len()).cast::<u8>();
        if p.is_null() {
            return E_FAIL;
        }
        std::ptr::copy_nonoverlapping(out.as_ptr(), p, out.len());
        (*response).cbEncodedResponse = len;
        (*response).pbEncodedResponse = p;
    }
    S_OK
}

/// The plugin object.
#[implement(IPluginAuthenticator)]
pub struct PluginAuthenticator;

impl IPluginAuthenticator_Impl for PluginAuthenticator_Impl {
    unsafe fn MakeCredential(
        &self,
        request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT {
        // SAFETY: pointers come straight from Windows' COM call.
        unsafe { run(request, response, handle_make_credential) }
    }

    unsafe fn GetAssertion(
        &self,
        request: *const WEBAUTHN_PLUGIN_OPERATION_REQUEST,
        response: *mut WEBAUTHN_PLUGIN_OPERATION_RESPONSE,
    ) -> HRESULT {
        // SAFETY: pointers come straight from Windows' COM call.
        unsafe { run(request, response, handle_get_assertion) }
    }

    unsafe fn CancelOperation(
        &self,
        request: *const WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST,
    ) -> HRESULT {
        if request.is_null() {
            return E_POINTER;
        }
        // SAFETY: valid pointer from Windows for the call.
        let tx = unsafe { (*request).transactionId };
        if let Ok(mut g) = CANCELLED.lock() {
            let s = g.get_or_insert_with(HashSet::new);
            if s.len() > 64 {
                s.clear();
            }
            s.insert(guid_key(&tx));
        }
        S_OK
    }

    unsafe fn GetLockStatus(&self, status: *mut i32) -> HRESULT {
        if status.is_null() {
            return E_POINTER;
        }
        let locked = backend().is_none_or(|b| b.is_locked());
        // SAFETY: non-null out pointer from Windows.
        unsafe {
            *status = if locked {
                PLUGIN_LOCKED
            } else {
                PLUGIN_UNLOCKED
            }
        };
        S_OK
    }
}

/// The class factory registered with `CoRegisterClassObject`.
#[implement(IClassFactory)]
pub struct PluginFactory;

impl IClassFactory_Impl for PluginFactory_Impl {
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        if iid.is_null() || object.is_null() {
            return Err(E_POINTER.into());
        }
        if !outer.is_null() {
            // CLASS_E_NOAGGREGATION
            return Err(HRESULT(0x80040110_u32 as i32).into());
        }
        let unk: IUnknown = PluginAuthenticator.into();
        // SAFETY: `iid` and `object` are non-null pointers from COM; `query` writes an AddRef'd
        // interface pointer on success.
        let hr = unsafe { unk.query(iid, object) };
        if hr == E_NOINTERFACE {
            Err(E_NOINTERFACE.into())
        } else {
            hr.ok()
        }
    }

    fn LockServer(&self, _lock: BOOL) -> windows::core::Result<()> {
        Ok(())
    }
}

/// A new class factory for `CoRegisterClassObject`.
#[must_use]
pub fn class_factory() -> IClassFactory {
    PluginFactory.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_failure_hresults() {
        for e in [
            CtapError::Other,
            CtapError::NoCredentials,
            CtapError::OperationDenied,
        ] {
            assert!(hresult_for(e).is_err());
        }
        assert_eq!(
            IPluginAuthenticator::IID.to_u128(),
            0xd26bcf6f_b54c_43ff_9f06_d5bf148625f7
        );
    }
}
