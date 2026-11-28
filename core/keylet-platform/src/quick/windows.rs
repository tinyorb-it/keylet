//! Windows Hello (`hello`) and "unlock when I sign in to Windows" (`session`). ADR 0007 §5.
#![allow(unsafe_code)]

use super::{
    HelloBlob, Method, QuickUnlock, WindowHandle, blob_path, decode_session, encode_session,
    hello_key, validate_vault_id, write_atomic,
};
use crate::{Error, Result};
use std::path::PathBuf;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Storage::Streams::IBuffer;
use windows::Win32::Foundation::HWND;
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::core::{Array, HSTRING, PCWSTR};
use zeroize::Zeroizing;

fn plat<E: std::fmt::Display>(what: &str, e: E) -> Error {
    Error::Platform(format!("{what}: {e}"))
}

/// Block on a WinRT async operation. Call from a worker thread, not the UI thread.
macro_rules! wait {
    ($op:expr, $what:expr $(,)?) => {
        $op.map_err(|e| plat($what, e))?
            .join()
            .map_err(|e| plat($what, e))?
    };
}

/// DPAPI, user scope, no UI.
pub(crate) fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` points at `data`, which outlives the call. On success `out` is a
    // LocalAlloc'd buffer that we copy and then free with LocalFree.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| plat("dpapi protect", e))?;
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(v)
    }
}

pub(crate) fn dpapi_unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in `dpapi_protect`; the plaintext output buffer is wiped before it is freed.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|_| Error::Invalidated)?;
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let v = Zeroizing::new(slice.to_vec());
        slice.fill(0);
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(v)
    }
}

fn buffer_from(bytes: &[u8]) -> Result<IBuffer> {
    CryptographicBuffer::CreateFromByteArray(bytes).map_err(|e| plat("buffer", e))
}

fn bytes_of(buf: &IBuffer) -> Result<Zeroizing<Vec<u8>>> {
    let mut arr = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(buf, &mut arr).map_err(|e| plat("buffer", e))?;
    Ok(Zeroizing::new(arr.to_vec()))
}

fn credential_name(vault_id: &str) -> HSTRING {
    HSTRING::from(format!("Keylet-{vault_id}"))
}

fn check(status: KeyCredentialStatus) -> Result<()> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
            Err(Error::Cancelled)
        }
        KeyCredentialStatus::NotFound => Err(Error::Invalidated),
        other => Err(Error::Platform(format!("windows hello status {}", other.0))),
    }
}

fn sign(cred: &KeyCredential, chal: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let res = wait!(cred.RequestSignAsync(&buffer_from(chal)?), "hello sign");
    check(res.Status().map_err(|e| plat("hello", e))?)?;
    bytes_of(&res.Result().map_err(|e| plat("hello", e))?)
}

/// Windows Hello (PIN, face or fingerprint) through a TPM-backed key credential.
///
/// The Hello prompt comes from `KeyCredential.RequestSignAsync`. `windows` 0.62 has no binding
/// for `IKeyCredentialManagerInterop`, so the window handle is accepted but not used yet (the
/// prompt is not parented to the app window). See the step 2 report.
#[derive(Debug, Clone)]
pub struct WinHello {
    dir: PathBuf,
}

impl WinHello {
    pub fn new(vault_dir: PathBuf) -> Self {
        Self { dir: vault_dir }
    }
}

impl QuickUnlock for WinHello {
    fn available(&self) -> bool {
        KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .unwrap_or(false)
    }

    fn enable(&self, vault_id: &str, luk: &[u8; 32]) -> Result<()> {
        let path = blob_path(&self.dir, Method::Hello, vault_id)?;
        let created = wait!(
            KeyCredentialManager::RequestCreateAsync(
                &credential_name(vault_id),
                KeyCredentialCreationOption::ReplaceExisting
            ),
            "hello create"
        );
        check(created.Status().map_err(|e| plat("hello", e))?)?;
        let cred = created.Credential().map_err(|e| plat("hello", e))?;
        let mut chal = [0u8; 32];
        getrandom::fill(&mut chal).map_err(|e| plat("random", e))?;
        let sig = sign(&cred, &chal)?;
        let key = hello_key(&sig, &chal, vault_id);
        let blob = HelloBlob::seal(&key, chal, luk, vault_id)?;
        let wrapped = dpapi_protect(&blob.encode())?;
        write_atomic(&path, &wrapped)
    }

    fn unlock(&self, vault_id: &str, _hwnd: WindowHandle) -> Result<Zeroizing<[u8; 32]>> {
        let path = blob_path(&self.dir, Method::Hello, vault_id)?;
        let raw = std::fs::read(&path).map_err(|_| Error::NotSet)?;
        let invalidate = || {
            let _ = self.disable(vault_id);
            Error::Invalidated
        };
        let plain = dpapi_unprotect(&raw).map_err(|_| invalidate())?;
        let blob = HelloBlob::decode(&plain).map_err(|_| invalidate())?;
        let opened = wait!(
            KeyCredentialManager::OpenAsync(&credential_name(vault_id)),
            "hello open"
        );
        match check(opened.Status().map_err(|e| plat("hello", e))?) {
            Err(Error::Invalidated) => return Err(invalidate()),
            r => r?,
        }
        let cred = opened.Credential().map_err(|e| plat("hello", e))?;
        let sig = sign(&cred, &blob.chal)?;
        let key = hello_key(&sig, &blob.chal, vault_id);
        blob.open(&key, vault_id).map_err(|_| invalidate())
    }

    fn disable(&self, vault_id: &str) -> Result<()> {
        let path = blob_path(&self.dir, Method::Hello, vault_id)?;
        let _ = std::fs::remove_file(path);
        let _ =
            KeyCredentialManager::DeleteAsync(&credential_name(vault_id)).and_then(|op| op.join());
        Ok(())
    }
}

/// "Unlock when I sign in to Windows": the LUK wrapped with DPAPI only (same trust as the Mac's
/// `macLogin`: anyone signed in as this user can unlock).
#[derive(Debug, Clone)]
pub struct WinSession {
    dir: PathBuf,
}

impl WinSession {
    pub fn new(vault_dir: PathBuf) -> Self {
        Self { dir: vault_dir }
    }
}

impl QuickUnlock for WinSession {
    fn available(&self) -> bool {
        true
    }

    fn enable(&self, vault_id: &str, luk: &[u8; 32]) -> Result<()> {
        let path = blob_path(&self.dir, Method::Session, vault_id)?;
        let wrapped = dpapi_protect(luk)?;
        write_atomic(&path, &encode_session(&wrapped)?)
    }

    fn unlock(&self, vault_id: &str, _hwnd: WindowHandle) -> Result<Zeroizing<[u8; 32]>> {
        let path = blob_path(&self.dir, Method::Session, vault_id)?;
        let raw = std::fs::read(&path).map_err(|_| Error::NotSet)?;
        let bad = || {
            let _ = std::fs::remove_file(&path);
            Error::Invalidated
        };
        let wrapped = decode_session(&raw).map_err(|_| bad())?;
        let plain = dpapi_unprotect(wrapped).map_err(|_| bad())?;
        let luk: [u8; 32] = plain.as_slice().try_into().map_err(|_| bad())?;
        Ok(Zeroizing::new(luk))
    }

    fn disable(&self, vault_id: &str) -> Result<()> {
        validate_vault_id(vault_id)?;
        let _ = std::fs::remove_file(blob_path(&self.dir, Method::Session, vault_id)?);
        Ok(())
    }
}

/// A fresh Windows Hello check (PIN, face or fingerprint) through `UserConsentVerifier`, parented
/// to `hwnd` when given. `Ok(true)` only for a verified user; `Ok(false)` when they cancelled or
/// failed; `Err(Unavailable)` when Hello is not set up. Blocks: call from a worker thread.
pub fn verify_user(message: &str, hwnd: Option<isize>) -> Result<bool> {
    let avail = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .map_err(|_| Error::Unavailable)?;
    if avail != UserConsentVerifierAvailability::Available {
        return Err(Error::Unavailable);
    }
    let msg = HSTRING::from(message);
    let result = match hwnd.filter(|h| *h != 0) {
        Some(h) => {
            let interop =
                windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                    .map_err(|e| plat("verifier", e))?;
            // SAFETY: `h` is a window handle owned by the caller; the call only reads it.
            let op: windows_future::IAsyncOperation<UserConsentVerificationResult> =
                unsafe { interop.RequestVerificationForWindowAsync(HWND(h as *mut _), &msg) }
                    .map_err(|e| plat("verifier", e))?;
            op.join().map_err(|e| plat("verifier", e))?
        }
        None => wait!(
            UserConsentVerifier::RequestVerificationAsync(&msg),
            "verifier"
        ),
    };
    Ok(result == UserConsentVerificationResult::Verified)
}
