//! The Windows passkey plugin's vault side (ADR 0007 section 7): [`PasskeyBackend`] over the app's
//! `TuckVault`, plus the Windows-only start-up (`set_backend`, the COM class object).
//!
//! The backend itself compiles and is tested everywhere. Requests come from Windows already
//! checked against the calling origin, so the caller is `PasskeyCaller::OsVerified`; the user
//! picked Keylet in Windows' own dialog and the vault is unlocked, so `user_verified` is true (the
//! same as the extension path).

use crate::state::AppState;
use keylet_platform::win_passkey::ctap::{
    CredentialMeta, CtapError, GetAssertionRequest, GetAssertionResponse, Hwnd,
    MakeCredentialRequest, MakeCredentialResponse, PasskeyBackend,
};
use std::time::Duration;
use tuck_ffi::{PasskeyCaller, PasskeyCreateInput, TuckError};

/// How long a request waits for the user to unlock.
pub const UNLOCK_WAIT: Duration = Duration::from_secs(60);

pub struct VaultBackend {
    state: AppState,
    unlock_wait: Duration,
}

impl VaultBackend {
    pub fn new(state: AppState) -> Self {
        Self::with_wait(state, UNLOCK_WAIT)
    }

    pub fn with_wait(state: AppState, unlock_wait: Duration) -> Self {
        Self { state, unlock_wait }
    }
}

fn ctap(e: &TuckError) -> CtapError {
    match e {
        TuckError::Locked => CtapError::Locked,
        TuckError::PasskeyExcluded => CtapError::CredentialExcluded,
        TuckError::PasskeyUnsupported => CtapError::UnsupportedAlgorithm,
        TuckError::PasskeyNotAllowed | TuckError::NotFound => CtapError::NoCredentials,
        TuckError::PasskeyUserVerificationRequired => CtapError::OperationDenied,
        TuckError::InvalidInput { .. } => CtapError::InvalidParameter,
        _ => CtapError::Other,
    }
}

impl PasskeyBackend for VaultBackend {
    fn make_credential(
        &self,
        req: MakeCredentialRequest,
        _hwnd: Hwnd,
    ) -> Result<MakeCredentialResponse, CtapError> {
        let v = self.state.plugin_vault(self.unlock_wait)?;
        let r = v
            .passkey_register(
                PasskeyCaller::OsVerified,
                PasskeyCreateInput {
                    rp_id: req.rp_id,
                    rp_name: req.rp_name,
                    user_handle: req.user_id,
                    user_name: req.user_name,
                    user_display_name: req.user_display_name,
                    algorithms: req.algorithms,
                    client_data_hash: req.client_data_hash,
                    user_verified: true,
                    user_verification_required: req.user_verification,
                    exclude_credentials: req.exclude_credentials,
                    attach_to: None,
                },
            )
            .map_err(|e| ctap(&e))?;
        self.state.passkeys_changed();
        Ok(MakeCredentialResponse {
            credential_id: r.credential_id,
            authenticator_data: r.authenticator_data,
            attestation_object: r.attestation_object,
        })
    }

    fn get_assertion(
        &self,
        req: GetAssertionRequest,
        _hwnd: Hwnd,
    ) -> Result<GetAssertionResponse, CtapError> {
        let v = self.state.plugin_vault(self.unlock_wait)?;
        let found = v
            .passkey_candidates(
                PasskeyCaller::OsVerified,
                req.rp_id.clone(),
                req.allow_credentials,
            )
            .map_err(|e| ctap(&e))?;
        // Windows lists the passkeys itself (from the metadata we pushed) and passes the chosen
        // credential id in the allow list, so one candidate is the normal case. With several (an
        // empty allow list) the first is used: there is no picker of our own yet.
        let pick = found.first().ok_or(CtapError::NoCredentials)?;
        let a = v
            .passkey_assert(
                PasskeyCaller::OsVerified,
                req.rp_id,
                pick.item_id.clone(),
                req.client_data_hash,
                true,
                req.user_verification,
            )
            .map_err(|e| ctap(&e))?;
        Ok(GetAssertionResponse {
            credential_id: a.credential_id,
            authenticator_data: a.authenticator_data,
            signature: a.signature,
            user_handle: a.user_handle,
        })
    }

    fn is_locked(&self) -> bool {
        !self.state.is_unlocked()
    }
}

/// Metadata of every stored passkey (never a key), for `register::sync_credentials`.
pub fn credential_meta(v: &tuck_ffi::TuckVault) -> Vec<CredentialMeta> {
    let Ok(rows) = v.list() else {
        return Vec::new();
    };
    rows.into_iter()
        .filter(|r| !r.trashed)
        .filter_map(|r| v.get(r.id).ok()?.passkey)
        .map(|p| CredentialMeta {
            rp_id: p.rp_id,
            user_name: p.user_name,
            credential_id: p.credential_id,
        })
        .collect()
}

/// Windows only: makes the backend the COM server's and registers the class object, so Windows
/// finds this process (or starts it with `--plugin-activate`). The registration lives until exit.
#[cfg(windows)]
pub fn start_com(state: &AppState) {
    use keylet_platform::win_passkey::{com, register::ComRegistration};
    use std::sync::{Arc, Mutex};
    static REGISTRATION: Mutex<Option<ComRegistration>> = Mutex::new(None);
    com::set_backend(Arc::new(VaultBackend::new(state.clone())));
    match ComRegistration::register() {
        Ok(r) => *REGISTRATION.lock().unwrap_or_else(|e| e.into_inner()) = Some(r),
        Err(e) => eprintln!("keylet: the Windows passkey plugin is off: {e}"),
    }
}
