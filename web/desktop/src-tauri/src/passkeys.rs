//! The Windows passkey plugin's vault side (ADR 0007 section 7): [`PasskeyBackend`] over the app's
//! `TuckVault`, plus the Windows-only start-up (`set_backend`, the COM class object).
//!
//! The backend itself compiles and is tested everywhere. Requests come from Windows already
//! checked against the calling origin, so the caller is `PasskeyCaller::OsVerified`. The user
//! picked Keylet in Windows' own dialog, but every request is still verified afresh: Windows Hello
//! (`quick::verify_user`) sets `user_verified`; with no Hello the Pocket asks for a confirmation
//! (user presence only), and a request that requires UV is then refused. A get-assertion that
//! matches several passkeys asks the owner to choose in the Pocket.

use crate::state::AppState;
use keylet_platform::win_passkey::ctap::{
    CredentialMeta, CtapError, GetAssertionRequest, GetAssertionResponse, Hwnd,
    MakeCredentialRequest, MakeCredentialResponse, PasskeyBackend,
};
use std::sync::Arc;
use std::time::Duration;
use tuck_ffi::{PasskeyCaller, PasskeyCreateInput, TuckError};

/// How long a request waits for the user to unlock.
pub const UNLOCK_WAIT: Duration = Duration::from_secs(60);

/// How long a Pocket confirmation or chooser waits for the owner.
pub const UI_WAIT: Duration = Duration::from_secs(90);

/// A fresh user verification: `Ok(true)` verified, `Ok(false)` refused or cancelled,
/// `Err` when there is no way to verify.
pub type Verifier = Arc<dyn Fn(&str, Hwnd) -> keylet_platform::Result<bool> + Send + Sync>;

pub struct VaultBackend {
    state: AppState,
    unlock_wait: Duration,
    ui_wait: Duration,
    verifier: Verifier,
}

impl VaultBackend {
    pub fn new(state: AppState) -> Self {
        Self::with_wait(state, UNLOCK_WAIT)
    }

    pub fn with_wait(state: AppState, unlock_wait: Duration) -> Self {
        Self {
            state,
            unlock_wait,
            ui_wait: UI_WAIT,
            verifier: Arc::new(|message, hwnd| {
                keylet_platform::quick::verify_user(message, (hwnd != 0).then_some(hwnd))
            }),
        }
    }

    /// Replaces the Windows Hello check (tests) and the Pocket wait.
    pub fn with_verifier(mut self, verifier: Verifier, ui_wait: Duration) -> Self {
        self.verifier = verifier;
        self.ui_wait = ui_wait;
        self
    }

    /// Fresh user verification before answering. Returns whether the user was *verified* (for the
    /// `UV` flag). A cancelled or failed Hello is a refusal. With no Hello, a request that requires
    /// UV is refused; any other asks for presence in the Pocket (not verified).
    fn check_user(
        &self,
        uv_required: bool,
        rp_id: &str,
        user_name: &str,
        hwnd: Hwnd,
    ) -> Result<bool, CtapError> {
        match (self.verifier)(&format!("Use your passkey for {rp_id}"), hwnd) {
            Ok(true) => Ok(true),
            Ok(false) => Err(CtapError::OperationDenied),
            Err(_) if uv_required => Err(CtapError::OperationDenied),
            Err(_) => {
                if self
                    .state
                    .hub()
                    .passkey_confirm(rp_id, user_name, self.ui_wait)
                {
                    Ok(false)
                } else {
                    Err(CtapError::OperationDenied)
                }
            }
        }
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
        hwnd: Hwnd,
    ) -> Result<MakeCredentialResponse, CtapError> {
        let v = self.state.plugin_vault(self.unlock_wait)?;
        let verified = self.check_user(req.user_verification, &req.rp_id, &req.user_name, hwnd)?;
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
                    user_verified: verified,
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
        hwnd: Hwnd,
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
        // empty allow list) the owner chooses in the Pocket; no answer cancels.
        let pick = match found.as_slice() {
            [] => return Err(CtapError::NoCredentials),
            [one] => one,
            many => {
                let options: Vec<(String, String)> = many
                    .iter()
                    .map(|c| (crate::dto::hex(&c.credential_id), c.user_name.clone()))
                    .collect();
                let chosen = self
                    .state
                    .hub()
                    .passkey_choose(&req.rp_id, &options, self.ui_wait)
                    .ok_or(CtapError::OperationDenied)?;
                many.iter()
                    .find(|c| crate::dto::hex(&c.credential_id) == chosen)
                    .ok_or(CtapError::OperationDenied)?
            }
        };
        let verified = self.check_user(req.user_verification, &req.rp_id, &pick.user_name, hwnd)?;
        let a = v
            .passkey_assert(
                PasskeyCaller::OsVerified,
                req.rp_id,
                pick.item_id.clone(),
                req.client_data_hash,
                verified,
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
    v.passkey_directory()
        .unwrap_or_default()
        .into_iter()
        .map(|p| CredentialMeta {
            rp_id: p.rp_id,
            user_id: p.user_handle,
            user_name: p.user_name,
            user_display_name: p.user_display_name,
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
