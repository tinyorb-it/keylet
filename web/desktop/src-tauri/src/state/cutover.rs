//! Vault protection (ADR 0013 clean cutover, build step 3e-3): "Upgrade vault protection",
//! "Reset vault keys", the upgraded vault's Recovery Kit and the status Settings and the vault
//! list show. The core does the work (`keylet_ffi::cutover`); this is the app's side of it.

use super::*;
use crate::dto::{ChainDevice, ProtectionPreview, ProtectionStatus};
use crate::pqkeys::DesktopPqKeyStore;
use keylet_ffi::PqKeyStore;

fn ids(confirmed: &[String]) -> ApiResult<Vec<Vec<u8>>> {
    confirmed
        .iter()
        .map(|i| {
            dto::unhex(i)
                .filter(|b| b.len() == 16)
                .ok_or_else(|| ApiError::bad_request("Bad device id."))
        })
        .collect()
}

/// The core's refusals ("The device list changed. Review it again before upgrading.") are
/// sentences for people: they go to the screen as they are.
fn refusal(e: KeyletError) -> ApiError {
    match e {
        KeyletError::InvalidInput { message } => ApiError::bad_request(message),
        other => other.into(),
    }
}

impl AppState {
    /// This vault's post-quantum key store (the seeds live next to the device keys).
    pub(super) fn key_store_for(&self, vault_id: &str) -> Arc<dyn PqKeyStore> {
        Arc::new(DesktopPqKeyStore::for_vault(
            self.0.paths.dir.clone(),
            vault_id,
        ))
    }

    /// Where this device is in the upgrade, and what Settings and the vault list warn about.
    pub fn cutover_status(&self) -> ApiResult<ProtectionStatus> {
        Ok(ProtectionStatus::from_core(
            self.open_vault()?.cutover_status()?,
        ))
    }

    /// The post-quantum device list (empty before the upgrade).
    pub fn chain_devices(&self) -> ApiResult<Vec<ChainDevice>> {
        Ok(self
            .open_vault()?
            .chain_devices()?
            .into_iter()
            .map(ChainDevice::from_core)
            .collect())
    }

    /// What "Upgrade vault protection" would do. Writes nothing.
    pub fn upgrade_preview(&self) -> ApiResult<ProtectionPreview> {
        Ok(ProtectionPreview::from_core(
            self.open_vault()?.upgrade_preview()?,
        ))
    }

    /// What "Reset vault keys" would do. Writes nothing.
    pub fn reset_preview(&self) -> ApiResult<ProtectionPreview> {
        Ok(ProtectionPreview::from_core(
            self.open_vault()?.reset_preview()?,
        ))
    }

    /// Starts the upgrade for the devices the owner confirmed (the preview's `invitees`). A list
    /// that changed meanwhile is `bad_request` with the core's sentence; a wrong password is
    /// `wrong_password`. A sync round then carries the invites.
    pub fn upgrade_start(&self, password: String, confirmed: Vec<String>) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let ids = ids(&confirmed)?;
        self.open_vault()?
            .upgrade_vault_protection((*password).clone(), ids)
            .map_err(refusal)?;
        self.kick_sync();
        Ok(())
    }

    /// "Reset vault keys": a new chain from the current one. As `upgrade_start`.
    pub fn reset_start(&self, password: String, confirmed: Vec<String>) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let ids = ids(&confirmed)?;
        self.open_vault()?
            .reset_vault_keys((*password).clone(), ids)
            .map_err(refusal)?;
        self.kick_sync();
        Ok(())
    }

    /// ADR 0013 3g (O1): opens the waiting upgrade invite with "the master password you used
    /// before". `password` is the current one (the invite's keys are kept under it); `earlier`
    /// is used for this invite only and never stored. A wrong password (either) is
    /// `wrong_password`. A sync round then carries the join.
    pub fn open_invite_earlier(&self, password: String, earlier: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let earlier = Zeroizing::new(earlier);
        let v = self.open_vault()?;
        let chain = v
            .cutover_status()?
            .earlier_password_invites
            .into_iter()
            .next()
            .ok_or_else(|| {
                ApiError::bad_request("No upgrade invite waits for an earlier password.")
            })?;
        v.open_invite_with_earlier_password(chain, (*password).clone(), (*earlier).clone())
            .map_err(refusal)?;
        self.kick_sync();
        Ok(())
    }

    /// ADR 0013 F6: the answer to "Unknown device in this upgrade": `join` ("Continue") joins
    /// that upgrade, false ("Don't join") refuses it for good on this device. No password. Errs
    /// `bad_request` when no question waits. A sync round then carries the result.
    pub fn answer_unknown_invitees(&self, join: bool) -> ApiResult<()> {
        let v = self.open_vault()?;
        let q = v.cutover_status()?.unknown_invitees.ok_or_else(|| {
            ApiError::bad_request("No unknown device in an upgrade waits for an answer.")
        })?;
        v.answer_unknown_invitees(q.chain_id, join)
            .map_err(refusal)?;
        self.kick_sync();
        Ok(())
    }

    /// ADR 0013 F6b: "Remove this device" on "Unknown device in this upgrade" (offered when
    /// `canRemove`). Re-authenticates with the master password in the core (`wrong_password`).
    /// Removes the device on this device's chain (joining the upgrade first if this device hasn't
    /// yet) and rotates the chain key; then the chain choice runs again. Errs `bad_request` when
    /// no question waits, the device isn't listed, or removal isn't offered. A sync round then
    /// carries the removal.
    pub fn remove_unknown_invitee(&self, device_id: &str, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let id = dto::unhex(device_id).ok_or_else(|| ApiError::bad_request("Bad device id."))?;
        let v = self.open_vault()?;
        let q = v.cutover_status()?.unknown_invitees.ok_or_else(|| {
            ApiError::bad_request("No unknown device in an upgrade waits for an answer.")
        })?;
        v.remove_unknown_invitee((*password).clone(), q.chain_id, id)
            .map_err(refusal)?;
        self.kick_sync();
        Ok(())
    }

    /// "Make a new Recovery Kit" for the upgraded vault (V6), step 1: checks the master password,
    /// then makes the kit and returns it once for the screen. Nothing is written yet. The password
    /// is held in memory (zeroized) for step 2, until commit, cancel or lock.
    pub fn chain_kit_begin(&self, password: String) -> ApiResult<RecoveryKit> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        if !v.verify_password((*password).clone())? {
            return Err(KeyletError::WrongPassword.into());
        }
        let key = Zeroizing::new(v.begin_chain_recovery_kit()?);
        *self.chain_kit_pw() = Some(password);
        Ok(RecoveryKit {
            key: (*key).clone(),
            vault_id: v.vault_id()?,
            created_at: dto::iso8601(dto::now_secs()),
        })
    }

    /// Step 2, once the person saved the kit: it becomes the upgraded vault's kit.
    pub fn chain_kit_commit(&self) -> ApiResult<()> {
        let v = self.open_vault()?;
        let password = self
            .chain_kit_pw()
            .take()
            .ok_or_else(|| ApiError::bad_request("Make the Recovery Kit again."))?;
        if let Err(e) = v.commit_chain_recovery_kit((*password).clone()) {
            // The kit stays pending in the core: let the person try again.
            *self.chain_kit_pw() = Some(password);
            return Err(e.into());
        }
        self.kick_sync();
        Ok(())
    }

    /// Drops the password kept for step 2 (cancel, close, lock).
    pub fn chain_kit_cancel(&self) {
        self.chain_kit_pw().take();
    }

    fn chain_kit_pw(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<String>>> {
        self.0
            .chain_kit_pw
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    // ------------------------------------------------------------ joiner seeds

    /// A new joiner's record, with its post-quantum keys made in a pending store (so it can be
    /// paired onto an upgraded vault, V10). Where this build has no real keystore the record is
    /// the classic one.
    pub(super) fn joiner_record(&self, keys: &[u8]) -> ApiResult<Vec<u8>> {
        let store = Arc::new(DesktopPqKeyStore::pending(self.0.paths.dir.clone())?);
        let record = core::joiner_record_pq(
            keys.to_vec(),
            kdf_class(),
            Some(device_meta()),
            store.clone(),
        );
        if record.is_err() {
            store.discard();
        }
        *self.pair_pq() = Some(store);
        Ok(record?)
    }

    pub(super) fn pair_pq(&self) -> std::sync::MutexGuard<'_, Option<Arc<DesktopPqKeyStore>>> {
        self.0.pair_pq.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The pairing ended without a vault: its seeds go.
    pub(super) fn discard_pair_seeds(&self) {
        if let Some(s) = self.pair_pq().take() {
            s.discard();
        }
    }
}
