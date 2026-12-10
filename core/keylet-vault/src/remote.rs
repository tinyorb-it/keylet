//! Lock all devices and remote wipe at the vault level (ADR 0008).
//!
//! A child module of `vault` so it can use the master-password check and the admin wrap.

use super::{UnlockedVault, engine_ms, open_admin};
use crate::Error;
use keylet_crypto::DeviceId;
use keylet_sync::{LockAllQueued, PlannedUpload, WipeOrder};
use std::path::{Path, PathBuf};

impl UnlockedVault {
    /// Removes every device in `ids`, orders each to wipe itself and rotates the vault key, in
    /// one commit (ADR 0008 §3). Needs the master password (the admin key). The current device
    /// can't be in the list ([`Error::SelfRemoval`]).
    ///
    /// Once crossed (ADR 0013 step 3e) this is the q-chain's remove and wipe, with the old ASK
    /// for devices that never joined (they still obey the old chain, V4).
    pub fn remove_and_wipe(&mut self, password: &str, ids: &[DeviceId]) -> Result<(), Error> {
        self.require_edit()?;
        if self.q_routed() {
            return self.q_remove_and_wipe(password, ids);
        }
        let mkey = self.check_password(password)?;
        let admin = open_admin(&self.meta, &mkey)?;
        drop(mkey);
        let r = self
            .engine
            .remove_and_wipe(ids, &admin, engine_ms())
            .map_err(|e| match e {
                keylet_sync::Error::SelfRemoval => Error::SelfRemoval,
                other => other.into(),
            });
        drop(admin);
        // Save whatever was authored even if a later step failed.
        let saved = self.commit();
        r?;
        saved
    }

    /// Queues a `LockAll` for every other device (ADR 0008 §2); the next sync round sends it.
    /// No password. At most one per 30 s ([`Error::TooManyAttempts`] with the wait).
    ///
    /// Once crossed (ADR 0013 step 3e) it goes on the q-chain, and also on the old mailbox
    /// until that retires (V5): a device that hasn't crossed reads only the old one.
    pub fn lock_all(&mut self) -> Result<LockAllQueued, Error> {
        if let Some(n) = self.q_lock_all()? {
            let old = if self.old_mailbox_live() {
                self.engine.lock_all(engine_ms()).ok()
            } else {
                None
            };
            self.q_dirty = true;
            self.commit()?;
            return Ok(LockAllQueued {
                recipients: old.map_or(n, |o| o.recipients.max(n)),
                unconfirmed: old.map_or(0, |o| o.unconfirmed),
            });
        }
        self.engine.lock_all(engine_ms()).map_err(|e| match e {
            keylet_sync::Error::RateLimited { retry_after_ms } => {
                Error::TooManyAttempts { retry_after_ms }
            }
            keylet_sync::Error::NotActive | keylet_sync::Error::KeyMismatch => Error::ReadOnly,
            other => other.into(),
        })
    }

    /// The wipe order for this device, if one counts in its own registry.
    pub fn wipe_order(&self) -> Option<WipeOrder> {
        self.engine.wipe_order()
    }

    /// The signed `wiped` report for `order`, ready to post once the wipe is done. Build it
    /// before anything is deleted: it needs the device keys.
    pub fn wiped_report(&mut self, order: &WipeOrder) -> Result<Vec<PlannedUpload>, Error> {
        Ok(self.engine.wiped_uploads(order, engine_ms())?)
    }
}

/// The files that make up the vault at `path`: the database and SQLite's WAL, shared-memory and
/// rollback-journal files next to it.
pub fn vault_files(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        out.push(PathBuf::from(p));
    }
    out
}

/// Deletes the vault database and its SQLite side files (ADR 0008 §3 step 2). Missing files are
/// fine. No overwrite first: on flash storage it guarantees nothing, and the at-rest wraps are
/// as strong as the master password either way. The caller must have closed the database.
pub fn delete_vault_files(path: &Path) -> Result<(), Error> {
    for p in vault_files(path) {
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Io(e.kind().to_string())),
        }
    }
    Ok(())
}
