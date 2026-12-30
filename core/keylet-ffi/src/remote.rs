//! Lock all devices and remote wipe across the FFI (ADR 0008).
//!
//! - `lock_all_devices` queues a `LockAll`; the next sync round sends it. With `include_self`
//!   the vault locks itself when that round ends, so the message goes out first.
//! - A sync round that accepts a `LockAll` locks the vault at once (keys dropped), unless an
//!   admin sheet is open (`set_admin_sheet_open`, ADR 0008 review S3): then the lock waits
//!   until the sheet closes. `take_remote_lock` hands the "Locked from <device>" notice to the
//!   unlock screen; it works while locked.
//! - `wipe_devices` removes and wipes devices with the master password.
//! - A device whose own registry holds a wipe order for it wipes itself when it finds one: at
//!   the end of an unlock, or in a sync round. The core deletes the vault database and its
//!   SQLite files; the platform's [`WipeExecutor`] deletes what the core can't see (device
//!   keys, quick-unlock keys and blobs, favicon cache, extension pairing). The signed `wiped`
//!   report is built before anything is deleted; `take_wiped_report` turns it into POSTs.

use crate::{
    HttpHeader, HttpRequestRecord, KeyletError, KeyletVault, State, hex_id, internal,
    parse_device_id,
};
use keylet_vault::keylet_sync::{PlannedUpload, WipeStatus};
use keylet_vault::{HttpMethod, UnlockedVault, delete_vault_files, wiped_report_requests};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What `lock_all_devices` queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct LockAllReport {
    /// Other devices confirmed to understand "Lock all devices".
    pub recipients: u32,
    /// Other devices not confirmed yet (an older version can't receive it).
    pub unconfirmed: u32,
}

/// A remote lock this device obeyed: who asked and when (ms since the epoch, local clock).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemoteLockRecord {
    pub device_id: Vec<u8>,
    /// The sender's name as this device knew it; `None` if it had none.
    pub device_name: Option<String>,
    pub at_ms: u64,
}

/// Where a removed device's remote wipe stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceWipeRecord {
    /// No wipe was ordered.
    None,
    /// "Removed — wipe pending": ordered at `since_ms`, no report yet.
    Pending { since_ms: u64 },
    /// "Device reported wiped on <date>". A report, not proof: a thief holding the device key
    /// could forge it.
    Reported { at_ms: u64 },
}

impl From<WipeStatus> for DeviceWipeRecord {
    fn from(w: WipeStatus) -> Self {
        match w {
            WipeStatus::None => Self::None,
            WipeStatus::Pending { since_ms } => Self::Pending { since_ms },
            WipeStatus::Reported { at_ms } => Self::Reported { at_ms },
        }
    }
}

/// The platform half of a wipe (ADR 0008 §3 step 2). Called once the core has dropped every
/// key and deleted the vault database; it deletes this vault's device-key item (Keychain /
/// DPAPI file / Keystore alias and blob / Secret Service item), the keys that open quick-unlock
/// wraps and the wrapped blobs, the favicon cache, extension pairing and Agent Bridge records.
/// Deleting must be idempotent: a failed run is retried by `wipe_this_device`.
#[uniffi::export(with_foreign)]
pub trait WipeExecutor: Send + Sync {
    /// `vault_id` is 32 lowercase hex characters, `vault_path` the database path that was
    /// deleted.
    fn wipe(&self, vault_id: String, vault_path: String) -> Result<(), KeyletError>;
}

/// FFI-side state for remote locks and wipes. Guarded by its own mutex; never held while the
/// vault state mutex is taken.
#[derive(Default)]
pub(crate) struct RemoteState {
    /// `lock_all_devices(include_self: true)`: lock when the next round ends.
    pub lock_after_round: bool,
    /// An admin sheet (remove, wipe, password change) is open: remote locks wait.
    pub admin_sheet_open: bool,
    /// A remote lock waiting for the admin sheet to close.
    pub deferred: Option<RemoteLockRecord>,
    /// The last remote lock obeyed, for the unlock screen.
    pub notice: Option<RemoteLockRecord>,
    pub executor: Option<Arc<dyn WipeExecutor>>,
    /// The signed `wiped` report, kept from the wipe until the platform takes it.
    pub report: Vec<PlannedUpload>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl KeyletVault {
    pub(crate) fn remote(&self) -> Result<std::sync::MutexGuard<'_, RemoteState>, KeyletError> {
        self.remote
            .lock()
            .map_err(|_| internal("vault state unavailable"))
    }

    /// Obeys an accepted `LockAll` from `sender`: locks now, or after the admin sheet closes.
    /// Returns true if the vault locked.
    pub(crate) fn obey_remote_lock(&self, sender: [u8; 16]) -> Result<bool, KeyletError> {
        // Only a label: whatever goes wrong while looking it up, the lock must still happen.
        let name = self
            .with_unlocked(|v| {
                let names = catch_unwind(AssertUnwindSafe(|| v.device_names()));
                Ok(names.ok().and_then(|mut n| n.remove(&sender)))
            })
            .unwrap_or(None);
        let rec = RemoteLockRecord {
            device_id: sender.to_vec(),
            device_name: name,
            at_ms: now_ms(),
        };
        {
            let mut r = self.remote()?;
            if r.admin_sheet_open {
                r.deferred = Some(rec);
                return Ok(false);
            }
            r.notice = Some(rec);
        }
        self.lock()?;
        Ok(true)
    }

    /// Locks if `lock_all_devices(include_self: true)` asked for it. Returns true if it did.
    pub(crate) fn lock_if_asked(&self) -> Result<bool, KeyletError> {
        let asked = std::mem::take(&mut self.remote()?.lock_after_round);
        if asked {
            self.lock()?;
        }
        Ok(asked)
    }

    /// Wipes this device if its registry holds a wipe order for it and an executor is set.
    /// Returns true if it wiped. `g` is the locked vault state.
    pub(crate) fn wipe_if_ordered(&self, g: &mut State) -> Result<bool, KeyletError> {
        let ordered = matches!(&*g, State::Unlocked(v) if v.has_wipe_order());
        if !ordered || self.remote()?.executor.is_none() {
            return Ok(false);
        }
        self.wipe_locked(g)?;
        Ok(true)
    }

    /// The wipe itself (ADR 0008 §3): build the report, drop every key, delete the database,
    /// then run the platform executor.
    fn wipe_locked(&self, g: &mut State) -> Result<(), KeyletError> {
        let exec = self
            .remote()?
            .executor
            .clone()
            .ok_or_else(|| internal("no wipe executor"))?;
        let (vault_id, path) = match &mut *g {
            State::Unlocked(v) => {
                if !v.has_wipe_order() {
                    return Err(KeyletError::NotFound);
                }
                // Signed with the device key, so before anything is deleted. A failure here
                // must not stop the wipe: the report is only a courtesy. A q-chain order
                // (ADR 0013 step 3d) is reported on the chain's mailbox.
                let report = v.wiped_report_any().unwrap_or_default();
                self.remote()?.report = report;
                (v.vault_id(), v.path().to_path_buf())
            }
            State::Wiped { vault_id, path } => (*vault_id, path.clone()),
            _ => return Err(KeyletError::Locked),
        };
        // Step 1: drop the unlocked vault (zeroizes VK, KWK, LUK, DSK, DKSK) and close the DB.
        *g = State::Wiped {
            vault_id,
            path: path.clone(),
        };
        // The database goes first and "wiped" is only in memory, so a note on disk says whose
        // keys are still to be deleted if the rest fails or the app stops here (ADR 0013, 1.4e).
        // Failing to write it must not stop the wipe.
        let id = hex_id(&vault_id);
        let marker = path.parent().map(|dir| wipe_marker(dir, &id));
        if let Some(m) = &marker {
            let _ = std::fs::File::create(m).and_then(|f| f.sync_all());
        }
        // Step 2: the database, then the platform's part.
        delete_vault_files(&path)?;
        exec.wipe(id, path.to_string_lossy().into_owned())?;
        if let Some(m) = &marker {
            let _ = std::fs::remove_file(m);
        }
        Ok(())
    }
}

/// The empty file, next to the vault, that says the wipe of `vault_id` (32 hex digits) has not
/// finished. Written before anything is deleted and removed when the platform's executor
/// reports success. A platform that finds one at launch finishes the wipe (the desktop does).
pub fn wipe_marker(dir: &Path, vault_id: &str) -> PathBuf {
    dir.join(format!(".keylet-wipe-{vault_id}"))
}

/// Removes the unlocked vault's devices `ids` and orders them wiped; shared by the export.
fn wipe_devices_in(
    v: &mut UnlockedVault,
    password: &str,
    ids: &[[u8; 16]],
) -> Result<(), keylet_vault::Error> {
    v.remove_and_wipe(password, ids).map_err(|e| match e {
        keylet_vault::Error::Sync(keylet_vault::keylet_sync::Error::UnknownDevice) => {
            keylet_vault::Error::NotFound
        }
        other => other,
    })
}

#[uniffi::export]
impl KeyletVault {
    /// Lock every other device of the vault (ADR 0008 §2). No password. Queues the request;
    /// the platform runs a sync round now to send it. With `include_self`, this vault locks
    /// itself when that round ends (or fails); with no sync server set up, lock right away.
    /// At most one per 30 s: `TooManyAttempts` with the wait.
    pub fn lock_all_devices(&self, include_self: bool) -> Result<LockAllReport, KeyletError> {
        let q = self.with_unlocked(|v| v.lock_all())?;
        if include_self {
            self.remote()?.lock_after_round = true;
        }
        Ok(LockAllReport {
            recipients: u32::try_from(q.recipients).unwrap_or(u32::MAX),
            unconfirmed: u32::try_from(q.unconfirmed).unwrap_or(u32::MAX),
        })
    }

    /// The last remote lock this vault obeyed, once; `None` after that. Works while locked:
    /// the unlock screen shows "Locked from <device>".
    pub fn take_remote_lock(&self) -> Option<RemoteLockRecord> {
        self.remote().ok()?.notice.take()
    }

    /// Tell the core an admin sheet (remove, wipe, password change) opened or closed. While one
    /// is open a remote lock waits (ADR 0008 review S3). Closing it applies a waiting lock and
    /// returns it; the platform then shows its lock screen.
    pub fn set_admin_sheet_open(
        &self,
        open: bool,
    ) -> Result<Option<RemoteLockRecord>, KeyletError> {
        let waiting = {
            let mut r = self.remote()?;
            r.admin_sheet_open = open;
            if open {
                return Ok(None);
            }
            r.deferred.take()
        };
        let Some(rec) = waiting else {
            return Ok(None);
        };
        self.remote()?.notice = Some(rec.clone());
        self.lock()?;
        Ok(Some(rec))
    }

    /// Remove the devices `device_ids` from the vault, order each to wipe itself, and rotate
    /// the vault key, in one transaction (ADR 0008 §3). Needs the master password. This
    /// device can't be in the list (`InvalidInput`); an unknown or already removed device is
    /// `NotFound`. A device that is never online again keeps what it had, behind the master
    /// password, and can't read anything new.
    pub fn wipe_devices(
        &self,
        device_ids: Vec<Vec<u8>>,
        master_password: String,
    ) -> Result<(), KeyletError> {
        let ids = device_ids
            .into_iter()
            .map(parse_device_id)
            .collect::<Result<Vec<_>, _>>()?;
        self.with_unlocked(|v| wipe_devices_in(v, &master_password, &ids))
    }

    /// Register the platform's wipe executor. Until one is set, a device with a wipe order
    /// reports `wipe_ordered` in its sync report but doesn't wipe.
    pub fn set_wipe_executor(&self, executor: Arc<dyn WipeExecutor>) -> Result<(), KeyletError> {
        self.remote()?.executor = Some(executor);
        Ok(())
    }

    /// Wipe this device now if it holds a wipe order (the core already does this at unlock and
    /// in sync rounds once an executor is set); after a wipe whose executor failed, runs the
    /// executor again. `NotFound` if there is no order.
    pub fn wipe_this_device(&self) -> Result<(), KeyletError> {
        let mut g = self.guard()?;
        match &*g {
            State::Unlocked(v) if v.has_wipe_order() => self.wipe_locked(&mut g),
            State::Wiped { .. } => self.wipe_locked(&mut g),
            State::Unlocked(_) => Err(KeyletError::NotFound),
            _ => Err(KeyletError::Locked),
        }
    }

    /// True once this device wiped itself: show "This device was removed from the vault".
    pub fn is_wiped(&self) -> bool {
        matches!(self.state.lock().as_deref(), Ok(State::Wiped { .. }))
    }

    /// The signed `wiped` report as POSTs to `server_url`, once (empty after that, or if there
    /// is none). Post each; the answers don't matter.
    pub fn take_wiped_report(
        &self,
        server_url: String,
    ) -> Result<Vec<HttpRequestRecord>, KeyletError> {
        let uploads = std::mem::take(&mut self.remote()?.report);
        if uploads.is_empty() {
            return Ok(Vec::new());
        }
        let reqs = wiped_report_requests(&server_url, &uploads)?;
        Ok(reqs
            .into_iter()
            .map(|q| HttpRequestRecord {
                method: match q.method {
                    HttpMethod::Get => "GET",
                    HttpMethod::Post => "POST",
                }
                .into(),
                url: q.url,
                headers: q
                    .headers
                    .into_iter()
                    .map(|(name, value)| HttpHeader { name, value })
                    .collect(),
                body: q.body,
            })
            .collect())
    }
}
