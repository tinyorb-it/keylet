//! Bulk import into the vault and the password-gated read for export.
//!
//! A child module of `vault` so it can use the private commit/refresh machinery.

use super::{UnlockedVault, engine_ms, now_ms, random_bytes};
use crate::Error;
use crate::fields;
use crate::model::Login;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// A fingerprint of everything a person sees in a login (not ids, times or favorite), so an
/// import can skip exact copies of what the vault already holds without keeping passwords in a
/// set. Fields are length-prefixed so `("ab","c")` and `("a","bc")` differ.
fn fingerprint(l: &Login) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut put = |s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    put(l.title.trim());
    put(&l.username);
    put(&l.password);
    put(&l.notes);
    put(l.totp.as_deref().unwrap_or(""));
    for u in &l.urls {
        put(u.trim());
    }
    h.finalize().into()
}

/// What [`UnlockedVault::import_logins`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportOutcome {
    /// Logins added.
    pub added: u32,
    /// Imported passkeys dropped because the vault (or an earlier login in the batch) already
    /// holds a passkey for the same `(rp_id, user_handle)`; the login itself was still added.
    pub passkeys_already_present: u32,
    /// Logins skipped because a live login (or an earlier one in the batch) is an exact copy:
    /// same title, username, password, URLs, one-time code and notes, and no new passkey.
    pub duplicates_skipped: u32,
}

impl UnlockedVault {
    /// Adds every login in one write. Ids are fresh, `trashed_ms` is cleared, `favorite` is
    /// kept, `created_ms` is kept when in `(0, now]` (else now) and `modified_ms` is now. A
    /// passkey for an account the vault already holds (trashed or not) is dropped, never
    /// overwritten or duplicated. A login that is an exact copy of a live one (see
    /// [`ImportOutcome::duplicates_skipped`]) is not added again, so importing a file twice is safe.
    ///
    /// # Errors
    /// [`Error::ReadOnly`] on a read-only device, and the usual write errors.
    pub fn import_logins(&mut self, logins: Vec<Login>) -> Result<ImportOutcome, Error> {
        self.require_edit()?;
        let mut out = ImportOutcome {
            added: 0,
            passkeys_already_present: 0,
            duplicates_skipped: 0,
        };
        if logins.is_empty() {
            return Ok(out);
        }
        let mut seen: HashSet<(String, Vec<u8>)> = self
            .items
            .values()
            .filter_map(|e| e.item.as_login())
            .filter_map(|l| l.passkey.as_ref())
            .map(|p| (p.rp_id.clone(), p.user_handle.clone()))
            .collect();
        let mut same: HashSet<[u8; 32]> = self
            .items
            .values()
            .filter_map(|e| e.item.as_login())
            .filter(|l| l.trashed_ms.is_none())
            .map(fingerprint)
            .collect();
        let now = now_ms();
        let mut ids = Vec::with_capacity(logins.len());
        let mut failed = None;
        for mut login in logins {
            login.trashed_ms = None;
            if login.created_ms <= 0 || login.created_ms > now {
                login.created_ms = now;
            }
            login.modified_ms = now;
            if let Some(p) = &login.passkey
                && !seen.insert((p.rp_id.clone(), p.user_handle.clone()))
            {
                login.passkey = None;
                out.passkeys_already_present += 1;
            }
            // An exact copy with nothing new (its passkey, if any, was already present).
            if !same.insert(fingerprint(&login)) && login.passkey.is_none() {
                out.duplicates_skipped += 1;
                continue;
            }
            let id: [u8; 16] = match random_bytes() {
                Ok(id) => id,
                Err(e) => {
                    failed = Some(Error::from(e));
                    break;
                }
            };
            if let Err(e) = self
                .engine
                .put(id, fields::writes_for_new(&login), engine_ms())
            {
                failed = Some(Error::from(e));
                break;
            }
            ids.push(id);
        }
        let r = self.commit();
        for id in &ids {
            self.refresh(id);
        }
        if let Some(e) = failed {
            return Err(e);
        }
        r?;
        out.added = u32::try_from(ids.len()).unwrap_or(u32::MAX);
        Ok(out)
    }

    /// Every live (not trashed) login, sorted like [`UnlockedVault::list`], after checking the
    /// master password (throttled like every other password check). Writes nothing, so it works
    /// on a read-only device.
    ///
    /// # Errors
    /// [`Error::WrongPassword`] and [`Error::TooManyAttempts`].
    pub fn logins_for_export(&self, password: &str) -> Result<Vec<Login>, Error> {
        self.check_password(password)?;
        let mut v: Vec<_> = self.items.values().collect();
        v.sort_by_key(|e| super::sort_key(e));
        Ok(v.into_iter()
            .filter_map(|e| e.item.as_login())
            .filter(|l| l.trashed_ms.is_none())
            .cloned()
            .collect())
    }
}
