//! Bulk import into the vault and the password-gated read for export.
//!
//! A child module of `vault` so it can use the private commit/refresh machinery.

use super::{ImportBundle, UnlockedVault, engine_ms, now_ms, random_bytes};
use crate::Error;
use crate::fields;
use crate::kinds::{Collection, MAX_COLLECTION_NAME};
use crate::model::{ItemData, Login};
use keylet_cbor::Value;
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

/// A fingerprint of an item of any kind: logins as [`fingerprint`], every other kind the hash of
/// its kind and its fields, leaving out times, favourite, trash state and memberships.
fn fingerprint_item(d: &ItemData) -> [u8; 32] {
    match d {
        ItemData::Login(l) => fingerprint(l),
        _ => {
            let mut h = Sha256::new();
            h.update([d.kind() as u8 + 1]);
            h.update(fields::content_bytes(d));
            h.finalize().into()
        }
    }
}

/// What [`UnlockedVault::import_logins`] and [`UnlockedVault::import_bundle`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportOutcome {
    /// Collections created (an imported collection named like a live one joins it instead).
    pub collections_added: u32,
    /// Collections not created because the vault holds 500, or because their name was empty;
    /// their memberships were dropped.
    pub collections_skipped: u32,
    /// Items refused by an API limit or rule ([`crate::Error::InvalidItem`]); nothing of them
    /// was added.
    pub invalid_skipped: u32,
    /// Logins added.
    pub added: u32,
    /// Notes, cards, identities and SSH keys added.
    pub other_added: u32,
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
        let bundle = ImportBundle {
            collections: Vec::new(),
            items: logins
                .into_iter()
                .map(|l| super::ImportItem {
                    data: ItemData::Login(l),
                    collections: Vec::new(),
                })
                .collect(),
        };
        self.import_bundle(bundle)
    }

    /// Adds every item of any kind, and the collections they join, in one write. Items get fresh
    /// ids; trash state is cleared, `favorite` is kept, `created_ms` is kept when in `(0, now]`
    /// (else now) and `modified_ms` is now. A passkey for an account the vault already holds is
    /// dropped, never overwritten or duplicated. An item that is an exact copy of a live one is
    /// not added again, so importing a file twice is safe. A collection named like a live one
    /// of this vault joins it; the others are created with fresh ids (never an imported
    /// Bitwarden id). An item over an API limit is skipped and counted.
    ///
    /// # Errors
    /// [`Error::ReadOnly`] on a read-only device, and the usual write errors.
    pub fn import_bundle(&mut self, bundle: ImportBundle) -> Result<ImportOutcome, Error> {
        self.require_edit()?;
        let mut out = ImportOutcome::default();
        if bundle.items.is_empty() && bundle.collections.is_empty() {
            return Ok(out);
        }
        let ImportBundle { collections, items } = bundle;
        let logins = items;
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
            .filter(|e| e.item.data.trashed_ms().is_none())
            .map(|e| fingerprint_item(&e.item.data))
            .collect();
        let now = now_ms();
        let mut ids = Vec::with_capacity(logins.len());
        let mut other = 0usize;
        let mut created_collections = Vec::new();
        let mut failed = None;
        // Resolve every imported collection once, up front: an empty Bitwarden folder is kept too.
        let mut resolved: Vec<Option<Option<[u8; 16]>>> = vec![None; collections.len()];
        for (i, c) in collections.iter().enumerate() {
            match self.resolve_import_collection(c, now) {
                Ok(Some((cid, created))) => {
                    if created {
                        out.collections_added += 1;
                        created_collections.push(cid);
                    }
                    resolved[i] = Some(Some(cid));
                }
                Ok(None) => {
                    out.collections_skipped += 1;
                    resolved[i] = Some(None);
                }
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let logins = if failed.is_some() { Vec::new() } else { logins };
        for item in logins {
            let mut data = item.data;
            if data.normalize_and_check().is_err() {
                out.invalid_skipped += 1;
                continue;
            }
            data.set_times(
                if data.created_ms() <= 0 || data.created_ms() > now {
                    now
                } else {
                    data.created_ms()
                },
                now,
                None,
            );
            if let ItemData::Login(login) = &mut data
                && let Some(p) = &login.passkey
                && !seen.insert((p.rp_id.clone(), p.user_handle.clone()))
            {
                login.passkey = None;
                out.passkeys_already_present += 1;
            }
            // An exact copy with nothing new (its passkey, if any, was already present).
            let has_passkey = matches!(&data, ItemData::Login(l) if l.passkey.is_some());
            if !same.insert(fingerprint_item(&data)) && !has_passkey {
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
            let mut writes = fields::writes_for_new_item(&data);
            // Memberships: resolve each imported collection once, then write `m(c): true`.
            let mut joined: Vec<[u8; 16]> = Vec::new();
            for &ci in item
                .collections
                .iter()
                .take(super::collections::MAX_MEMBERSHIPS)
            {
                let Some(slot) = resolved.get(ci) else {
                    continue;
                };
                if let Some(Some(cid)) = slot
                    && !joined.contains(cid)
                {
                    joined.push(*cid);
                }
            }
            for cid in &joined {
                let f = fields::membership_field(cid);
                if !writes.iter().any(|(k, _)| *k == f) {
                    writes.push((f, Value::Bool(true)));
                }
            }
            if let Err(e) = self.engine.put(id, writes, engine_ms()) {
                failed = Some(Error::from(e));
                break;
            }
            if !matches!(data, ItemData::Login(_)) {
                other += 1;
            }
            ids.push(id);
        }
        let r = self.commit();
        for id in ids.iter().chain(&created_collections) {
            self.refresh(id);
        }
        if let Some(e) = failed {
            return Err(e);
        }
        r?;
        out.other_added = u32::try_from(other).unwrap_or(u32::MAX);
        out.added = u32::try_from(ids.len() - other).unwrap_or(u32::MAX);
        Ok(out)
    }

    /// The vault's collection an imported one maps to: a live one with the same name, else a new
    /// one (`true` in the result). `None` when its name is empty or the vault holds 500.
    fn resolve_import_collection(
        &mut self,
        c: &Collection,
        now: i64,
    ) -> Result<Option<([u8; 16], bool)>, Error> {
        let name: String = c.name.trim().chars().take(MAX_COLLECTION_NAME).collect();
        if name.is_empty() {
            return Ok(None);
        }
        if let Some((id, _)) = self
            .collections
            .iter()
            .filter(|(_, x)| x.trashed_ms.is_none() && x.name == name)
            .min_by_key(|(id, _)| **id)
        {
            return Ok(Some((*id, false)));
        }
        if self.collections.len() >= super::collections::MAX_COLLECTIONS {
            return Ok(None);
        }
        let mut id = random_bytes::<16>()?;
        for _ in 0..16 {
            let m = fields::membership_field(&id);
            if !self.collection_by_m.contains_key(&m) && !self.purged_by_m.contains_key(&m) {
                break;
            }
            id = random_bytes::<16>()?;
        }
        let mut n = Collection::new(&name);
        n.icon.clone_from(&c.icon);
        n.color.clone_from(&c.color);
        n.created_ms = now;
        n.modified_ms = now;
        n.sort_key = self.next_sort_key()?;
        self.engine
            .put(id, fields::writes_for_new_collection(&n), engine_ms())?;
        // Refresh now: the next imported collection's sort key and name lookup must see it.
        self.refresh(&id);
        Ok(Some((id, true)))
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
