//! Vault-level passkey operations: the authenticator in `keylet-passkey` plus where the passkeys
//! live (login field 22, `docs/CRYPTO.md` §12).

use crate::vault::now_ms;
use crate::{Error, Login, UnlockedVault};
use keylet_cbor::Value;
use keylet_passkey::{Assertion, Caller, CreateRequest, Passkey, Registration, check_rp_id};

/// A stored passkey a caller may choose from. Carries no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCandidate {
    /// The login holding the passkey.
    pub item_id: [u8; 16],
    /// The credential ID.
    pub credential_id: Vec<u8>,
    /// The login's title.
    pub title: String,
    /// The user name stored with the passkey.
    pub user_name: String,
    /// The user display name stored with the passkey.
    pub user_display_name: String,
}

/// A stored passkey's public facts for an OS credential list. Carries no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyDirectoryEntry {
    /// The relying party.
    pub rp_id: String,
    /// The RP's user handle (sent to the RP in every assertion; not secret).
    pub user_handle: Vec<u8>,
    /// The user name stored with the passkey.
    pub user_name: String,
    /// The user display name stored with the passkey.
    pub user_display_name: String,
    /// The credential ID.
    pub credential_id: Vec<u8>,
}

impl UnlockedVault {
    /// Ids and passkey-bearing logins that are not in the trash.
    fn live_logins(&self) -> Vec<([u8; 16], &Login)> {
        self.list()
            .into_iter()
            .filter(|s| !s.trashed)
            .filter_map(|s| {
                let l = self.get(&s.id).ok()?.as_login()?;
                Some((s.id, l))
            })
            .collect()
    }

    /// The passkeys that can answer a request for `rp_id`: live logins whose passkey is for the
    /// normalized RP ID and, when `allow` is not empty, whose credential ID is in it. Sorted by
    /// title, then user name.
    ///
    /// The RP ID check runs first, so a page cannot learn which accounts exist for another site.
    ///
    /// # Errors
    /// [`Error::Passkey`] when `caller` may not use `rp_id`.
    pub fn passkey_candidates(
        &self,
        caller: &Caller,
        rp_id: &str,
        allow: &[Vec<u8>],
    ) -> Result<Vec<PasskeyCandidate>, Error> {
        let rp = check_rp_id(caller, rp_id)?;
        let mut out: Vec<PasskeyCandidate> = self
            .live_logins()
            .into_iter()
            .filter_map(|(id, l)| {
                let p = l.passkey.as_ref().filter(|p| p.rp_id == rp)?;
                (allow.is_empty() || allow.contains(&p.credential_id)).then(|| PasskeyCandidate {
                    item_id: id,
                    credential_id: p.credential_id.clone(),
                    title: l.title.clone(),
                    user_name: p.user_name.clone(),
                    user_display_name: p.user_display_name.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| (&a.title, &a.user_name).cmp(&(&b.title, &b.user_name)));
        Ok(out)
    }

    /// Every live passkey's public facts, for an OS credential list (the Windows plugin's
    /// `WebAuthNPluginAuthenticatorAddCredentials`, which requires the user handle). No key
    /// material and no RP ID check: the caller is the app itself, not a web page.
    pub fn passkey_directory(&self) -> Vec<PasskeyDirectoryEntry> {
        self.live_logins()
            .into_iter()
            .filter_map(|(_, l)| {
                let p = l.passkey.as_ref()?;
                Some(PasskeyDirectoryEntry {
                    rp_id: p.rp_id.clone(),
                    user_handle: p.user_handle.clone(),
                    user_name: p.user_name.clone(),
                    user_display_name: p.user_display_name.clone(),
                    credential_id: p.credential_id.clone(),
                })
            })
            .collect()
    }

    /// Creates a passkey and stores it on a login; returns that login's id and the registration
    /// data for the relying party.
    ///
    /// The target login is `attach_to` (it must be a live login and must not hold a passkey for
    /// another account), else the live login already holding a passkey for the same
    /// `(rp_id, user_handle)` (the same account is overwritten), else a new login titled
    /// `rp_name` (or the RP ID) with the user name and `https://<rp_id>`. Afterwards no other
    /// live login holds a passkey for that account.
    ///
    /// # Errors
    /// [`Error::Passkey`] for the authenticator's refusals, [`Error::PasskeyExcluded`] when a
    /// credential in `exclude` is already stored for the RP, [`Error::NotFound`] for a bad
    /// `attach_to`, [`Error::PasskeyOccupied`], and the usual write errors (for example
    /// [`Error::ReadOnly`]).
    pub fn passkey_register(
        &mut self,
        caller: &Caller,
        req: &CreateRequest,
        rp_name: &str,
        exclude: &[Vec<u8>],
        attach_to: Option<[u8; 16]>,
    ) -> Result<([u8; 16], Registration), Error> {
        let rp = check_rp_id(caller, req.rp_id)?;
        let same_account = |p: &Passkey| p.rp_id == rp && p.user_handle == req.user_handle;

        let live = self.live_logins();
        if live.iter().any(|(_, l)| {
            l.passkey
                .as_ref()
                .is_some_and(|p| p.rp_id == rp && exclude.contains(&p.credential_id))
        }) {
            return Err(Error::PasskeyExcluded);
        }
        let target = match attach_to {
            Some(id) => {
                let (_, l) = live.iter().find(|(i, _)| *i == id).ok_or(Error::NotFound)?;
                // A field-22 value this version can't decode (kept in `extra`) is someone's
                // passkey too: never overwrite it.
                let unknown_passkey = l
                    .extra
                    .iter()
                    .any(|(k, v)| *k == crate::fields::id::PASSKEY && !matches!(v, Value::Null));
                if unknown_passkey || l.passkey.as_ref().is_some_and(|p| !same_account(p)) {
                    return Err(Error::PasskeyOccupied);
                }
                Some(id)
            }
            None => live
                .iter()
                .find(|(_, l)| l.passkey.as_ref().is_some_and(same_account))
                .map(|(i, _)| *i),
        };
        let others: Vec<[u8; 16]> = live
            .iter()
            .filter(|(i, l)| Some(*i) != target && l.passkey.as_ref().is_some_and(same_account))
            .map(|(i, _)| *i)
            .collect();
        drop(live);

        let (passkey, registration) = keylet_passkey::create(caller, req, now_ms())?;
        let id = if let Some(id) = target {
            let mut l = self.get(&id)?.as_login().cloned().ok_or(Error::Corrupt)?;
            l.passkey = Some(passkey);
            self.update(&id, l)?;
            id
        } else {
            let title = if rp_name.trim().is_empty() {
                rp.as_str()
            } else {
                rp_name
            };
            let mut l = Login::new(title, req.user_name, "");
            l.urls = vec![format!("https://{rp}")];
            l.passkey = Some(passkey);
            self.add(l)?
        };
        for other in others {
            self.passkey_remove(&other)?;
        }
        Ok((id, registration))
    }

    /// Signs an assertion with the passkey on login `item_id`. Does not write, so it works on a
    /// read-only vault.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the item is not a live login with a passkey; [`Error::Passkey`]
    /// for the authenticator's refusals (RP check, user verification, wrong relying party).
    pub fn passkey_assert(
        &self,
        caller: &Caller,
        rp_id: &str,
        item_id: &[u8; 16],
        client_data_hash: [u8; 32],
        user_verified: bool,
        uv_required: bool,
    ) -> Result<Assertion, Error> {
        let login = self
            .get(item_id)?
            .as_login()
            .filter(|l| l.trashed_ms.is_none())
            .ok_or(Error::NotFound)?;
        let passkey = login.passkey.as_ref().ok_or(Error::NotFound)?;
        Ok(keylet_passkey::get(
            caller,
            rp_id,
            passkey,
            client_data_hash,
            user_verified,
            uv_required,
        )?)
    }

    /// Removes the passkey from a login (the login itself stays).
    ///
    /// # Errors
    /// [`Error::NotFound`] when there is no such login or it holds no passkey.
    pub fn passkey_remove(&mut self, item_id: &[u8; 16]) -> Result<(), Error> {
        let mut l = self
            .get(item_id)?
            .as_login()
            .cloned()
            .ok_or(Error::NotFound)?;
        if l.passkey.take().is_none() {
            return Err(Error::NotFound);
        }
        self.update(item_id, l)
    }
}
