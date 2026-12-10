//! Account history: the past values of an item's fields, read-only (ADR 0003 §4).
//!
//! The sync engine already keeps, for every field with an id of 16 or more, the 32 newest
//! replaced writes next to the winner. This module only reads them. Restoring a value is not a
//! special operation: the caller writes the old value back with [`UnlockedVault::update`], which
//! authors an ordinary edit (and so pushes the value it replaces into history in turn).
//!
//! A child module of `vault` so it can see the engine and the item view.

use super::{UnlockedVault, engine_ms};
use crate::Error;
use crate::fields::id;
use keylet_cbor::Value;
use keylet_crypto::AdminKey;
use keylet_crypto::DeviceId;
use keylet_sync::{
    Engine, HistoryPolicy, Hlc, MAX_PURGE_ITEMS, PurgeScope, SETTING_ACCOUNT_HISTORY,
    SETTINGS_ITEM_ID, SETTINGS_ITEM_TYPE,
};
use std::collections::HashMap;

/// A login field that keeps history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryField {
    /// The title.
    Title,
    /// The username.
    Username,
    /// The password.
    Password,
    /// The addresses. A value is every address, one per line.
    Urls,
    /// The notes.
    Notes,
    /// The one-time-code secret.
    Totp,
}

impl HistoryField {
    /// Every field with history, in the order a person reads a login.
    pub const ALL: [HistoryField; 6] = [
        HistoryField::Title,
        HistoryField::Username,
        HistoryField::Password,
        HistoryField::Urls,
        HistoryField::Notes,
        HistoryField::Totp,
    ];

    fn field_id(self) -> u64 {
        match self {
            Self::Title => id::TITLE,
            Self::Username => id::USERNAME,
            Self::Password => id::PASSWORD,
            Self::Urls => id::URLS,
            Self::Notes => id::NOTES,
            Self::Totp => id::TOTP,
        }
    }
}

/// One past value of a field. The value is a secret: it never appears in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Which field it belonged to.
    pub field: HistoryField,
    /// The old value. Empty when the field was cleared. For [`HistoryField::Urls`] every
    /// address, one per line.
    pub value: String,
    /// When this value was written (Unix ms, from the write's hybrid logical clock).
    pub at_ms: u64,
    /// The write's full hybrid logical clock value. With `device` it names the write, for
    /// [`UnlockedVault::purge_history_value`].
    pub write_hlc: u64,
    /// The device that wrote it.
    pub device: DeviceId,
    /// That device's name, when the registry knows one.
    pub device_name: Option<String>,
    /// The write came from this device.
    pub this_device: bool,
}

impl core::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("field", &self.field)
            .field("at_ms", &self.at_ms)
            .field("value", &"[redacted]")
            .finish_non_exhaustive()
    }
}

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some(String::new()),
        Value::Text(s) => Some(s.clone()),
        Value::Array(a) => Some(
            a.iter()
                .filter_map(|x| match x {
                    Value::Text(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => None,
    }
}

impl UnlockedVault {
    /// The past values of an item's title, username, password, addresses, notes and
    /// one-time-code secret: grouped by field in reading order, newest first within a field,
    /// at most 32 per field. The current value is not included. Read-only.
    ///
    /// A trashed item still has history. An unknown or deleted item is [`Error::NotFound`].
    pub fn item_history(&self, item: &[u8; 16]) -> Result<Vec<HistoryEntry>, Error> {
        if !self.items.contains_key(item) {
            return Err(Error::NotFound);
        }
        let state = self.item_state(item).ok_or(Error::NotFound)?;
        let me = *self.engine.device_id();
        let names: HashMap<DeviceId, String> = self
            .devices()
            .into_iter()
            .filter_map(|d| d.meta.map(|m| (d.id, m.name)))
            .collect();
        let mut out = Vec::new();
        for field in HistoryField::ALL {
            let Some(reg) = state.field(field.field_id()) else {
                continue;
            };
            for w in reg.history() {
                let Some(value) = text_of(w.value.get()) else {
                    continue;
                };
                out.push(HistoryEntry {
                    field,
                    value,
                    at_ms: w.hlc.ms(),
                    write_hlc: w.hlc.0,
                    device: w.device,
                    device_name: names.get(&w.device).cloned(),
                    this_device: w.device == me,
                });
            }
        }
        Ok(out)
    }

    /// Deletes every replaced value from the history of every item (ADR 0010 C): the values
    /// that were already replaced when this runs. Current values stay, and so does the value
    /// that was current right now, as history once it is replaced. Needs the master password
    /// (checked like an unlock: a wrong one counts toward the back-off). Other devices apply
    /// it when they next sync, if they run this version or later.
    pub fn purge_history_all(&mut self, password: &str) -> Result<(), Error> {
        self.purge_history_with(
            password,
            PurgeScope::All { floor: Hlc(0) },
            |e, admin, now| e.history_purge_all(admin, now),
        )
    }

    /// Like [`UnlockedVault::purge_history_all`] for the named items (1 to 1 024).
    pub fn purge_history_items(&mut self, password: &str, items: &[[u8; 16]]) -> Result<(), Error> {
        if items.is_empty() || items.len() > MAX_PURGE_ITEMS {
            return Err(Error::InvalidItem("history purge items"));
        }
        if items.iter().any(|i| !self.items.contains_key(i)) {
            return Err(Error::NotFound);
        }
        let mut ids = items.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.contains(&SETTINGS_ITEM_ID) {
            return Err(Error::InvalidItem("history purge items"));
        }
        let scope = PurgeScope::Items {
            floor: Hlc(0),
            ids: ids.clone(),
        };
        self.purge_history_with(password, scope, move |e, admin, now| {
            e.history_purge_items(&ids, admin, now)
        })
    }

    /// Removes one past value of one field and every older value of that field (ADR 0010 D).
    /// `write` is the `(write_hlc, device)` of a [`HistoryEntry`]; every copy of the same
    /// value in that field's history goes with it, including copies made by a restore. Other
    /// fields, other items and the current value are not touched. Needs the master password.
    pub fn purge_history_value(
        &mut self,
        password: &str,
        item: &[u8; 16],
        field: HistoryField,
        write: (u64, DeviceId),
    ) -> Result<(), Error> {
        if !self.items.contains_key(item) {
            return Err(Error::NotFound);
        }
        let field_id = field.field_id();
        let reg = self
            .item_state(item)
            .and_then(|s| s.field(field_id))
            .ok_or(Error::NotFound)?;
        let chosen = reg
            .history()
            .iter()
            .find(|w| w.hlc.0 == write.0 && w.device == write.1)
            .ok_or(Error::NotFound)?;
        let value = text_of(chosen.value.get());
        // The newest history write holding the same value: older copies go with it.
        let newest = reg
            .history()
            .iter()
            .find(|w| text_of(w.value.get()) == value)
            .map_or_else(|| chosen.id(), |w| w.id());
        let item = *item;
        let scope = PurgeScope::Field {
            floor: newest,
            item,
            field: field_id,
        };
        self.purge_history_with(password, scope, move |e, admin, now| {
            e.history_purge_field(item, field_id, newest, admin, now)
        })
    }

    /// Checks the master password (counting a wrong one toward the back-off), opens the admin
    /// key for the one call, authors the purge and saves it. Once crossed (ADR 0013 build note
    /// 3e-4) the purge is `scope` on the q-chain under its ASKq; before, `author` on the old
    /// engine under the old admin key.
    fn purge_history_with(
        &mut self,
        password: &str,
        scope: PurgeScope,
        author: impl FnOnce(&mut Engine, &AdminKey, u64) -> Result<Vec<u8>, keylet_sync::Error>,
    ) -> Result<(), Error> {
        self.require_edit()?;
        if self.q_routed() {
            drop(self.check_password(password)?);
            self.q_history_purge(password, scope)?;
            return self.commit();
        }
        let mkey = self.check_password(password)?;
        let admin = super::open_admin(&self.meta, &mkey)?;
        drop(mkey);
        let authored = author(&mut self.engine, &admin, engine_ms());
        drop(admin);
        authored?;
        self.commit()
    }

    /// "Save account history", a vault-wide setting synced to every device (ADR 0010 B).
    /// On unless a device turned it off.
    pub fn account_history_enabled(&self) -> bool {
        if self.q_routed() {
            // ADR 0013 build note 3e-4: once crossed, the chain's settings item decides.
            return HistoryPolicy::from_settings(self.item_state(&SETTINGS_ITEM_ID)).is_on();
        }
        self.engine.history_policy().is_on()
    }

    /// Turns "Save account history" on or off for the whole vault. Off: a value written from
    /// now on, on any device that has this version, is not kept once it is replaced. History
    /// kept before stays (deleting it is a separate, password-protected step). Devices that
    /// have not updated keep recording until they do. Any device that can edit may change it;
    /// setting the current value writes nothing.
    pub fn set_account_history(&mut self, on: bool) -> Result<(), Error> {
        self.require_edit()?;
        if self.account_history_enabled() == on {
            return Ok(());
        }
        self.put_item(
            SETTINGS_ITEM_ID,
            vec![
                (0, Value::Int(SETTINGS_ITEM_TYPE)),
                (SETTING_ACCOUNT_HISTORY, Value::Bool(on)),
            ],
            engine_ms(),
        )?;
        self.commit()?;
        if self.account_history_enabled() == on {
            Ok(())
        } else {
            // Only a purged settings item (no client offers that) ignores the write.
            Err(Error::Corrupt)
        }
    }
}
