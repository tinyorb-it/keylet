//! Account history: the past values of an item's fields, read-only (ADR 0003 §4).
//!
//! The sync engine already keeps, for every field with an id of 16 or more, the 32 newest
//! replaced writes next to the winner. This module only reads them. Restoring a value is not a
//! special operation: the caller writes the old value back with [`UnlockedVault::update`], which
//! authors an ordinary edit (and so pushes the value it replaces into history in turn).
//!
//! A child module of `vault` so it can see the engine and the item view.

use super::UnlockedVault;
use crate::Error;
use crate::fields::id;
use keylet_cbor::Value;
use keylet_crypto::DeviceId;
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
        let state = self.engine.item(item).ok_or(Error::NotFound)?;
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
                    device: w.device,
                    device_name: names.get(&w.device).cloned(),
                    this_device: w.device == me,
                });
            }
        }
        Ok(out)
    }
}
