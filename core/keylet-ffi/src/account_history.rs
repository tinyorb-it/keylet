//! Account history and the generator history over the FFI (round 8 #35, #26).
//!
//! Kept apart from `lib.rs` so it merges cleanly. Read-only for account history: restoring a
//! value is an ordinary `update` made by the app.

use crate::{KeyletError, KeyletVault, hex_id, parse_id};
use keylet_vault::{GeneratorKind, HistoryEntry, HistoryField};

/// A login field that keeps history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HistoryFieldRecord {
    Title,
    Username,
    Password,
    Urls,
    Notes,
    Totp,
}

impl From<HistoryFieldRecord> for HistoryField {
    fn from(f: HistoryFieldRecord) -> Self {
        match f {
            HistoryFieldRecord::Title => Self::Title,
            HistoryFieldRecord::Username => Self::Username,
            HistoryFieldRecord::Password => Self::Password,
            HistoryFieldRecord::Urls => Self::Urls,
            HistoryFieldRecord::Notes => Self::Notes,
            HistoryFieldRecord::Totp => Self::Totp,
        }
    }
}

impl From<HistoryField> for HistoryFieldRecord {
    fn from(f: HistoryField) -> Self {
        match f {
            HistoryField::Title => Self::Title,
            HistoryField::Username => Self::Username,
            HistoryField::Password => Self::Password,
            HistoryField::Urls => Self::Urls,
            HistoryField::Notes => Self::Notes,
            HistoryField::Totp => Self::Totp,
        }
    }
}

/// One past value of one field, with when and where it was written. The value is a secret for
/// the password and one-time-code fields; the UI masks those until asked.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryEntryRecord {
    pub field: HistoryFieldRecord,
    /// Empty when the field had been cleared. For `Urls`, every address, one per line.
    pub value: String,
    /// When the value was written, Unix milliseconds.
    pub at_ms: i64,
    /// The write's full clock value. With `device_id` it names the write for
    /// `remove_history_value_and_older`.
    pub write_hlc: u64,
    /// The writing device's id, 32 lowercase hex characters.
    pub device_id: String,
    pub device_name: Option<String>,
    pub this_device: bool,
}

impl std::fmt::Debug for HistoryEntryRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HistoryEntryRecord { [redacted] }")
    }
}

impl From<HistoryEntry> for HistoryEntryRecord {
    fn from(e: HistoryEntry) -> Self {
        Self {
            field: e.field.into(),
            value: e.value,
            at_ms: i64::try_from(e.at_ms).unwrap_or(i64::MAX),
            write_hlc: e.write_hlc,
            device_id: hex_id(&e.device),
            device_name: e.device_name,
            this_device: e.this_device,
        }
    }
}

/// What a generated value was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GeneratorKindRecord {
    Password,
    Passphrase,
}

impl From<GeneratorKindRecord> for GeneratorKind {
    fn from(k: GeneratorKindRecord) -> Self {
        match k {
            GeneratorKindRecord::Password => Self::Password,
            GeneratorKindRecord::Passphrase => Self::Passphrase,
        }
    }
}

impl From<GeneratorKind> for GeneratorKindRecord {
    fn from(k: GeneratorKind) -> Self {
        match k {
            GeneratorKind::Password => Self::Password,
            GeneratorKind::Passphrase => Self::Passphrase,
        }
    }
}

/// One remembered generated value.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct GeneratorEntryRecord {
    pub value: String,
    /// When it was recorded, Unix milliseconds.
    pub at_ms: i64,
    pub kind: GeneratorKindRecord,
}

impl std::fmt::Debug for GeneratorEntryRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GeneratorEntryRecord { [redacted] }")
    }
}

#[uniffi::export]
impl KeyletVault {
    /// The past values of a login's title, username, password, addresses, notes and
    /// one-time-code secret: grouped by field in reading order, newest first within a field, at
    /// most 32 per field (ADR 0003 §4). The current value is not included. Read-only; to restore
    /// a value, call `update` with it.
    pub fn item_history(&self, id: String) -> Result<Vec<HistoryEntryRecord>, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| Ok(v.item_history(&raw)?.into_iter().map(Into::into).collect()))
    }

    /// The last 50 generated values this device remembers, newest first. Local to this device:
    /// never synced, never exported.
    pub fn generator_history(&self) -> Result<Vec<GeneratorEntryRecord>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(v.generator_history()?
                .into_iter()
                .map(|e| GeneratorEntryRecord {
                    value: e.value.clone(),
                    at_ms: e.at_ms,
                    kind: e.kind.into(),
                })
                .collect())
        })
    }

    /// Remember a value the person copied or used (not every slider tick). A value already in
    /// the list moves to the top.
    pub fn record_generated(
        &self,
        value: String,
        kind: GeneratorKindRecord,
    ) -> Result<(), KeyletError> {
        self.with_unlocked(|v| v.record_generated(&value, kind.into()))
    }

    /// Forget every remembered generated value.
    pub fn clear_generator_history(&self) -> Result<(), KeyletError> {
        self.with_unlocked(|v| v.clear_generator_history())
    }

    /// Deletes every replaced value from the history of every item (ADR 0010 C). Current
    /// values stay. Needs the master password: a wrong one is `WrongPassword` and counts
    /// toward the same back-off as unlocking (`TooManyAttempts`). Other devices apply it when
    /// they next sync, if they run this version or later.
    pub fn delete_account_history(&self, password: String) -> Result<(), KeyletError> {
        self.with_unlocked(|v| v.purge_history_all(&password))
    }

    /// Like `delete_account_history` for the given items (1 to 1 024 ids, 32 hex characters
    /// each).
    pub fn delete_item_history(
        &self,
        password: String,
        ids: Vec<String>,
    ) -> Result<(), KeyletError> {
        let raw = ids
            .iter()
            .map(|i| parse_id(i))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_unlocked(|v| v.purge_history_items(&password, &raw))
    }

    /// "Remove this and older values" (ADR 0010 D): removes the value named by an
    /// `item_history` entry (`field`, `write_hlc`, `device_id`) and every older value of that
    /// field, including copies made by a restore. Other fields, other items and the current
    /// value stay. Needs the master password.
    pub fn remove_history_value_and_older(
        &self,
        password: String,
        id: String,
        field: HistoryFieldRecord,
        write_hlc: u64,
        device_id: String,
    ) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        let device = parse_id(&device_id)?;
        self.with_unlocked(|v| {
            v.purge_history_value(&password, &raw, field.into(), (write_hlc, device))
        })
    }

    /// "Save account history": a vault-wide setting, synced to every device (ADR 0010 B).
    /// On unless some device turned it off.
    pub fn account_history_enabled(&self) -> Result<bool, KeyletError> {
        self.with_unlocked(|v| Ok(v.account_history_enabled()))
    }

    /// Turns "Save account history" on or off for the whole vault. Off: values written from
    /// now on (on devices with this version) are not kept once replaced; history already kept
    /// stays. Devices that have not updated keep recording until they do.
    pub fn set_account_history(&self, on: bool) -> Result<(), KeyletError> {
        self.with_unlocked(|v| v.set_account_history(on))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfClass, LoginInput, new_vault_id};
    use std::sync::Arc;

    fn make() -> (tempfile::TempDir, Arc<KeyletVault>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
        let v = KeyletVault::create(
            path,
            "correct horse".into(),
            KdfClass::Constrained,
            vec![7u8; 96],
            new_vault_id().unwrap(),
            None,
        )
        .unwrap();
        (dir, v)
    }

    fn input(password: &str, username: &str) -> LoginInput {
        LoginInput {
            title: "Site".into(),
            username: username.into(),
            password: password.into(),
            urls: vec!["https://example.com".into()],
            notes: String::new(),
            totp: None,
            favorite: false,
        }
    }

    #[test]
    fn account_history_switch_over_ffi() {
        let (_d, v) = make();
        assert!(v.account_history_enabled().unwrap());
        let id = v.add(input("pw0", "me")).unwrap();
        v.update(id.clone(), input("pw1", "me")).unwrap();
        v.set_account_history(false).unwrap();
        assert!(!v.account_history_enabled().unwrap());
        v.update(id.clone(), input("pw2", "me")).unwrap();
        v.update(id.clone(), input("pw3", "me")).unwrap();
        let pw: Vec<_> = v
            .item_history(id)
            .unwrap()
            .into_iter()
            .filter(|e| e.field == HistoryFieldRecord::Password)
            .map(|e| e.value)
            .collect();
        assert_eq!(pw, ["pw1", "pw0"]);
        // The settings item is never listed.
        assert_eq!(v.list().unwrap().len(), 1);
        v.set_account_history(true).unwrap();
        assert!(v.account_history_enabled().unwrap());
    }

    #[test]
    fn item_history_maps_fields_values_and_devices() {
        let (_d, v) = make();
        let id = v.add(input("pw0", "me")).unwrap();
        assert!(v.item_history(id.clone()).unwrap().is_empty());
        v.update(id.clone(), input("pw1", "me")).unwrap();
        v.update(id.clone(), input("pw2", "me2")).unwrap();
        let h = v.item_history(id.clone()).unwrap();
        let pw: Vec<_> = h
            .iter()
            .filter(|e| e.field == HistoryFieldRecord::Password)
            .map(|e| e.value.as_str())
            .collect();
        assert_eq!(pw, ["pw1", "pw0"]);
        let user = h
            .iter()
            .find(|e| e.field == HistoryFieldRecord::Username)
            .unwrap();
        assert_eq!(user.value, "me");
        assert!(user.this_device && user.at_ms > 1_700_000_000_000);
        assert_eq!(user.device_id.len(), 32);
        assert!(!format!("{h:?}").contains("pw1"));
        // Restore = an ordinary update with the old value.
        v.update(id.clone(), input("pw0", "me2")).unwrap();
        assert_eq!(v.get(id.clone()).unwrap().password, "pw0");
        let after: Vec<_> = v
            .item_history(id)
            .unwrap()
            .into_iter()
            .filter(|e| e.field == HistoryFieldRecord::Password)
            .map(|e| e.value)
            .collect();
        assert_eq!(after, ["pw2", "pw1", "pw0"]);
    }

    fn pw_values(v: &KeyletVault, id: &str) -> Vec<String> {
        v.item_history(id.into())
            .unwrap()
            .into_iter()
            .filter(|e| e.field == HistoryFieldRecord::Password)
            .map(|e| e.value)
            .collect()
    }

    #[test]
    fn deleting_history_asks_for_the_master_password() {
        let (_d, v) = make();
        let id = v.add(input("pw0", "me")).unwrap();
        let other = v.add(input("o0", "me")).unwrap();
        for p in ["pw1", "pw2", "pw3"] {
            v.update(id.clone(), input(p, "me")).unwrap();
        }
        v.update(other.clone(), input("o1", "me")).unwrap();
        // A wrong password deletes nothing.
        assert!(matches!(
            v.delete_account_history("nope".into()),
            Err(KeyletError::WrongPassword)
        ));
        assert_eq!(pw_values(&v, &id), ["pw2", "pw1", "pw0"]);
        // D: the entry the person picked names the write; older values go with it.
        let pw1 = v
            .item_history(id.clone())
            .unwrap()
            .into_iter()
            .find(|e| e.value == "pw1")
            .unwrap();
        v.remove_history_value_and_older(
            "correct horse".into(),
            id.clone(),
            pw1.field,
            pw1.write_hlc,
            pw1.device_id.clone(),
        )
        .unwrap();
        assert_eq!(pw_values(&v, &id), ["pw2"]);
        assert!(matches!(
            v.remove_history_value_and_older(
                "correct horse".into(),
                id.clone(),
                pw1.field,
                pw1.write_hlc,
                pw1.device_id,
            ),
            Err(KeyletError::NotFound)
        ));
        // C for one item, then for all.
        v.delete_item_history("correct horse".into(), vec![id.clone()])
            .unwrap();
        assert!(pw_values(&v, &id).is_empty());
        assert_eq!(pw_values(&v, &other), ["o0"]);
        v.delete_account_history("correct horse".into()).unwrap();
        assert!(pw_values(&v, &other).is_empty());
        assert_eq!(v.get(other).unwrap().password, "o1");
        assert!(matches!(
            v.delete_item_history("correct horse".into(), vec!["zz".into()]),
            Err(KeyletError::InvalidInput { .. })
        ));
    }

    #[test]
    fn item_history_errors() {
        let (_d, v) = make();
        assert!(matches!(
            v.item_history("zz".into()),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            v.item_history("00000000000000000000000000000000".into()),
            Err(KeyletError::NotFound)
        ));
        v.lock().unwrap();
        assert!(matches!(
            v.item_history("00000000000000000000000000000000".into()),
            Err(KeyletError::Locked)
        ));
    }

    #[test]
    fn generator_history_records_clears_and_caps() {
        let (_d, v) = make();
        assert!(v.generator_history().unwrap().is_empty());
        v.record_generated("first".into(), GeneratorKindRecord::Password)
            .unwrap();
        v.record_generated("a b c".into(), GeneratorKindRecord::Passphrase)
            .unwrap();
        let h = v.generator_history().unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].value, "a b c");
        assert_eq!(h[0].kind, GeneratorKindRecord::Passphrase);
        assert!(!format!("{h:?}").contains("a b c"));
        for i in 0..60 {
            v.record_generated(format!("p{i}"), GeneratorKindRecord::Password)
                .unwrap();
        }
        assert_eq!(v.generator_history().unwrap().len(), 50);
        v.clear_generator_history().unwrap();
        assert!(v.generator_history().unwrap().is_empty());
    }

    #[test]
    fn generator_history_is_not_an_item() {
        let (_d, v) = make();
        v.record_generated("secret-gen".into(), GeneratorKindRecord::Password)
            .unwrap();
        assert!(v.list().unwrap().is_empty());
    }
}
