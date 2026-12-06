//! `AppState`: everything the commands do, with no window or Tauri types in it (windows are behind
//! [`Shell`]). Commands in `commands.rs` are thin wrappers, so this is what the tests exercise.

use crate::bridge::{Hub, HubUi, VaultSlot};
use crate::clip::Clip;
use crate::dto::{
    self, DeviceInfo, ExtDevice, Field, GeneratorKind, GeneratorRow, HistoryRow, ImportPreview,
    ImportResult, ItemDetail, ItemDraft, ItemHistory, ItemSummary, NmBrowser, Page,
    PassphraseOptions, PasswordOptions, QuickMethodId, QuickMethodInfo, RecoveryKit, Strength,
    TotpCode, VaultState, VaultStatus,
};
use crate::error::{ApiError, ApiResult};
use crate::files;
use crate::pair::{self, PairHost};
use crate::plugin::{PluginRegistry, SystemRegistry};
use crate::quick;
use crate::settings::{Settings, SettingsPatch};
use crate::shell::Shell;
use crate::sync::{self, Driver, SyncHost, SyncStatus, Transport};
use keylet_ext_host::{BridgeCore, ExtStore, ServerConfig, ServerHandle, UsageStore};
use keylet_ffi::{
    self as core, DeviceMetaRecord, ExportFormat, KdfClass, KeyletError, KeyletVault, PendingImport,
};
use keylet_pair::code::WordCode;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// The browser extension's fixed ID (same file the extension build and `keylet-nm` read).
const EXTENSION_ID: &str = include_str!("../../../extension/extension-id.txt");
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 500;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The Argon2 class this device uses (the cheapest in tests).
fn kdf_class() -> KdfClass {
    if cfg!(test) {
        KdfClass::Constrained
    } else {
        KdfClass::Desktop
    }
}

fn platform_label() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "macOS"
    }
}

/// What this device tells the vault about itself (sealed under the vault key before it syncs).
fn device_meta() -> DeviceMetaRecord {
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Computer".to_owned());
    DeviceMetaRecord {
        name,
        platform: platform_label().to_owned(),
        model: "PC".to_owned(),
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct Ext {
    core: BridgeCore<VaultSlot, HubUi>,
    server: Option<ServerHandle>,
}

struct Pending {
    import: Arc<PendingImport>,
    skipped: u32,
}

/// Where the app keeps things. `vault_file` is `<dir>/vault.keyletdb` unless `--vault-path` (debug).
#[derive(Debug, Clone)]
pub struct Paths {
    pub vault_file: PathBuf,
    /// The vault file's folder: device keys, quick-unlock blobs and state, extension key and pairs.
    pub dir: PathBuf,
    pub settings_file: PathBuf,
    /// The sync server address (`sync.json`, next to the settings).
    pub sync_file: PathBuf,
}

impl Paths {
    pub fn new(vault_file: PathBuf, config_dir: &Path) -> Self {
        let dir = vault_file
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Self {
            vault_file,
            dir,
            settings_file: config_dir.join("settings.json"),
            sync_file: config_dir.join("sync.json"),
        }
    }
}

struct Inner {
    paths: Paths,
    slot: Arc<VaultSlot>,
    shell: Arc<dyn Shell>,
    hub: Arc<Hub>,
    settings: Mutex<Settings>,
    ext: Mutex<Option<Ext>>,
    imports: Mutex<HashMap<String, Pending>>,
    next_import: AtomicU64,
    /// Unix ms of the last command that needed the vault; the idle lock reads it.
    last_activity: AtomicI64,
    /// Unix ms of the last unlock: the clock of the "Stay unlocked 1/4/8 hours" choices.
    unlocked_at: AtomicI64,
    nm: Mutex<Option<Vec<NmBrowser>>>,
    sync: Mutex<Option<Arc<Driver>>>,
    pair: Mutex<Option<Arc<pair::Session>>>,
    plugin: Mutex<Arc<dyn PluginRegistry>>,
    /// One push of passkey metadata to Windows at a time.
    plugin_sync: Mutex<()>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    pub fn new(paths: Paths, shell: Arc<dyn Shell>) -> Self {
        let settings = Settings::load(&paths.settings_file);
        let hub = Arc::new(Hub::new(
            Arc::clone(&shell),
            Arc::new(Clip::default()),
            settings.clipboard_clear_seconds,
        ));
        let state = Self(Arc::new(Inner {
            paths,
            slot: Arc::new(VaultSlot::default()),
            shell,
            hub,
            settings: Mutex::new(settings),
            ext: Mutex::new(None),
            imports: Mutex::new(HashMap::new()),
            next_import: AtomicU64::new(1),
            last_activity: AtomicI64::new(now_ms()),
            unlocked_at: AtomicI64::new(now_ms()),
            nm: Mutex::new(None),
            sync: Mutex::new(None),
            pair: Mutex::new(None),
            plugin: Mutex::new(Arc::new(SystemRegistry)),
            plugin_sync: Mutex::new(()),
        }));
        // Logins and passkeys the extension writes sync and reach Windows' passkey list too.
        let weak = Arc::downgrade(&state.0);
        state.0.slot.set_on_write(Arc::new(move || {
            if let Some(i) = weak.upgrade() {
                let s = AppState(i);
                s.0.shell.emit("items-changed", serde_json::Value::Null);
                s.kick_sync();
                s.sync_passkeys_async();
            }
        }));
        state
    }

    pub fn shell(&self) -> &Arc<dyn Shell> {
        &self.0.shell
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.0.hub
    }

    pub fn settings(&self) -> Settings {
        self.0
            .settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn touch(&self) {
        self.0.last_activity.store(now_ms(), Ordering::Relaxed);
    }

    // ------------------------------------------------------------ vault handle

    /// The vault handle, opening the file on first use. `None` when there is no vault yet.
    fn handle(&self) -> ApiResult<Option<Arc<KeyletVault>>> {
        if let Some(v) = self.0.slot.handle() {
            return Ok(Some(v));
        }
        if !self.0.paths.vault_file.is_file() {
            return Ok(None);
        }
        let v = KeyletVault::open(self.0.paths.vault_file.to_string_lossy().into_owned())?;
        self.0.slot.set(Arc::clone(&v));
        Ok(Some(v))
    }

    fn handle_or_no_vault(&self) -> ApiResult<Arc<KeyletVault>> {
        self.handle()?
            .ok_or_else(|| ApiError::new("no_vault", "There is no vault yet."))
    }

    /// What the site-icon cache keys come from: this vault's id and its unlock secret. `None` while
    /// locked. (Not activity: icons loading in the background must not hold the idle lock off.)
    pub fn icon_key(&self) -> Option<(String, Zeroizing<[u8; 32]>)> {
        let v = self.handle().ok().flatten()?;
        if !v.is_unlocked() {
            return None;
        }
        let secret = Zeroizing::new(v.unlock_secret().ok()?);
        let key: [u8; 32] = secret.as_slice().try_into().ok()?;
        Some((v.vault_id().ok()?, Zeroizing::new(key)))
    }

    /// The vault, which must be unlocked. Counts as activity for the idle lock.
    fn open_vault(&self) -> ApiResult<Arc<KeyletVault>> {
        let v = self.handle()?.ok_or_else(ApiError::locked)?;
        if !v.is_unlocked() {
            return Err(ApiError::locked());
        }
        self.touch();
        Ok(v)
    }

    fn device_keys(&self, vault_id: &str) -> ApiResult<Zeroizing<Vec<u8>>> {
        files::load_or_create_device_keys(&self.0.paths.dir, vault_id)
    }

    fn unlocked_event(&self) {
        self.touch();
        self.0.unlocked_at.store(now_ms(), Ordering::Relaxed);
        self.sync_passkeys_async();
        self.invalidate_sync();
        self.kick_sync();
        if let Some(ext) = self
            .0
            .ext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ext.core.lock_changed(false);
        }
        self.0.shell.emit("vault-unlocked", serde_json::Value::Null);
    }

    // ------------------------------------------------------------ vault commands

    pub fn status(&self) -> ApiResult<VaultStatus> {
        let Some(v) = self.handle()? else {
            return Ok(VaultStatus {
                state: VaultState::None,
                vault_id: None,
                quick: Vec::new(),
                quick_needs_password: false,
                keyring_warning: false,
            });
        };
        let id = v.vault_id()?;
        let enabled = files::enabled_quick(&self.0.paths.dir, &id);
        // "Require master password after restart": the methods stay turned on but are not offered.
        let wait = !enabled.is_empty() && !self.quick_allowed(&id);
        let quick = if wait { Vec::new() } else { enabled };
        Ok(VaultStatus {
            quick_needs_password: wait,
            state: if v.is_unlocked() {
                VaultState::Unlocked
            } else {
                VaultState::Locked
            },
            keyring_warning: files::device_keys_in_file(&self.0.paths.dir, &id),
            vault_id: Some(id),
            quick,
        })
    }

    pub fn create_vault(&self, password: String) -> ApiResult<RecoveryKit> {
        let password = Zeroizing::new(password);
        if self.handle()?.is_some() || self.0.paths.vault_file.exists() {
            return Err(ApiError::new("vault_exists", "A vault already exists."));
        }
        if password.is_empty() {
            return Err(ApiError::bad_request("Choose a master password."));
        }
        std::fs::create_dir_all(&self.0.paths.dir)?;
        let id = core::new_vault_id()?;
        // The keys are saved first, so a crash never leaves a vault whose keys were lost (ADR 0003).
        let keys = self.device_keys(&id)?;
        let v = KeyletVault::create(
            self.0.paths.vault_file.to_string_lossy().into_owned(),
            (*password).clone(),
            kdf_class(),
            keys.to_vec(),
            id.clone(),
            Some(device_meta()),
        )?;
        let kit = v
            .take_recovery_kit()
            .ok_or_else(|| ApiError::internal("No Recovery Key was made."))?;
        self.0.slot.set(v);
        self.note_password_unlock(&id);
        self.unlocked_event();
        Ok(RecoveryKit {
            key: kit,
            vault_id: id,
            created_at: dto::iso8601(dto::now_secs()),
        })
    }

    pub fn unlock(&self, password: String) -> ApiResult<VaultStatus> {
        let password = Zeroizing::new(password);
        let v = self.handle_or_no_vault()?;
        let keys = self.device_keys(&v.vault_id()?)?;
        let was = v.is_unlocked();
        v.unlock((*password).clone(), keys.to_vec())?;
        self.note_password_unlock(&v.vault_id()?);
        if !was {
            self.unlocked_event();
        }
        self.status()
    }

    /// Whether Windows Hello and Windows sign-in may be offered now. With "Require master password
    /// after restart" on, only while the computer has not restarted since the master password was
    /// last typed (ADR 0005 section 8); it fails closed when either boot time is unknown.
    fn quick_allowed(&self, vault_id: &str) -> bool {
        if !self.settings().require_master_after_restart {
            return true;
        }
        crate::boot::same_boot(
            files::password_boot(&self.0.paths.dir, vault_id),
            crate::boot::boot_time_ms(now_ms()),
        )
    }

    /// The master password was just typed correctly: remember which boot of the computer that was.
    /// Recorded whatever the setting says, so turning it on later doesn't force a first prompt.
    fn note_password_unlock(&self, vault_id: &str) {
        if let Some(boot) = crate::boot::boot_time_ms(now_ms()) {
            let _ = files::set_password_boot(&self.0.paths.dir, vault_id, boot);
        }
    }

    pub fn unlock_quick(&self, method: QuickMethodId) -> ApiResult<VaultStatus> {
        let v = self.handle_or_no_vault()?;
        let id = v.vault_id()?;
        let dir = &self.0.paths.dir;
        if !files::enabled_quick(dir, &id).contains(&method) {
            return Err(ApiError::unsupported("Quick unlock is not turned on."));
        }
        if !self.quick_allowed(&id) {
            return Err(ApiError::unsupported(
                "Windows restarted. Type your master password once, then quick unlock works again.",
            ));
        }
        let hwnd = self.0.shell.main_hwnd();
        let luk = match quick::unlock(method, dir, &id, hwnd) {
            Ok(l) => l,
            Err(keylet_platform::Error::Invalidated) => {
                self.forget_quick(&id);
                return Err(keylet_platform::Error::Invalidated.into());
            }
            Err(e) => return Err(e.into()),
        };
        let keys = self.device_keys(&id)?;
        let was = v.is_unlocked();
        match v.unlock_with_secret(luk.to_vec(), keys.to_vec()) {
            Ok(()) => {}
            Err(KeyletError::WrongPassword) => {
                // The password changed since: every wrap is stale (ADR 0005).
                self.wipe_quick(&id);
                return Err(KeyletError::WrongPassword.into());
            }
            Err(e) => return Err(e.into()),
        }
        if !was {
            self.unlocked_event();
        }
        self.status()
    }

    /// Locks the vault, drops pending imports, tells the extension sessions and the windows.
    pub fn lock(&self) -> ApiResult<()> {
        self.invalidate_sync();
        self.cancel_pair();
        if let Some(v) = self.0.slot.handle() {
            v.lock()?;
        }
        self.0
            .imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Some(ext) = self
            .0
            .ext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ext.core.lock_changed(true);
        }
        self.0.shell.emit("vault-locked", serde_json::Value::Null);
        Ok(())
    }

    /// `locked` unless the vault is unlocked (for commands that don't touch the vault themselves).
    pub fn require_unlocked(&self) -> ApiResult<()> {
        self.open_vault().map(|_| ())
    }

    pub fn is_unlocked(&self) -> bool {
        self.0.slot.handle().is_some_and(|v| v.is_unlocked())
    }

    pub fn recover(&self, recovery_key: String, new_password: String) -> ApiResult<VaultStatus> {
        let key = Zeroizing::new(recovery_key);
        let new = Zeroizing::new(new_password);
        let v = self.handle_or_no_vault()?;
        let id = v.vault_id()?;
        let keys = self.device_keys(&id)?;
        v.recover((*key).clone(), (*new).clone(), keys.to_vec())?;
        // A new password makes every old wrap stale.
        self.wipe_quick(&id);
        self.note_password_unlock(&id);
        self.unlocked_event();
        self.status()
    }

    pub fn change_password(&self, current: String, next: String) -> ApiResult<()> {
        let current = Zeroizing::new(current);
        let next = Zeroizing::new(next);
        if next.is_empty() {
            return Err(ApiError::bad_request("Choose a new master password."));
        }
        let v = self.open_vault()?;
        v.change_password((*current).clone(), (*next).clone())?;
        self.wipe_quick(&v.vault_id()?);
        self.note_password_unlock(&v.vault_id()?);
        self.kick_sync();
        Ok(())
    }

    /// Whether this vault has a Recovery Key at all (a vault from before recovery existed has none).
    pub fn has_recovery(&self) -> ApiResult<bool> {
        Ok(self.handle_or_no_vault()?.has_recovery())
    }

    /// Step 1 of "Make a new Recovery Kit" (round 8 #37): makes a new key and keeps it in memory
    /// only. Nothing is written, so the current kit keeps working until `recovery_commit`. The key
    /// is returned once for the screen and is never stored (CRYPTO §7.1). Needs the master password.
    pub fn recovery_begin(&self, password: String) -> ApiResult<RecoveryKit> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        let kit = Zeroizing::new(v.begin_recovery_rotation(Some((*password).clone()))?);
        Ok(RecoveryKit {
            key: (*kit).clone(),
            vault_id: v.vault_id()?,
            created_at: dto::iso8601(dto::now_secs()),
        })
    }

    /// Step 2, once the person has saved the new key: only now does the old kit stop working.
    pub fn recovery_commit(&self) -> ApiResult<()> {
        self.open_vault()?.commit_recovery_rotation()?;
        self.kick_sync();
        Ok(())
    }

    /// Drops the pending key (cancel, close, lock): the current kit is untouched.
    pub fn recovery_cancel(&self) -> ApiResult<()> {
        if let Some(v) = self.handle()?.filter(|v| v.is_unlocked()) {
            v.cancel_recovery_rotation()?;
        }
        Ok(())
    }

    pub fn verify_password(&self, password: String) -> ApiResult<bool> {
        let password = Zeroizing::new(password);
        match self.open_vault()?.verify_password((*password).clone()) {
            Ok(ok) => Ok(ok),
            Err(KeyletError::WrongPassword) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    // ------------------------------------------------------------ items

    fn passkey_flag(v: &KeyletVault, id: &str) -> bool {
        v.get(id.to_owned()).is_ok_and(|r| r.passkey.is_some())
    }

    fn summaries(v: &KeyletVault, rows: &[core::ItemSummary]) -> Vec<ItemSummary> {
        rows.iter()
            .map(|r| ItemSummary::from_core(r, Self::passkey_flag(v, &r.id)))
            .collect()
    }

    pub fn list(
        &self,
        trashed: bool,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> ApiResult<Page<ItemSummary>> {
        let v = self.open_vault()?;
        let mut rows: Vec<core::ItemSummary> = v
            .list()?
            .into_iter()
            .filter(|r| r.kind == core::ItemKind::Login && r.trashed == trashed)
            .collect();
        rows.sort_by(|a, b| {
            b.modified_ms
                .cmp(&a.modified_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        let start = match cursor {
            Some(c) => c
                .parse::<usize>()
                .map_err(|_| ApiError::bad_request("Bad page cursor."))?,
            None => 0,
        };
        let limit = limit.map_or(DEFAULT_PAGE, |l| (l as usize).clamp(1, MAX_PAGE));
        let end = start.saturating_add(limit).min(rows.len());
        let page = rows.get(start..end).unwrap_or_default();
        Ok(Page {
            items: Self::summaries(&v, page),
            next: (end < rows.len()).then(|| end.to_string()),
        })
    }

    pub fn search(&self, query: String, limit: Option<u32>) -> ApiResult<Vec<ItemSummary>> {
        let v = self.open_vault()?;
        let limit = limit.map_or(DEFAULT_PAGE, |l| (l as usize).clamp(1, MAX_PAGE));
        let rows: Vec<_> = v
            .search(query)?
            .into_iter()
            .filter(|r| r.kind == core::ItemKind::Login && !r.trashed)
            .take(limit)
            .collect();
        Ok(Self::summaries(&v, &rows))
    }

    pub fn get_item(&self, id: String) -> ApiResult<ItemDetail> {
        let r = self.open_vault()?.get(id)?;
        Ok(ItemDetail::from_record(&r))
    }

    pub fn add_item(&self, draft: ItemDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let id = v.add(draft.into_input(None))?;
        self.kick_sync();
        Ok(ItemDetail::from_record(&v.get(id)?))
    }

    pub fn update_item(&self, id: String, draft: ItemDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let base = v.get(id.clone())?;
        v.update(id.clone(), draft.into_input(Some(&base)))?;
        self.passkeys_changed();
        Ok(ItemDetail::from_record(&v.get(id)?))
    }

    pub fn trash(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.trash(id)?;
        self.passkeys_changed();
        Ok(())
    }

    pub fn restore(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.restore(id)?;
        self.passkeys_changed();
        Ok(())
    }

    pub fn delete_forever(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.delete_forever(id)?;
        self.passkeys_changed();
        Ok(())
    }

    pub fn empty_trash(&self) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let mut n = 0;
        for r in v
            .list()?
            .into_iter()
            .filter(|r| r.kind == core::ItemKind::Login && r.trashed)
        {
            v.delete_forever(r.id)?;
            n += 1;
        }
        self.passkeys_changed();
        Ok(n)
    }

    /// Moves each login to the Trash (bulk selection). Returns how many moved; the first failure
    /// stops with that error, and the ones before it stay trashed.
    pub fn trash_many(&self, ids: Vec<String>) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let mut n = 0;
        let result = ids.into_iter().try_for_each(|id| {
            v.trash(id)?;
            n += 1;
            Ok::<(), ApiError>(())
        });
        if n > 0 {
            self.passkeys_changed();
        }
        result.map(|()| n)
    }

    /// Stars (or un-stars) each login (bulk selection). Only the favourite flag changes.
    pub fn favorite_many(&self, ids: Vec<String>, on: bool) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let mut n = 0;
        let result = ids.into_iter().try_for_each(|id| {
            let base = v.get(id.clone())?;
            if base.favorite != on {
                let draft = ItemDraft {
                    title: base.title.clone(),
                    favorite: Some(on),
                    ..ItemDraft::default()
                };
                v.update(id, draft.into_input(Some(&base)))?;
            }
            n += 1;
            Ok::<(), ApiError>(())
        });
        if n > 0 {
            self.kick_sync();
        }
        result.map(|()| n)
    }

    /// "Save account history" (ADR 0010 B): one setting for the whole vault, synced to every device.
    pub fn account_history(&self) -> ApiResult<bool> {
        Ok(self.open_vault()?.account_history_enabled()?)
    }

    /// Turns "Save account history" on or off; returns what is now in force. A read-only device
    /// can't change it (`denied`).
    pub fn set_account_history(&self, on: bool) -> ApiResult<bool> {
        let v = self.open_vault()?;
        v.set_account_history(on)?;
        self.kick_sync();
        Ok(v.account_history_enabled()?)
    }

    /// The text of one field. Empty is `bad_request`. For `totp` this is the current code.
    fn field_value(
        v: &KeyletVault,
        id: &str,
        field: Field,
        reveal: bool,
    ) -> ApiResult<Zeroizing<String>> {
        let r = v.get(id.to_owned())?;
        let value = match field {
            Field::Username => r.username.clone(),
            Field::Password => r.password.clone(),
            Field::Url => r.urls.first().cloned().unwrap_or_default(),
            Field::Notes => r.notes.clone(),
            Field::Totp if reveal => r.totp.clone().unwrap_or_default(),
            Field::Totp => v
                .totp(id.to_owned(), unix_secs())?
                .map(|c| c.code)
                .unwrap_or_default(),
        };
        let value = Zeroizing::new(value);
        if value.is_empty() {
            return Err(ApiError::bad_request("That field is empty."));
        }
        Ok(value)
    }

    /// Copies in Rust: the value never reaches the webview.
    pub fn copy_field(&self, id: String, field: Field) -> ApiResult<()> {
        let v = self.open_vault()?;
        let value = Self::field_value(&v, &id, field, false)?;
        self.0.hub.copy(&value);
        Ok(())
    }

    /// Copies a value the UI already holds (a generated password, the Recovery Key) the same
    /// way as `copy_field`: kept out of clipboard history and cloud sync, cleared after the
    /// timeout. Works while locked (onboarding shows the Recovery Key before any unlock UI).
    pub fn copy_secret(&self, value: &str) -> ApiResult<()> {
        if value.is_empty() || value.len() > 4096 {
            return Err(ApiError::bad_request("Nothing to copy."));
        }
        self.0.hub.copy(value);
        Ok(())
    }

    pub fn reveal_field(&self, id: String, field: Field) -> ApiResult<String> {
        let v = self.open_vault()?;
        Ok(Self::field_value(&v, &id, field, true)?.to_string())
    }

    // ------------------------------------------------------------ account history (#35)

    /// The History card of a login: past values (secrets stay here until asked for), the vault's
    /// "Save account history" setting, and whether this device may restore a value.
    pub fn item_history(&self, id: String) -> ApiResult<ItemHistory> {
        let v = self.open_vault()?;
        let entries = v.item_history(id)?;
        Ok(ItemHistory {
            enabled: v.account_history_enabled()?,
            can_restore: v.can_edit(),
            rows: entries.iter().map(HistoryRow::from_core).collect(),
        })
    }

    fn history_entry(v: &KeyletVault, id: &str, key: &str) -> ApiResult<core::HistoryEntryRecord> {
        v.item_history(id.to_owned())?
            .into_iter()
            .find(|e| HistoryRow::key_of(e) == key)
            .ok_or_else(|| ApiError::new("not_found", "That earlier value isn't there anymore."))
    }

    /// An earlier value in clear, for the eye button.
    pub fn history_reveal(&self, id: String, key: String) -> ApiResult<String> {
        let v = self.open_vault()?;
        let e = Self::history_entry(&v, &id, &key)?;
        Ok(e.value.clone())
    }

    /// Copies an earlier value in Rust (history-excluded, auto-cleared).
    pub fn history_copy(&self, id: String, key: String) -> ApiResult<()> {
        let v = self.open_vault()?;
        let e = Self::history_entry(&v, &id, &key)?;
        let value = Zeroizing::new(e.value.clone());
        if value.is_empty() {
            return Err(ApiError::bad_request("That field was empty."));
        }
        self.0.hub.copy(&value);
        Ok(())
    }

    /// Writes an earlier value back as the current one: an ordinary edit, so the value it
    /// replaces becomes history in turn (ADR 0003 §4).
    pub fn history_restore(&self, id: String, key: String) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let e = Self::history_entry(&v, &id, &key)?;
        let base = v.get(id.clone())?;
        let mut input = core::LoginInput {
            title: base.title.clone(),
            username: base.username.clone(),
            password: base.password.clone(),
            urls: base.urls.clone(),
            notes: base.notes.clone(),
            totp: base.totp.clone(),
            favorite: base.favorite,
        };
        match e.field {
            core::HistoryFieldRecord::Title => input.title = e.value.clone(),
            core::HistoryFieldRecord::Username => input.username = e.value.clone(),
            core::HistoryFieldRecord::Password => input.password = e.value.clone(),
            core::HistoryFieldRecord::Urls => {
                input.urls = e
                    .value
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            core::HistoryFieldRecord::Notes => input.notes = e.value.clone(),
            core::HistoryFieldRecord::Totp => {
                input.totp = Some(e.value.clone()).filter(|t| !t.trim().is_empty());
            }
        }
        v.update(id.clone(), input)?;
        self.passkeys_changed();
        Ok(ItemDetail::from_record(&v.get(id)?))
    }

    // ------------------------------------------------------------ generator history (#26)

    /// The values this device remembers, newest first. The values stay in Rust.
    pub fn generator_history(&self) -> ApiResult<Vec<GeneratorRow>> {
        Ok(self
            .open_vault()?
            .generator_history()?
            .into_iter()
            .map(|e| GeneratorRow {
                at_ms: e.at_ms,
                kind: match e.kind {
                    core::GeneratorKindRecord::Password => GeneratorKind::Password,
                    core::GeneratorKindRecord::Passphrase => GeneratorKind::Passphrase,
                },
            })
            .collect())
    }

    fn generator_value(v: &KeyletVault, at_ms: i64) -> ApiResult<Zeroizing<String>> {
        v.generator_history()?
            .into_iter()
            .find(|e| e.at_ms == at_ms)
            .map(|e| Zeroizing::new(e.value.clone()))
            .ok_or_else(|| ApiError::new("not_found", "That value isn't in the history anymore."))
    }

    pub fn generator_reveal(&self, at_ms: i64) -> ApiResult<String> {
        let v = self.open_vault()?;
        Ok(Self::generator_value(&v, at_ms)?.to_string())
    }

    pub fn generator_copy(&self, at_ms: i64) -> ApiResult<()> {
        let v = self.open_vault()?;
        let value = Self::generator_value(&v, at_ms)?;
        self.0.hub.copy(&value);
        Ok(())
    }

    /// Remembers a value the person copied from the generator or saved from Generate. Never
    /// called for a slider tick or a new roll. Not synced.
    pub fn generator_record(&self, value: &str, kind: GeneratorKind) -> ApiResult<()> {
        if value.is_empty() || value.len() > 4096 {
            return Ok(());
        }
        self.open_vault()?.record_generated(
            value.to_owned(),
            match kind {
                GeneratorKind::Password => core::GeneratorKindRecord::Password,
                GeneratorKind::Passphrase => core::GeneratorKindRecord::Passphrase,
            },
        )?;
        Ok(())
    }

    pub fn generator_clear(&self) -> ApiResult<()> {
        self.open_vault()?.clear_generator_history()?;
        Ok(())
    }

    pub fn totp_codes(&self, ids: Option<Vec<String>>) -> ApiResult<Vec<TotpCode>> {
        let v = self.open_vault()?;
        let rows: Vec<core::ItemSummary> = match ids {
            Some(ids) => ids
                .into_iter()
                .filter_map(|id| v.get(id.clone()).ok().map(|r| (id, r)))
                .map(|(id, r)| core::ItemSummary {
                    id,
                    kind: core::ItemKind::Login,
                    subtitle: r.username.clone(),
                    collections: Vec::new(),
                    title: r.title,
                    primary_host: r.urls.first().and_then(|u| crate::dto::host_of(u)),
                    username: r.username,
                    has_totp: r.totp.is_some(),
                    favorite: r.favorite,
                    modified_ms: r.modified_ms,
                    trashed: r.trashed_ms.is_some(),
                })
                .collect(),
            None => v
                .list()?
                .into_iter()
                .filter(|r| r.kind == core::ItemKind::Login && !r.trashed)
                .collect(),
        };
        let now = unix_secs();
        Ok(rows
            .into_iter()
            .filter(|r| r.has_totp)
            .filter_map(|r| {
                let c = v.totp(r.id.clone(), now).ok().flatten()?;
                Some(TotpCode {
                    item_id: r.id,
                    title: r.title,
                    host: r.primary_host,
                    code: c.code,
                    remaining: c.seconds_remaining,
                    period: c.period,
                })
            })
            .collect())
    }

    // ------------------------------------------------------------ generators (no vault needed)

    pub fn generate_password(opts: PasswordOptions) -> ApiResult<String> {
        Ok(core::generate_password(opts.into_core())?.text)
    }

    pub fn generate_passphrase(opts: PassphraseOptions) -> ApiResult<String> {
        Ok(core::generate_passphrase(opts.into_core())?.text)
    }

    pub fn estimate_strength(password: &str) -> Strength {
        Strength::from_core(core::estimate_strength(password.to_owned()))
    }

    // ------------------------------------------------------------ import / export

    /// `password` opens an encrypted `.keylet` archive or a password-protected Bitwarden file. Without
    /// it those fail `archive_password_required`; a wrong one fails `archive_wrong_password`, which
    /// is a different code from `wrong_password` so the UI never treats it as an unlock attempt.
    pub fn import_begin(&self, path: String, password: Option<String>) -> ApiResult<ImportPreview> {
        self.open_vault()?;
        let password = password.filter(|p| !p.is_empty());
        let pending = core::read_import_file(path, password)?;
        let skipped = pending.skipped();
        let id = format!(
            "import-{}",
            self.0.next_import.fetch_add(1, Ordering::Relaxed)
        );
        let preview = ImportPreview {
            import_id: id.clone(),
            source: dto::format_name(pending.format()).to_owned(),
            count: pending.login_count(),
            duplicates: 0,
            warnings: dto::skip_warnings(&skipped),
        };
        let mut g = self.0.imports.lock().unwrap_or_else(|e| e.into_inner());
        for old in g.drain() {
            old.1.import.discard();
        }
        g.insert(
            id,
            Pending {
                import: pending,
                skipped: dto::skip_total(&skipped),
            },
        );
        Ok(preview)
    }

    pub fn import_commit(&self, import_id: &str) -> ApiResult<ImportResult> {
        let v = self.open_vault()?;
        let p = self
            .0
            .imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(import_id)
            .ok_or_else(ApiError::not_found)?;
        let r = v.import_commit(p.import)?;
        self.passkeys_changed();
        Ok(ImportResult {
            added: r.added,
            skipped: p.skipped,
            duplicates: r.duplicates_skipped,
        })
    }

    /// Re-authenticates with the master password. The format follows the extension:
    /// `.json` Bitwarden JSON, `.keylet` an encrypted archive (the master password is its password),
    /// anything else CSV.
    pub fn export(&self, path: String, password: String) -> ApiResult<u32> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        let ext = Path::new(&path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let (format, export_pw) = match ext.as_deref() {
            Some("json") => (ExportFormat::BitwardenJson, None),
            Some("keylet") => (ExportFormat::KeyletArchive, Some((*password).clone())),
            _ => (ExportFormat::Csv, None),
        };
        let s = v.export_to_file(path, format, (*password).clone(), export_pw)?;
        Ok(s.logins + s.notes + s.cards + s.identities + s.ssh_keys)
    }

    // ------------------------------------------------------------ quick unlock

    pub fn quick_methods(&self) -> ApiResult<Vec<QuickMethodInfo>> {
        let id = self.handle()?.map(|v| v.vault_id()).transpose()?;
        let dir = &self.0.paths.dir;
        let enabled = id
            .as_deref()
            .map(|id| files::enabled_quick(dir, id))
            .unwrap_or_default();
        Ok(quick::offered()
            .into_iter()
            .map(|m| quick::info(m, quick::available(m, dir), enabled.contains(&m)))
            .collect())
    }

    pub fn quick_enable(
        &self,
        method: QuickMethodId,
        password: String,
    ) -> ApiResult<Vec<QuickMethodInfo>> {
        let password = Zeroizing::new(password);
        if !quick::offered().contains(&method) || !quick::available(method, &self.0.paths.dir) {
            return Err(ApiError::unsupported(
                "That unlock method isn't available here.",
            ));
        }
        let v = self.open_vault()?;
        if !v.verify_password((*password).clone())? {
            return Err(KeyletError::WrongPassword.into());
        }
        let id = v.vault_id()?;
        self.note_password_unlock(&id); // the password was just checked
        let secret = Zeroizing::new(v.unlock_secret()?);
        let luk: Zeroizing<[u8; 32]> = Zeroizing::new(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| ApiError::internal("Unexpected unlock secret size."))?,
        );
        let dir = &self.0.paths.dir;
        quick::enable(method, dir, &id, &luk)?;
        let mut on = files::enabled_quick(dir, &id);
        if let Some(other) = quick::excludes(method) {
            on.retain(|m| *m != other);
        }
        if !on.contains(&method) {
            on.push(method);
        }
        files::set_enabled_quick(dir, &id, &on)?;
        self.quick_methods()
    }

    pub fn quick_disable(&self, method: Option<QuickMethodId>) -> ApiResult<Vec<QuickMethodInfo>> {
        let v = self.open_vault()?;
        let id = v.vault_id()?;
        let dir = &self.0.paths.dir;
        let on = files::enabled_quick(dir, &id);
        let targets: Vec<QuickMethodId> = match method {
            Some(m) => vec![m],
            None => on.clone(),
        };
        for m in &targets {
            let _ = quick::disable(*m, dir, &id);
        }
        let rest: Vec<_> = on.into_iter().filter(|m| !targets.contains(m)).collect();
        files::set_enabled_quick(dir, &id, &rest)?;
        self.quick_methods()
    }

    /// Deletes every wrap for the vault (password changed, recovery, or a stale wrap).
    fn wipe_quick(&self, vault_id: &str) {
        let dir = &self.0.paths.dir;
        for m in files::enabled_quick(dir, vault_id) {
            let _ = quick::disable(m, dir, vault_id);
        }
        let _ = files::set_enabled_quick(dir, vault_id, &[]);
    }

    /// The wrap is gone already (`Invalidated`); drop the switch for it.
    fn forget_quick(&self, vault_id: &str) {
        let dir = &self.0.paths.dir;
        let _ = files::set_enabled_quick(dir, vault_id, &[]);
    }

    // ------------------------------------------------------------ extension bridge

    /// Starts the local-socket server. Must run on the Tauri (tokio) runtime's thread pool context,
    /// not inside an async task. A failure (the socket is taken, say) leaves the app running
    /// without the bridge.
    pub fn start_ext(&self) {
        let ui = Arc::new(HubUi(Arc::clone(&self.0.hub)));
        let store = ExtStore::new(&self.0.paths.dir);
        let usage = Arc::new(UsageStore::open(self.0.paths.dir.join("ext-usage.json")));
        let core = BridgeCore::new(
            Arc::clone(&self.0.slot),
            ui,
            store,
            env!("CARGO_PKG_VERSION"),
        )
        .with_usage(usage);
        core.set_preferences(self.settings().extension_prefs());
        let server = match ext_server_config() {
            Ok(cfg) => {
                tauri::async_runtime::block_on(async { keylet_ext_host::start(core.clone(), cfg) })
                    .map_err(|e| eprintln!("keylet: extension bridge is off: {e}"))
                    .ok()
            }
            Err(e) => {
                eprintln!("keylet: extension bridge is off: {e}");
                None
            }
        };
        *self.0.ext.lock().unwrap_or_else(|e| e.into_inner()) = Some(Ext { core, server });
    }

    /// Tells the extension's sessions that Settings > Autofill changed (they ask `prefs` again).
    fn push_extension_prefs(&self, s: &Settings) {
        if let Some(ext) = self
            .0
            .ext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ext.core.set_preferences(s.extension_prefs());
        }
    }

    pub fn stop_ext(&self) {
        let ext = self.0.ext.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(Ext {
            server: Some(s), ..
        }) = ext
        {
            s.stop();
        }
    }

    pub fn ext_list(&self) -> Vec<ExtDevice> {
        self.0
            .ext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| {
                e.core
                    .paired_browsers()
                    .into_iter()
                    .map(|p| ExtDevice {
                        id: p.pub_key,
                        name: p.name,
                        paired_at: p.paired_ms,
                        last_seen: None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn ext_remove(&self, id: &str) -> ApiResult<()> {
        let g = self.0.ext.lock().unwrap_or_else(|e| e.into_inner());
        let ext = g.as_ref().ok_or_else(ApiError::not_found)?;
        ext.core.remove_paired(id);
        Ok(())
    }

    /// Answers a `pair-request` event.
    pub fn ext_pair_respond(&self, id: &str, accept: bool) -> ApiResult<()> {
        if self.0.hub.respond(id, accept) {
            Ok(())
        } else {
            Err(ApiError::not_found())
        }
    }

    /// Prompts (pairing, passkey confirm/choose) still waiting, for a window that just loaded.
    pub fn pending_prompts(&self) -> Vec<serde_json::Value> {
        self.0.hub.pending_prompts()
    }

    /// Answers a `passkey-confirm` event.
    pub fn passkey_confirm_respond(&self, id: &str, accept: bool) -> ApiResult<()> {
        if self.0.hub.passkey_confirm_respond(id, accept) {
            Ok(())
        } else {
            Err(ApiError::not_found())
        }
    }

    /// Answers a `passkey-choose` event (`None` cancels).
    pub fn passkey_choose_respond(&self, id: &str, credential_id: Option<String>) -> ApiResult<()> {
        if self.0.hub.passkey_choose_respond(id, credential_id) {
            Ok(())
        } else {
            Err(ApiError::not_found())
        }
    }

    // ------------------------------------------------------------ sync

    /// Starts the sync worker (a round after edits and unlocks, and every `interval` while the
    /// vault is unlocked). The app calls this once at startup.
    pub fn start_sync(
        &self,
        transport: Arc<dyn Transport>,
        interval: Duration,
        debounce: Duration,
    ) {
        let host = Arc::new(SyncHostImpl(Arc::downgrade(&self.0)));
        let driver = Driver::new(host, transport);
        driver.start(interval, debounce);
        *self.0.sync.lock().unwrap_or_else(|e| e.into_inner()) = Some(driver);
    }

    pub fn stop_sync(&self) {
        if let Some(d) = self.driver() {
            d.stop();
        }
    }

    fn driver(&self) -> Option<Arc<Driver>> {
        self.0
            .sync
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn kick_sync(&self) {
        if let Some(d) = self.driver() {
            d.kick();
        }
    }

    fn invalidate_sync(&self) {
        if let Some(d) = self.driver() {
            d.invalidate();
        }
    }

    fn server(&self) -> Option<String> {
        sync::load_server(&self.0.paths.sync_file)
    }

    pub fn sync_status(&self) -> SyncStatus {
        match self.driver() {
            Some(d) => d.status(),
            None => {
                let server = self.server();
                SyncStatus {
                    configured: server.is_some(),
                    server,
                    ..SyncStatus::default()
                }
            }
        }
    }

    /// Sets (or, with `None` or empty, clears) the sync server. Only `https`, or `http` on the
    /// user's own network, is accepted.
    pub fn sync_set_server(&self, url: Option<String>) -> ApiResult<SyncStatus> {
        let url = url.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty());
        match url {
            None => sync::save_server(&self.0.paths.sync_file, None)?,
            Some(u) => {
                let parsed = sync::parse_server(&u)?;
                sync::save_server(&self.0.paths.sync_file, Some(parsed.as_str()))?;
            }
        }
        self.kick_sync();
        Ok(self.sync_status())
    }

    /// One round now. Needs the unlocked vault; a failure shows in `lastError`.
    pub fn sync_now(&self) -> ApiResult<SyncStatus> {
        self.open_vault()?;
        match self.driver() {
            Some(d) => Ok(d.run_now()),
            None => Err(ApiError::unsupported("Sync is not running.")),
        }
    }

    // ------------------------------------------------------------ devices

    pub fn devices(&self) -> ApiResult<Vec<DeviceInfo>> {
        Ok(self
            .open_vault()?
            .devices()?
            .into_iter()
            .map(DeviceInfo::from_core)
            .collect())
    }

    /// Removes a device (`lost` marks it lost) and rotates the vault key. Re-authenticates with
    /// the master password in the core (`wrong_password`).
    pub fn device_remove(&self, id: &str, password: String, lost: bool) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let id = dto::unhex(id).ok_or_else(|| ApiError::bad_request("Bad device id."))?;
        self.open_vault()?
            .remove_device((*password).clone(), id, lost)?;
        self.kick_sync();
        Ok(())
    }

    // ------------------------------------------------------------ pairing (6-word code, LAN)

    fn pair_host(&self) -> Arc<dyn PairHost> {
        Arc::new(PairEmit(Arc::clone(&self.0.shell)))
    }

    fn cancel_pair(&self) {
        if let Some(s) = self.0.pair.lock().unwrap_or_else(|e| e.into_inner()).take() {
            s.cancel();
        }
    }

    fn set_pair(&self, s: Arc<pair::Session>) {
        *self.0.pair.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
    }

    /// Sponsor: shows a new 6-word code and waits for the new device on this network.
    pub fn pair_start(&self) -> ApiResult<String> {
        self.pair_start_net(pair::DISCOVERY_PORT)
            .map(|(code, _)| code)
    }

    fn pair_start_net(&self, discovery_port: u16) -> ApiResult<(String, u16)> {
        let v = self.open_vault()?;
        let id = v.vault_id()?;
        let keys = self.device_keys(&id)?;
        let device_id: [u8; 16] = v
            .devices()?
            .into_iter()
            .find(|d| d.this_device)
            .and_then(|d| d.id.try_into().ok())
            .ok_or_else(|| ApiError::internal("This device is not in the vault."))?;
        self.cancel_pair();
        let code = WordCode::generate().map_err(|_| ApiError::internal("No random source."))?;
        let cfg = pair::SponsorConfig {
            keys,
            device_id,
            platform: platform_label().to_owned(),
            discovery_port,
        };
        let (session, port) = pair::start_sponsor(cfg, &code, self.pair_host())
            .map_err(|e| ApiError::new("pair_failed", e.to_string()))?;
        self.set_pair(session);
        Ok((code.as_str().to_owned(), port))
    }

    /// Joiner (a device with no vault yet): looks for the sponsor that shows `code`.
    pub fn pair_join(&self, code: &str) -> ApiResult<()> {
        self.pair_join_net(code, pair::default_targets())
    }

    fn pair_join_net(&self, code: &str, targets: Vec<std::net::SocketAddr>) -> ApiResult<()> {
        if self.handle()?.is_some() || self.0.paths.vault_file.exists() {
            return Err(ApiError::new("vault_exists", "A vault already exists."));
        }
        let code = WordCode::parse(code)
            .map_err(|_| ApiError::bad_request("Check the six words and try again."))?;
        self.cancel_pair();
        let keys = Zeroizing::new(core::generate_device_keys()?);
        let record = core::joiner_record(keys.to_vec(), kdf_class(), Some(device_meta()))?;
        let session = pair::start_joiner(
            keys,
            record,
            platform_label(),
            &code,
            targets,
            self.pair_host(),
        )
        .map_err(|e| ApiError::new("pair_failed", e.to_string()))?;
        self.set_pair(session);
        Ok(())
    }

    /// "They match" (`accept`) or "They don't match". Both sides give the master password: the
    /// sponsor to admit the device, the joiner to open the vault it receives. A wrong password
    /// (`wrong_password`) leaves the pairing open for another try.
    pub fn pair_confirm(&self, accept: bool, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let session = self
            .0
            .pair
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|s| !s.is_over())
            .ok_or_else(|| ApiError::new("pair_failed", "There is no pairing in progress."))?;
        if !accept {
            self.cancel_pair();
            return Ok(());
        }
        match session.role {
            pair::Role::Sponsor => self.confirm_sponsor(&session, &password),
            pair::Role::Joiner => self.confirm_joiner(&session, &password),
        }
    }

    fn confirm_sponsor(&self, session: &Arc<pair::Session>, password: &str) -> ApiResult<()> {
        let v = self.open_vault()?;
        let record = session
            .joiner_record()
            .ok_or_else(|| ApiError::new("pair_failed", "The other device isn't ready yet."))?;
        // Re-checks the master password in the core, admits the device, builds the Welcome.
        let bundle = v.sponsor(password.to_owned(), record)?;
        session
            .deliver(&bundle.welcome, &bundle.export)
            .map_err(|e| ApiError::new("pair_failed", e.to_string()))?;
        self.0.pair.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.kick_sync();
        Ok(())
    }

    fn confirm_joiner(&self, session: &Arc<pair::Session>, password: &str) -> ApiResult<()> {
        let (welcome, export) = session
            .take_artifacts(Duration::from_secs(60))
            .map_err(|e| ApiError::new("pair_failed", e.to_string()))?;
        if !core::welcome_check_password(welcome.clone(), password.to_owned())? {
            return Err(KeyletError::WrongPassword.into());
        }
        let id = dto::hex(&core::welcome_vault_id(welcome.clone())?);
        let keys = session
            .take_joiner_keys()
            .ok_or_else(|| ApiError::new("pair_failed", "The pairing was already used."))?;
        // The keys first, as in `create_vault`: a crash never leaves a vault whose keys were lost.
        std::fs::create_dir_all(&self.0.paths.dir)?;
        keylet_platform::devkeys::save(&self.0.paths.dir, &id, &keys)
            .map_err(|_| ApiError::internal("The device keys could not be saved."))?;
        let joined = KeyletVault::join(
            self.0.paths.vault_file.to_string_lossy().into_owned(),
            welcome,
            password.to_owned(),
            kdf_class(),
            keys.to_vec(),
            export,
        );
        let v = match joined {
            Ok(v) => v,
            Err(e) => {
                let _ = keylet_platform::devkeys::delete(&self.0.paths.dir, &id);
                session.cancel();
                return Err(e.into());
            }
        };
        self.0.slot.set(v);
        self.0.pair.lock().unwrap_or_else(|e| e.into_inner()).take();
        session.done();
        self.unlocked_event();
        Ok(())
    }

    pub fn pair_cancel(&self) {
        self.cancel_pair();
    }

    // ------------------------------------------------------------ Windows passkey plugin

    /// Swaps the Windows registration calls (tests).
    pub fn set_plugin_registry(&self, r: Arc<dyn PluginRegistry>) {
        *self.0.plugin.lock().unwrap_or_else(|e| e.into_inner()) = r;
    }

    fn plugin(&self) -> Arc<dyn PluginRegistry> {
        Arc::clone(&self.0.plugin.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// A passkey was added or deleted: sync, and tell Windows.
    pub fn passkeys_changed(&self) {
        self.kick_sync();
        self.sync_passkeys_async();
    }

    /// Pushes passkey metadata to Windows (rp id, user name, credential id) when the plugin is
    /// on and the vault is unlocked, off the calling thread.
    pub fn sync_passkeys_async(&self) {
        if !self.settings().windows_passkeys {
            return;
        }
        let s = self.clone();
        std::thread::spawn(move || {
            let _ = s.sync_passkeys_now();
        });
    }

    pub fn sync_passkeys_now(&self) -> ApiResult<()> {
        let _one = self.0.plugin_sync.lock().unwrap_or_else(|e| e.into_inner());
        let Some(v) = self.0.slot.handle().filter(|v| v.is_unlocked()) else {
            return Ok(());
        };
        self.plugin().sync(&crate::passkeys::credential_meta(&v))
    }

    /// The unlocked vault for a request from Windows. A locked vault tries Windows Hello when it is
    /// on, then shows the Pocket unlock and waits up to `wait` for the user.
    pub fn plugin_vault(
        &self,
        wait: Duration,
    ) -> Result<Arc<KeyletVault>, keylet_platform::win_passkey::ctap::CtapError> {
        use keylet_platform::win_passkey::ctap::CtapError;
        let v = self
            .handle()
            .map_err(|_| CtapError::Other)?
            .ok_or(CtapError::Locked)?;
        if !v.is_unlocked() {
            let hello_on = v.vault_id().is_ok_and(|id| {
                files::enabled_quick(&self.0.paths.dir, &id).contains(&QuickMethodId::Hello)
            });
            if hello_on && self.unlock_quick(QuickMethodId::Hello).is_ok() {
                return Ok(v);
            }
            self.0.shell.show_pocket();
            let deadline = std::time::Instant::now() + wait;
            while !v.is_unlocked() {
                if std::time::Instant::now() >= deadline {
                    return Err(CtapError::Locked);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        self.touch();
        Ok(v)
    }

    // ------------------------------------------------------------ browser manifests

    /// Every supported browser: on this computer or not, helper registered or not, paired or not.
    pub fn browsers(&self) -> Vec<crate::browsers::BrowserRow> {
        crate::browsers::rows(
            crate::browsers::host_path().as_deref(),
            EXTENSION_ID.trim(),
            &self.ext_list(),
        )
    }

    /// Registers the helper for one browser, then lists them all again.
    pub fn browser_install(&self, id: &str) -> ApiResult<Vec<crate::browsers::BrowserRow>> {
        crate::browsers::install(
            id,
            crate::browsers::host_path().as_deref(),
            EXTENSION_ID.trim(),
        )?;
        let _ = self.nm_install();
        Ok(self.browsers())
    }

    /// Opens the extension's store page, or the browser's extensions page, in that browser.
    pub fn browser_open(&self, id: &str, target: crate::browsers::Target) -> ApiResult<()> {
        crate::browsers::open(id, target, EXTENSION_ID.trim())
    }

    /// Writes the native-messaging manifests for the browsers that exist (idempotent).
    pub fn nm_install(&self) -> Vec<NmBrowser> {
        let rows = install_manifests();
        *self.0.nm.lock().unwrap_or_else(|e| e.into_inner()) = Some(rows.clone());
        rows
    }

    /// What the last install found (installing once if it has not run yet).
    pub fn nm_status(&self) -> Vec<NmBrowser> {
        let cached = self.0.nm.lock().unwrap_or_else(|e| e.into_inner()).clone();
        cached.unwrap_or_else(|| self.nm_install())
    }

    // ------------------------------------------------------------ closing to the tray

    /// The person asked to close the full window. The first time, the page shows the "still running
    /// in the tray" hint and calls [`Self::tray_hint_done`]; after that the window just hides.
    /// Returns true when it was hidden now.
    pub fn close_main(&self) -> bool {
        if self.settings().tray_hint_shown {
            self.0.shell.hide_main();
            true
        } else {
            self.0.shell.emit("tray-hint", serde_json::Value::Null);
            false
        }
    }

    /// The hint was read: remember that, then hide the window.
    pub fn tray_hint_done(&self) -> ApiResult<()> {
        if !self.settings().tray_hint_shown {
            self.settings_set(&SettingsPatch {
                tray_hint_shown: Some(true),
                ..Default::default()
            })?;
        }
        self.0.shell.hide_main();
        Ok(())
    }

    // ------------------------------------------------------------ settings, idle, session

    pub fn settings_set(&self, patch: &SettingsPatch) -> ApiResult<Settings> {
        let old = self.settings();
        let new = old.patched(patch)?;
        self.apply_settings(&old, new)
    }

    /// Adds a website to "Blocked websites" (the extension is told at once). `bad_request` with the
    /// Mac's words when it isn't a website, is already covered, or the list is full.
    pub fn blocked_site_add(&self, input: &str) -> ApiResult<Settings> {
        let old = self.settings();
        let new = old.with_blocked(input)?;
        self.apply_settings(&old, new)
    }

    pub fn blocked_site_remove(&self, site: &str) -> ApiResult<Settings> {
        let old = self.settings();
        let new = old.without_blocked(site);
        self.apply_settings(&old, new)
    }

    /// Carries out the difference between two settings, saves, and keeps the live parts in step.
    fn apply_settings(&self, old: &Settings, new: Settings) -> ApiResult<Settings> {
        if new.shortcut != old.shortcut {
            crate::shell::parse_shortcut(&new.shortcut).map_err(ApiError::bad_request)?;
            self.0
                .shell
                .apply_shortcut(&old.shortcut, &new.shortcut)
                .map_err(ApiError::bad_request)?;
        }
        if new.windows_passkeys != old.windows_passkeys {
            // Registering can fail (no package identity, not Windows 11): nothing is saved then.
            self.plugin().set_registered(new.windows_passkeys)?;
        }
        if new.open_at_login != old.open_at_login {
            self.0.shell.set_autostart(new.open_at_login);
        }
        if new.theme != old.theme {
            self.0.shell.set_theme(new.theme);
        }
        new.save(&self.0.paths.settings_file)?;
        self.0
            .hub
            .clear_secs
            .store(new.clipboard_clear_seconds, Ordering::Relaxed);
        *self.0.settings.lock().unwrap_or_else(|e| e.into_inner()) = new.clone();
        if new.windows_passkeys && !old.windows_passkeys {
            self.sync_passkeys_async();
        }
        if new.extension_prefs() != old.extension_prefs() {
            self.push_extension_prefs(&new);
        }
        Ok(new)
    }

    /// Called every few seconds. Applies "Stay unlocked" (round 8, #9):
    /// - a fixed choice (1, 4 or 8 hours) locks that long after the unlock and nothing else does;
    /// - "while I'm using this PC" locks after the idle time with no keyboard, mouse or vault use.
    pub fn idle_tick(&self) {
        self.idle_tick_at(now_ms(), crate::idle::input_idle_ms());
    }

    /// [`Self::idle_tick`] with the clock and the system's input idle time given (for tests).
    pub fn idle_tick_at(&self, now: i64, input_idle_ms: Option<i64>) {
        if !self.is_unlocked() {
            return;
        }
        let s = self.settings();
        let due = if let Some(mins) = s.stay_unlocked.fixed_minutes() {
            now - self.0.unlocked_at.load(Ordering::Relaxed) >= mins * 60_000
        } else {
            if s.auto_lock_minutes == 0 {
                return;
            }
            // Using the PC counts, even if it is not Keylet that is being used.
            let vault_idle = now - self.0.last_activity.load(Ordering::Relaxed);
            let idle = input_idle_ms.map_or(vault_idle, |i| i.min(vault_idle));
            idle >= i64::from(s.auto_lock_minutes) * 60_000
        };
        if due {
            let _ = self.lock();
        }
    }

    /// The screen locked (Win+L) or the machine is going to sleep. A fixed "Stay unlocked" choice
    /// ignores it: that is what the person asked for, and the clock still ends it.
    pub fn session_lock(&self) {
        let s = self.settings();
        if s.lock_on_screen_lock && s.stay_unlocked.fixed_minutes().is_none() && self.is_unlocked()
        {
            let _ = self.lock();
        }
    }
}

/// The sync driver's view of the app. A weak handle, so the worker never keeps the app alive.
struct SyncHostImpl(Weak<Inner>);

impl SyncHost for SyncHostImpl {
    fn vault(&self) -> Option<Arc<KeyletVault>> {
        self.0.upgrade()?.slot.handle()
    }
    fn server(&self) -> Option<String> {
        sync::load_server(&self.0.upgrade()?.paths.sync_file)
    }
    fn publish(&self, status: &SyncStatus) {
        if let (Some(i), Ok(v)) = (self.0.upgrade(), serde_json::to_value(status)) {
            i.shell.emit("sync-status", v);
        }
    }
    fn changed(&self) {
        if let Some(i) = self.0.upgrade() {
            i.shell.emit("sync-changed", serde_json::Value::Null);
        }
    }
}

struct PairEmit(Arc<dyn Shell>);

impl PairHost for PairEmit {
    fn progress(&self, p: &pair::Progress) {
        if let Ok(v) = serde_json::to_value(p) {
            self.0.emit("pair-progress", v);
        }
    }
}

fn ext_server_config() -> std::io::Result<ServerConfig> {
    Ok(ServerConfig {
        name: keylet_ext_host::default_name(None)?,
        #[cfg(windows)]
        user_sid: Some(keylet_ext_host::address::current_user_sid()?),
        #[cfg(not(windows))]
        user_sid: None,
    })
}

fn install_manifests() -> Vec<NmBrowser> {
    let Some(host) = crate::browsers::host_path() else {
        return vec![NmBrowser {
            browser: "All browsers".into(),
            installed: false,
            detail: Some("The keylet-nm helper was not found next to Keylet.".into()),
        }];
    };
    // Windows: only the browsers that are here get a registry key (round 8, #8).
    #[cfg(windows)]
    {
        crate::browsers::install_detected(&host, EXTENSION_ID.trim())
    }
    #[cfg(not(windows))]
    match keylet_platform::nmhost::install(&host, EXTENSION_ID.trim()) {
        Ok(report) => report
            .browsers
            .into_iter()
            .map(|b| NmBrowser {
                browser: b.browser.to_owned(),
                installed: b.done,
                detail: b.error.or(Some(b.location)),
            })
            .collect(),
        Err(e) => vec![NmBrowser {
            browser: "All browsers".into(),
            installed: false,
            detail: Some(e.to_string()),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::NullShell;
    use std::sync::Mutex as StdMutex;

    /// A shell that records emitted events.
    #[derive(Default)]
    struct Recorder(StdMutex<Vec<String>>);
    impl Shell for Recorder {
        fn emit(&self, event: &str, _p: serde_json::Value) {
            self.0.lock().unwrap().push(event.to_owned());
        }
        fn show_main(&self) {}
        fn show_pocket(&self) {}
        fn hide_pocket(&self) {}
        fn hide_main(&self) {}
        fn set_theme(&self, _t: crate::settings::Theme) {}
        fn main_hwnd(&self) -> Option<isize> {
            None
        }
        fn apply_shortcut(&self, _o: &str, new: &str) -> Result<(), String> {
            if new == "Ctrl+Alt+Taken" {
                Err("taken".into())
            } else {
                Ok(())
            }
        }
        fn set_autostart(&self, _on: bool) {}
    }

    fn state_with(shell: Arc<dyn Shell>) -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("vault").join("v.keyletdb"),
            &dir.path().join("cfg"),
        );
        (dir, AppState::new(paths, shell))
    }

    fn draft(title: &str, pw: &str) -> ItemDraft {
        ItemDraft {
            title: title.into(),
            username: Some("sam".into()),
            urls: Some(vec!["https://example.com/login".into()]),
            password: Some(pw.into()),
            ..Default::default()
        }
    }

    // Tests use the cheapest KDF class (`cfg!(test)` in `create_vault`).
    #[test]
    fn vault_lifecycle_and_item_commands() {
        let rec = Arc::new(Recorder::default());
        let (_d, s) = state_with(rec.clone());
        assert_eq!(s.status().unwrap().state, VaultState::None);
        assert_eq!(s.list(false, None, None).unwrap_err().code, "locked");

        let kit = s.create_vault("correct horse".into()).unwrap();
        assert_eq!(kit.vault_id.len(), 32);
        assert!(kit.key.contains('-'));
        assert_eq!(
            s.create_vault("again".into()).unwrap_err().code,
            "vault_exists"
        );
        assert_eq!(s.status().unwrap().state, VaultState::Unlocked);

        let a = s.add_item(draft("Example", "pw-one")).unwrap();
        assert!(a.has_password);
        let _b = s.add_item(draft("Other", "pw-two")).unwrap();
        let page = s.list(false, None, Some(1)).unwrap();
        assert_eq!(page.items.len(), 1);
        let rest = s.list(false, page.next.clone(), Some(1)).unwrap();
        assert_eq!(rest.items.len(), 1);
        assert_eq!(rest.next, None);
        assert_eq!(
            s.search("exam".into(), None).unwrap().len(),
            2,
            "both match the url"
        );

        // update keeps the password when the draft omits it
        let upd = s
            .update_item(
                a.summary.id.clone(),
                ItemDraft {
                    title: "Example 2".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(upd.summary.title, "Example 2");
        assert_eq!(upd.username, "sam", "omitted fields are kept");
        assert_eq!(
            s.reveal_field(a.summary.id.clone(), Field::Password)
                .unwrap(),
            "pw-one"
        );
        assert_eq!(
            s.reveal_field(a.summary.id.clone(), Field::Notes)
                .unwrap_err()
                .code,
            "bad_request"
        );

        // trash, restore, delete forever, empty trash
        s.trash(a.summary.id.clone()).unwrap();
        assert_eq!(s.list(true, None, None).unwrap().items.len(), 1);
        assert_eq!(
            s.search("example".into(), None).unwrap().len(),
            1,
            "search hides trash"
        );
        s.restore(a.summary.id.clone()).unwrap();
        s.trash(a.summary.id.clone()).unwrap();
        assert_eq!(s.empty_trash().unwrap(), 1);
        assert_eq!(s.get_item(a.summary.id).unwrap_err().code, "not_found");

        // password checks
        assert!(s.verify_password("correct horse".into()).unwrap());
        assert!(!s.verify_password("nope".into()).unwrap());

        // lock / unlock
        s.lock().unwrap();
        assert_eq!(s.status().unwrap().state, VaultState::Locked);
        assert_eq!(s.search("x".into(), None).unwrap_err().code, "locked");
        assert_eq!(s.unlock("wrong".into()).unwrap_err().code, "wrong_password");
        assert_eq!(
            s.unlock("correct horse".into()).unwrap().state,
            VaultState::Unlocked
        );
        let events = rec.0.lock().unwrap().clone();
        assert_eq!(events, ["vault-unlocked", "vault-locked", "vault-unlocked"]);
    }

    #[test]
    fn change_password_and_recovery_kit() {
        let (_d, s) = state_with(Arc::new(NullShell));
        let kit = s.create_vault("first pass".into()).unwrap();
        s.change_password("first pass".into(), "second pass".into())
            .unwrap();
        s.lock().unwrap();
        assert!(s.unlock("first pass".into()).is_err());
        s.unlock("second pass".into()).unwrap();
        // A new kit is made in two steps: until it is committed the old one keeps working.
        assert_eq!(
            s.recovery_begin("nope".into()).unwrap_err().code,
            "wrong_password"
        );
        let pending = s.recovery_begin("second pass".into()).unwrap();
        assert_ne!(pending.key, kit.key);
        s.recovery_cancel().unwrap();
        assert!(
            s.recovery_commit().is_err(),
            "a cancelled kit can't be committed"
        );
        let again = s.recovery_begin("second pass".into()).unwrap();
        s.recovery_commit().unwrap();
        assert_ne!(again.key, kit.key, "a new kit replaces the old one");
        assert!(s.has_recovery().unwrap());
        s.lock().unwrap();
        assert_eq!(
            s.recover(kit.key, "x".into()).unwrap_err().code,
            "bad_recovery_key",
            "the old kit stops working at the commit"
        );
        assert_eq!(
            s.recover(pending.key, "x".into()).unwrap_err().code,
            "bad_recovery_key",
            "a cancelled key never worked"
        );
        let st = s.recover(again.key, "third pass".into()).unwrap();
        assert_eq!(st.state, VaultState::Unlocked);
        s.lock().unwrap();
        assert_eq!(
            s.recover("bad".into(), "x".into()).unwrap_err().code,
            "bad_recovery_key"
        );
    }

    #[test]
    fn a_pending_kit_is_dropped_by_a_lock_and_never_stored() {
        let (_d, s) = state_with(Arc::new(NullShell));
        let kit = s.create_vault("pending pass".into()).unwrap();
        let pending = s.recovery_begin("pending pass".into()).unwrap();
        s.lock().unwrap();
        s.unlock("pending pass".into()).unwrap();
        assert!(s.recovery_commit().is_err(), "nothing pending after a lock");
        s.lock().unwrap();
        // The first kit still opens the vault.
        assert_eq!(
            s.recover(pending.key, "x".into()).unwrap_err().code,
            "bad_recovery_key"
        );
        assert!(s.recover(kit.key, "x".into()).is_ok());
    }

    #[test]
    fn account_history_lists_reveals_and_restores() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("history pass".into()).unwrap();
        let item = s.add_item(draft("Site", "pw-one")).unwrap();
        let id = item.summary.id.clone();
        assert!(s.item_history(id.clone()).unwrap().rows.is_empty());
        for pw in ["pw-two", "pw-three"] {
            s.update_item(
                id.clone(),
                ItemDraft {
                    title: "Site".into(),
                    username: Some(format!("sam-{}", pw.len())),
                    password: Some(pw.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let h = s.item_history(id.clone()).unwrap();
        assert!(h.enabled && h.can_restore);
        let pws: Vec<_> = h
            .rows
            .iter()
            .filter(|r| r.field == dto::HistoryField::Password)
            .collect();
        assert_eq!(pws.len(), 2);
        assert!(
            pws.iter()
                .all(|r| r.secret && r.value.is_empty() && !r.empty)
        );
        let users: Vec<_> = h
            .rows
            .iter()
            .filter(|r| r.field == dto::HistoryField::Username)
            .collect();
        assert_eq!(users.len(), 2);
        assert!(
            users
                .iter()
                .all(|r| !r.secret && r.value.starts_with("sam"))
        );
        assert!(h.rows.iter().all(|r| r.this_device));
        // The page can only get a secret by asking for one value by its key.
        let json = serde_json::to_string(&h).unwrap();
        assert!(!json.contains("pw-one") && !json.contains("pw-two"));
        let one = pws
            .iter()
            .find(|r| s.history_reveal(id.clone(), r.key.clone()).unwrap() == "pw-one")
            .expect("pw-one is in the history");
        assert_eq!(
            s.history_reveal(id.clone(), "password:1:nobody".into())
                .unwrap_err()
                .code,
            "not_found"
        );
        // Restore is an ordinary edit: the value it replaces joins the history.
        let back = s.history_restore(id.clone(), one.key.clone()).unwrap();
        assert!(back.has_password);
        assert_eq!(
            s.reveal_field(id.clone(), Field::Password).unwrap(),
            "pw-one"
        );
        let after = s.item_history(id.clone()).unwrap();
        let revealed: Vec<_> = after
            .rows
            .iter()
            .filter(|r| r.field == dto::HistoryField::Password)
            .map(|r| s.history_reveal(id.clone(), r.key.clone()).unwrap())
            .collect();
        assert!(revealed.contains(&"pw-three".to_owned()), "{revealed:?}");
        // A username restores too, and the rest of the login is kept.
        let user = after
            .rows
            .iter()
            .find(|r| r.field == dto::HistoryField::Username && r.value == "sam")
            .expect("the first username");
        let d = s.history_restore(id.clone(), user.key.clone()).unwrap();
        assert_eq!(d.username, "sam");
        assert_eq!(
            s.reveal_field(id.clone(), Field::Password).unwrap(),
            "pw-one"
        );
        // A trashed login keeps its history.
        s.trash(id.clone()).unwrap();
        assert!(!s.item_history(id).unwrap().rows.is_empty());
        assert_eq!(
            s.item_history("00000000000000000000000000000000".into())
                .unwrap_err()
                .code,
            "not_found"
        );
    }

    #[test]
    fn the_generator_history_keeps_fifty_and_clears() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("generator pass".into()).unwrap();
        assert!(s.generator_history().unwrap().is_empty());
        s.generator_record("", GeneratorKind::Password).unwrap();
        assert!(
            s.generator_history().unwrap().is_empty(),
            "empty is ignored"
        );
        for i in 0..55 {
            s.generator_record(&format!("value-{i}"), GeneratorKind::Password)
                .unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        s.generator_record("word-word-word", GeneratorKind::Passphrase)
            .unwrap();
        let h = s.generator_history().unwrap();
        assert_eq!(h.len(), 50, "the core keeps the newest 50");
        assert_eq!(h[0].kind, GeneratorKind::Passphrase);
        assert_eq!(s.generator_reveal(h[0].at_ms).unwrap(), "word-word-word");
        assert_eq!(s.generator_reveal(h[1].at_ms).unwrap(), "value-54");
        assert!(
            !serde_json::to_string(&h).unwrap().contains("value-54"),
            "the list never carries a value"
        );
        // The same value again moves up instead of showing twice.
        std::thread::sleep(Duration::from_millis(2));
        s.generator_record("value-54", GeneratorKind::Password)
            .unwrap();
        let h = s.generator_history().unwrap();
        assert_eq!(h.len(), 50);
        assert_eq!(s.generator_reveal(h[0].at_ms).unwrap(), "value-54");
        assert_eq!(s.generator_reveal(1).unwrap_err().code, "not_found");
        s.generator_clear().unwrap();
        assert!(s.generator_history().unwrap().is_empty());
        s.lock().unwrap();
        assert_eq!(s.generator_history().unwrap_err().code, "locked");
    }

    #[test]
    fn export_and_import_round_trip() {
        let (d, s) = state_with(Arc::new(NullShell));
        s.create_vault("export pass".into()).unwrap();
        s.add_item(draft("Site", "pw-x")).unwrap();
        let out = d.path().join("out.csv");
        assert_eq!(
            s.export(out.to_string_lossy().into(), "wrong".into())
                .unwrap_err()
                .code,
            "wrong_password"
        );
        assert_eq!(
            s.export(out.to_string_lossy().into(), "export pass".into())
                .unwrap(),
            1
        );
        assert_eq!(
            s.export(out.to_string_lossy().into(), "export pass".into())
                .unwrap_err()
                .code,
            "bad_request",
            "never overwrites"
        );
        let preview = s.import_begin(out.to_string_lossy().into(), None).unwrap();
        assert_eq!(preview.count, 1);
        let r = s.import_commit(&preview.import_id).unwrap();
        // The file is this vault's own export: its one login is already here, exactly.
        assert_eq!((r.added, r.duplicates), (0, 1));
        assert_eq!(
            s.import_commit(&preview.import_id).unwrap_err().code,
            "not_found"
        );
    }

    #[test]
    fn settings_apply_through_the_shell_and_persist() {
        let (d, s) = state_with(Arc::new(Recorder::default()));
        let p: SettingsPatch = serde_json::from_str(
            r#"{"theme":"dark","shortcut":"Ctrl+Alt+K","clipboardClearSeconds":30}"#,
        )
        .unwrap();
        let n = s.settings_set(&p).unwrap();
        assert_eq!(n.shortcut, "Ctrl+Alt+K");
        assert_eq!(
            Settings::load(&d.path().join("cfg").join("settings.json")),
            n
        );
        assert_eq!(s.hub().clear_secs.load(Ordering::Relaxed), 30);
        let taken = SettingsPatch {
            shortcut: Some("Ctrl+Alt+Taken".into()),
            ..Default::default()
        };
        assert_eq!(s.settings_set(&taken).unwrap_err().code, "bad_request");
        assert_eq!(
            s.settings().shortcut,
            "Ctrl+Alt+K",
            "a refused shortcut changes nothing"
        );
        let junk = SettingsPatch {
            shortcut: Some("banana".into()),
            ..Default::default()
        };
        assert!(s.settings_set(&junk).is_err());
    }

    #[test]
    fn idle_and_session_locks() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("idle pass".into()).unwrap();
        s.settings_set(&SettingsPatch {
            auto_lock_minutes: Some(1),
            ..Default::default()
        })
        .unwrap();
        s.idle_tick_at(now_ms(), None);
        assert!(s.is_unlocked(), "not idle yet");
        s.0.last_activity
            .store(now_ms() - 61_000, Ordering::Relaxed);
        s.idle_tick_at(now_ms(), None);
        assert!(!s.is_unlocked());
        s.unlock("idle pass".into()).unwrap();
        s.session_lock();
        assert!(!s.is_unlocked());
    }

    #[test]
    fn using_the_pc_keeps_the_vault_unlocked_and_fixed_choices_ignore_win_l() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("stay pass".into()).unwrap();
        s.settings_set(&SettingsPatch {
            auto_lock_minutes: Some(5),
            ..Default::default()
        })
        .unwrap();
        let t0 = now_ms();
        // No Keylet use for 6 minutes, but the person typed 10 seconds ago: still using the PC.
        s.0.last_activity.store(t0 - 360_000, Ordering::Relaxed);
        s.idle_tick_at(t0, Some(10_000));
        assert!(s.is_unlocked(), "recent input anywhere keeps it unlocked");
        // Nothing touched for 6 minutes anywhere: idle.
        s.idle_tick_at(t0, Some(360_000));
        assert!(!s.is_unlocked());

        // 4 hours: Win+L and sleep do not lock, the idle minutes do not apply, the clock does.
        s.unlock("stay pass".into()).unwrap();
        s.settings_set(&SettingsPatch {
            stay_unlocked: Some(crate::settings::StayUnlocked::Hours4),
            ..Default::default()
        })
        .unwrap();
        s.session_lock();
        assert!(s.is_unlocked());
        let t1 = now_ms();
        s.idle_tick_at(t1 + 3 * 3_600_000, Some(3 * 3_600_000));
        assert!(s.is_unlocked(), "3 hours of a 4 hour choice");
        s.idle_tick_at(t1 + 4 * 3_600_000 + 1_000, Some(0));
        assert!(!s.is_unlocked(), "the clock ends it even while typing");
    }

    #[test]
    fn closing_the_window_hints_once_then_just_hides() {
        let rec = Arc::new(Recorder::default());
        let (_d, s) = state_with(rec.clone());
        // First close: nothing is hidden yet; the page is asked to show the hint.
        assert!(!s.close_main());
        assert!(rec.0.lock().unwrap().iter().any(|e| e == "tray-hint"));
        assert!(!s.settings().tray_hint_shown);
        // The hint was read: remembered, and it survives a restart (the settings file).
        s.tray_hint_done().unwrap();
        assert!(s.settings().tray_hint_shown);
        assert!(Settings::load(&s.0.paths.settings_file).tray_hint_shown);
        // From then on a close just hides.
        let before = rec.0.lock().unwrap().len();
        assert!(s.close_main());
        assert_eq!(rec.0.lock().unwrap().len(), before, "no second hint");
    }

    #[test]
    fn pairing_answers_reach_the_waiting_request() {
        let (_d, s) = state_with(Arc::new(NullShell));
        assert_eq!(
            s.ext_pair_respond("pair-9", true).unwrap_err().code,
            "not_found"
        );
    }

    #[test]
    fn quick_methods_are_listed_without_a_vault() {
        let (_d, s) = state_with(Arc::new(NullShell));
        let list = s.quick_methods().unwrap();
        assert!(list.iter().all(|m| !m.enabled));
        assert_eq!(
            s.quick_enable(QuickMethodId::Hello, "x".into())
                .unwrap_err()
                .code,
            // Hello is offered on Windows, but only usable where it is set up (not on every PC).
            if quick::offered().contains(&QuickMethodId::Hello)
                && quick::available(QuickMethodId::Hello, &s.0.paths.dir)
            {
                "locked"
            } else {
                "unsupported"
            }
        );
    }

    /// A shell that keeps every event with its payload.
    #[derive(Default)]
    struct Collect(StdMutex<Vec<(String, serde_json::Value)>>);
    impl Shell for Collect {
        fn emit(&self, event: &str, p: serde_json::Value) {
            self.0.lock().unwrap().push((event.to_owned(), p));
        }
        fn show_main(&self) {}
        fn show_pocket(&self) {}
        fn hide_pocket(&self) {}
        fn hide_main(&self) {}
        fn set_theme(&self, _t: crate::settings::Theme) {}
        fn main_hwnd(&self) -> Option<isize> {
            None
        }
        fn apply_shortcut(&self, _o: &str, _n: &str) -> Result<(), String> {
            Ok(())
        }
        fn set_autostart(&self, _on: bool) {}
    }
    impl Collect {
        /// The last `pair-progress` payload.
        fn pair_phase(&self) -> Option<(String, serde_json::Value)> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(e, _)| e == "pair-progress")
                .map(|(_, p)| {
                    (
                        p["phase"].as_str().unwrap_or_default().to_owned(),
                        p.clone(),
                    )
                })
        }
    }

    fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..400 {
            if f() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("timed out waiting for {what}");
    }

    #[test]
    fn sync_settings_status_and_a_round_over_a_fake_transport() {
        let shell = Arc::new(Collect::default());
        let (_d, s) = state_with(shell.clone());
        s.start_sync(
            Arc::new(sync::tests::FakeServer::default()),
            Duration::from_secs(3600),
            Duration::from_millis(10),
        );
        assert!(!s.sync_status().configured);
        s.create_vault("sync pass".into()).unwrap();
        assert_eq!(s.sync_now().unwrap().last_synced_at, None, "no server yet");

        assert_eq!(
            s.sync_set_server(Some("http://example.com".into()))
                .unwrap_err()
                .code,
            "bad_request"
        );
        let st = s
            .sync_set_server(Some(" http://localhost:9 ".into()))
            .unwrap();
        assert!(st.configured);
        let st = s.sync_now().unwrap();
        assert!(st.last_synced_at.is_some());
        assert_eq!(st.last_error, None);
        assert!(
            shell
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|(e, _)| e == "sync-status"),
            "the status is emitted"
        );
        assert!(!s.sync_set_server(None).unwrap().configured);

        s.lock().unwrap();
        assert_eq!(s.sync_now().unwrap_err().code, "locked");
        s.stop_sync();
    }

    #[test]
    fn an_edit_kicks_a_round_on_the_worker() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.start_sync(
            Arc::new(sync::tests::FakeServer::default()),
            Duration::from_secs(3600),
            Duration::from_millis(10),
        );
        s.create_vault("kick pass".into()).unwrap();
        s.sync_set_server(Some("http://localhost:9".into()))
            .unwrap();
        s.add_item(draft("Edited", "pw")).unwrap();
        wait_for("the round after the edit", || {
            s.sync_status().last_synced_at.is_some()
        });
        s.stop_sync();
    }

    #[test]
    fn devices_list_and_removal_need_the_master_password() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("dev pass".into()).unwrap();
        let list = s.devices().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].this_device);
        assert!(list[0].name.is_some(), "this device names itself");
        assert_eq!(
            s.device_remove(&list[0].id, "dev pass".into(), false)
                .unwrap_err()
                .code,
            "bad_request",
            "this device can't remove itself"
        );
        assert_eq!(
            s.device_remove("zz", "dev pass".into(), false)
                .unwrap_err()
                .code,
            "bad_request"
        );
    }

    #[test]
    fn a_device_joins_with_the_six_word_code() {
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("shared pass".into()).unwrap();
        a.add_item(draft("From A", "pw-a")).unwrap();

        let (code, port) = a.pair_start_net(0).unwrap();
        assert_eq!(code.split(' ').count(), 6);
        // A wrong word count never starts anything.
        assert_eq!(b.pair_join("one two").unwrap_err().code, "bad_request");
        b.pair_join_net(&code, vec![([127, 0, 0, 1], port).into()])
            .unwrap();
        wait_for("both emoji screens", || {
            sa.pair_phase().is_some_and(|(p, _)| p == "confirm")
                && sb.pair_phase().is_some_and(|(p, _)| p == "confirm")
        });
        let (sas_a, sas_b) = (
            sa.pair_phase().unwrap().1["sas"].clone(),
            sb.pair_phase().unwrap().1["sas"].clone(),
        );
        assert_eq!(sas_a, sas_b, "both screens show the same four emoji");
        assert_eq!(sas_a.as_array().unwrap().len(), 4);

        // The joiner waits for the Welcome, so it confirms on its own thread.
        let b2 = b.clone();
        let joiner = std::thread::spawn(move || {
            // A wrong master password leaves the pairing open.
            let first = b2.pair_confirm(true, "not it".into());
            assert!(first.is_err());
            b2
        });
        // The sponsor needs the right password; a wrong one is refused and can be retried.
        assert_eq!(
            a.pair_confirm(true, "wrong".into()).unwrap_err().code,
            "wrong_password"
        );
        a.pair_confirm(true, "shared pass".into()).unwrap();
        let b = joiner.join().unwrap();
        assert_eq!(
            b.status().unwrap().state,
            VaultState::None,
            "still not joined"
        );
        assert_eq!(
            b.pair_confirm(true, "not it".into()).unwrap_err().code,
            "wrong_password"
        );
        b.pair_confirm(true, "shared pass".into()).unwrap();

        assert_eq!(b.status().unwrap().state, VaultState::Unlocked);
        let titles: Vec<_> = b
            .list(false, None, None)
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.title)
            .collect();
        assert_eq!(titles, ["From A"]);
        assert_eq!(a.devices().unwrap().len(), 2);
        assert_eq!(b.devices().unwrap().len(), 2);
        assert_eq!(sb.pair_phase().unwrap().0, "done");
        assert_eq!(sa.pair_phase().unwrap().0, "done");
        // The joiner's vault opens again with the same keys.
        b.lock().unwrap();
        b.unlock("shared pass".into()).unwrap();
    }

    #[test]
    fn a_wrong_code_ends_the_pairing_for_good() {
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("pass".into()).unwrap();
        let (_code, port) = a.pair_start_net(0).unwrap();
        // Another code: the instance name differs, so the sponsor never answers; the joiner keeps
        // looking until it is cancelled.
        let other = WordCode::generate().unwrap();
        b.pair_join_net(other.as_str(), vec![([127, 0, 0, 1], port).into()])
            .unwrap();
        b.pair_cancel();
        wait_for("the cancel", || {
            sb.pair_phase().is_some_and(|(p, _)| p == "failed")
        });
        a.pair_cancel();
        assert_eq!(
            a.pair_confirm(true, "pass".into()).unwrap_err().code,
            "pair_failed"
        );
    }

    /// Records what the app tells Windows about its passkey plugin.
    #[derive(Default)]
    struct FakeRegistry {
        registered: StdMutex<Vec<bool>>,
        synced: StdMutex<Vec<Vec<keylet_platform::win_passkey::ctap::CredentialMeta>>>,
        refuse: bool,
    }
    impl crate::plugin::PluginRegistry for FakeRegistry {
        fn set_registered(&self, on: bool) -> ApiResult<()> {
            if self.refuse {
                return Err(ApiError::unsupported("not packaged"));
            }
            self.registered.lock().unwrap().push(on);
            Ok(())
        }
        fn sync(
            &self,
            items: &[keylet_platform::win_passkey::ctap::CredentialMeta],
        ) -> ApiResult<()> {
            self.synced.lock().unwrap().push(items.to_vec());
            Ok(())
        }
    }

    #[test]
    fn the_windows_passkey_toggle_registers_and_a_refusal_changes_nothing() {
        let (_d, s) = state_with(Arc::new(NullShell));
        let reg = Arc::new(FakeRegistry::default());
        s.set_plugin_registry(reg.clone());
        let on = SettingsPatch {
            windows_passkeys: Some(true),
            ..Default::default()
        };
        assert!(s.settings_set(&on).unwrap().windows_passkeys);
        let off = SettingsPatch {
            windows_passkeys: Some(false),
            ..Default::default()
        };
        assert!(!s.settings_set(&off).unwrap().windows_passkeys);
        assert_eq!(*reg.registered.lock().unwrap(), [true, false]);

        let refusing = Arc::new(FakeRegistry {
            refuse: true,
            ..Default::default()
        });
        s.set_plugin_registry(refusing);
        assert_eq!(s.settings_set(&on).unwrap_err().code, "unsupported");
        assert!(
            !s.settings().windows_passkeys,
            "a refused change is not saved"
        );
    }

    #[test]
    fn the_passkey_backend_creates_signs_and_tells_windows() {
        use keylet_platform::win_passkey::ctap::{
            CtapError, GetAssertionRequest, MakeCredentialRequest, PasskeyBackend,
        };
        let (_d, s) = state_with(Arc::new(NullShell));
        let reg = Arc::new(FakeRegistry::default());
        s.set_plugin_registry(reg.clone());
        s.create_vault("plugin pass".into()).unwrap();
        s.settings_set(&SettingsPatch {
            windows_passkeys: Some(true),
            ..Default::default()
        })
        .unwrap();
        let backend = crate::passkeys::VaultBackend::with_wait(
            s.clone(),
            std::time::Duration::from_millis(50),
        )
        .with_verifier(Arc::new(|_, _| Ok(true)), std::time::Duration::from_secs(5));
        assert!(!backend.is_locked());

        let made = backend
            .make_credential(
                MakeCredentialRequest {
                    client_data_hash: vec![7; 32],
                    rp_id: "example.com".into(),
                    rp_name: "Example".into(),
                    user_id: vec![1, 2, 3],
                    user_name: "sam".into(),
                    user_display_name: "Sam".into(),
                    algorithms: vec![-7],
                    exclude_credentials: Vec::new(),
                    resident_key: true,
                    user_verification: true,
                },
                0,
            )
            .unwrap();
        assert!(!made.credential_id.is_empty());
        assert!(!made.attestation_object.is_empty());
        wait_for("the passkey list for Windows", || {
            reg.synced.lock().unwrap().last().is_some_and(|l| {
                l.len() == 1 && l[0].rp_id == "example.com" && l[0].user_name == "sam"
            })
        });

        let get = |allow: Vec<Vec<u8>>| GetAssertionRequest {
            rp_id: "example.com".into(),
            client_data_hash: vec![9; 32],
            allow_credentials: allow,
            user_verification: true,
        };
        let a = backend.get_assertion(get(Vec::new()), 0).unwrap();
        assert_eq!(a.credential_id, made.credential_id);
        assert!(!a.signature.is_empty());
        assert_eq!(
            backend
                .get_assertion(get(vec![vec![0xee; 16]]), 0)
                .unwrap_err(),
            CtapError::NoCredentials
        );
        let other = GetAssertionRequest {
            rp_id: "other.example".into(),
            ..get(Vec::new())
        };
        assert_eq!(
            backend.get_assertion(other, 0).unwrap_err(),
            CtapError::NoCredentials
        );

        // Deleting the login tells Windows again.
        let id = s.list(false, None, None).unwrap().items[0].id.clone();
        s.trash(id).unwrap();
        wait_for("the list after the delete", || {
            reg.synced.lock().unwrap().last().is_some_and(Vec::is_empty)
        });

        // Locked: the request waits for the unlock, then gives up.
        s.lock().unwrap();
        assert!(backend.is_locked());
        assert_eq!(
            backend.get_assertion(get(Vec::new()), 0).unwrap_err(),
            CtapError::Locked
        );
    }

    fn make_req(user: &str, uv: bool) -> keylet_platform::win_passkey::ctap::MakeCredentialRequest {
        keylet_platform::win_passkey::ctap::MakeCredentialRequest {
            client_data_hash: vec![7; 32],
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_id: user.as_bytes().to_vec(),
            user_name: user.into(),
            user_display_name: user.into(),
            algorithms: vec![-7],
            exclude_credentials: Vec::new(),
            resident_key: true,
            user_verification: uv,
        }
    }

    /// The first event of this kind, once it arrives.
    fn wait_event(shell: &Collect, name: &str) -> serde_json::Value {
        let mut found = None;
        wait_for(name, || {
            found = shell
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|(e, _)| e == name)
                .map(|(_, p)| p.clone());
            found.is_some()
        });
        found.unwrap()
    }

    #[test]
    fn passkeys_need_a_fresh_check_of_the_user() {
        use keylet_platform::win_passkey::ctap::{CtapError, PasskeyBackend};
        use std::sync::atomic::{AtomicBool, Ordering};
        let shell = Arc::new(Collect::default());
        let (_d, s) = state_with(shell.clone());
        s.create_vault("plugin pass".into()).unwrap();
        let wait = std::time::Duration::from_secs(5);

        // Hello says no (cancelled): refused, nothing stored.
        let no = crate::passkeys::VaultBackend::with_wait(s.clone(), wait)
            .with_verifier(Arc::new(|_, _| Ok(false)), wait);
        assert_eq!(
            no.make_credential(make_req("sam", false), 0).unwrap_err(),
            CtapError::OperationDenied
        );
        // No Hello and the request requires UV: refused without asking.
        let none = crate::passkeys::VaultBackend::with_wait(s.clone(), wait).with_verifier(
            Arc::new(|_, _| Err(keylet_platform::Error::Unavailable)),
            wait,
        );
        assert_eq!(
            none.make_credential(make_req("sam", true), 0).unwrap_err(),
            CtapError::OperationDenied
        );
        assert!(s.list(false, None, None).unwrap().items.is_empty());

        // No Hello, no UV needed: the Pocket asks; "Continue" lets it through (not verified).
        let answered = Arc::new(AtomicBool::new(false));
        let (s2, shell2, answered2) = (s.clone(), shell.clone(), answered.clone());
        let asker = std::thread::spawn(move || {
            let ev = wait_event(&shell2, "passkey-confirm");
            assert_eq!(ev["rpId"], "example.com");
            assert_eq!(ev["userName"], "sam");
            answered2.store(true, Ordering::SeqCst);
            s2.passkey_confirm_respond(ev["id"].as_str().unwrap(), true)
                .unwrap();
        });
        let presence = crate::passkeys::VaultBackend::with_wait(s.clone(), wait).with_verifier(
            Arc::new(|_, _| Err(keylet_platform::Error::Unavailable)),
            wait,
        );
        presence.make_credential(make_req("sam", false), 0).unwrap();
        asker.join().unwrap();
        assert!(answered.load(Ordering::SeqCst));
        // A late answer finds nothing waiting.
        assert_eq!(
            s.passkey_confirm_respond("passkey-0", true)
                .unwrap_err()
                .code,
            "not_found"
        );
        // Declining (here: no answer in time) refuses.
        let short = crate::passkeys::VaultBackend::with_wait(s.clone(), wait).with_verifier(
            Arc::new(|_, _| Err(keylet_platform::Error::Unavailable)),
            std::time::Duration::from_millis(50),
        );
        assert_eq!(
            short
                .make_credential(make_req("kim", false), 0)
                .unwrap_err(),
            CtapError::OperationDenied
        );
    }

    #[test]
    fn several_passkeys_make_the_owner_choose() {
        use keylet_platform::win_passkey::ctap::{CtapError, GetAssertionRequest, PasskeyBackend};
        let shell = Arc::new(Collect::default());
        let (_d, s) = state_with(shell.clone());
        s.create_vault("plugin pass".into()).unwrap();
        let wait = std::time::Duration::from_secs(5);
        let backend = Arc::new(
            crate::passkeys::VaultBackend::with_wait(s.clone(), wait)
                .with_verifier(Arc::new(|_, _| Ok(true)), wait),
        );
        let _sam = backend.make_credential(make_req("sam", false), 0).unwrap();
        let kim = backend.make_credential(make_req("kim", false), 0).unwrap();
        let req = || GetAssertionRequest {
            rp_id: "example.com".into(),
            client_data_hash: vec![9; 32],
            allow_credentials: Vec::new(),
            user_verification: true,
        };

        let b2 = backend.clone();
        let call = std::thread::spawn(move || b2.get_assertion(req(), 0));
        let ev = wait_event(&shell, "passkey-choose");
        let options = ev["options"].as_array().unwrap();
        assert_eq!(options.len(), 2);
        let kim_hex = dto::hex(&kim.credential_id);
        assert!(
            options
                .iter()
                .any(|o| o["credentialId"] == kim_hex.as_str() && o["userName"] == "kim")
        );
        s.passkey_choose_respond(ev["id"].as_str().unwrap(), Some(kim_hex))
            .unwrap();
        let a = call.join().unwrap().unwrap();
        assert_eq!(a.credential_id, kim.credential_id);

        // Cancelling the chooser cancels the request.
        shell.0.lock().unwrap().clear();
        let b3 = backend.clone();
        let call = std::thread::spawn(move || b3.get_assertion(req(), 0));
        let ev = wait_event(&shell, "passkey-choose");
        s.passkey_choose_respond(ev["id"].as_str().unwrap(), None)
            .unwrap();
        assert_eq!(
            call.join().unwrap().unwrap_err(),
            CtapError::OperationDenied
        );
    }

    #[test]
    fn junk_connections_do_not_end_the_pairing() {
        use std::io::{Read, Write};
        use std::net::{TcpStream, UdpSocket};
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("shared pass".into()).unwrap();
        let (code, port) = a.pair_start_net(0).unwrap();

        // Ask the sponsor's UDP responder for its TCP port, like a joiner would.
        let probe = {
            let name = keylet_pair::code::lan_instance_name(&WordCode::parse(&code).unwrap());
            [b"KEYLETPAIR1".as_slice(), name.as_bytes()].concat()
        };
        let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        udp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        udp.send_to(&probe, ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let tcp_port = u16::from_be_bytes([buf[n - 2], buf[n - 1]]);
        // The same address asking again at once is not answered (rate limit).
        udp.send_to(&probe, ("127.0.0.1", port)).unwrap();
        udp.set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        assert!(udp.recv_from(&mut buf).is_err());

        // Junk: not a frame at all, a frame of garbage, and a connection that just closes.
        let mut c = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut sink = Vec::new();
        let _ = c.read_to_end(&mut sink);
        let mut c = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
        c.write_all(&[0, 0, 0, 4, 1, 2, 3, 4]).unwrap();
        let _ = c.read_to_end(&mut sink);
        drop(TcpStream::connect(("127.0.0.1", tcp_port)).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_ne!(
            sa.pair_phase().unwrap().0,
            "failed",
            "the session survives junk"
        );

        // The real joiner still gets through.
        b.pair_join_net(&code, vec![([127, 0, 0, 1], port).into()])
            .unwrap();
        wait_for("both emoji screens", || {
            sa.pair_phase().is_some_and(|(p, _)| p == "confirm")
                && sb.pair_phase().is_some_and(|(p, _)| p == "confirm")
        });
    }
}
