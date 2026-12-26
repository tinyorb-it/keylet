//! `AppState`: everything the commands do, with no window or Tauri types in it (windows are behind
//! [`Shell`]). Commands in `commands.rs` are thin wrappers, so this is what the tests exercise.

use crate::agents::{Agents, ExtCore};
use crate::bridge::{Hub, HubUi, VaultSlot};
use crate::clip::Clip;
use crate::dto::{
    self, DeviceInfo, ExportReport, ExtDevice, Field, GeneratorKind, GeneratorRow, HistoryRow,
    ImportPreview, ImportResult, ItemDetail, ItemDraft, ItemHistory, ItemKind, ItemSummary,
    LockAllOutcome, NmBrowser, Page, PassphraseOptions, PasswordOptions, QuickMethodId,
    QuickMethodInfo, RecoveryKit, RemoteLockNotice, Strength, TotpCode, VaultState, VaultStatus,
};
use crate::error::{ApiError, ApiResult};
use crate::files;
use crate::kinds::{CollectionInfo, Counts, NewTypesNotice, OtherDraft, Scopes};
use crate::mdns::Net;
use crate::pair::{self, PairHost};
use crate::plugin::{PluginRegistry, SystemRegistry};
use crate::quick;
use crate::settings::{Settings, SettingsPatch};
use crate::shell::Shell;
use crate::sync::{self, Driver, SyncHost, SyncStatus, Transport};
use crate::transfer::{self, TransferCounts};
use crate::wipe::{Eraser, HelloKey, SystemHello};
use keylet_ext_host::{BridgeCore, ExtStore, ServerConfig, ServerHandle, UsageStore};
use keylet_ffi::{
    self as core, DeviceMetaRecord, ExportFormat, KdfClass, KeyletError, KeyletVault,
    PendingImport, SyncReportRecord,
};
use keylet_pair::code::WordCode;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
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
    core: ExtCore,
    server: Option<ServerHandle>,
}

struct Pending {
    import: Arc<PendingImport>,
    skipped: u32,
    /// What the file held, by kind, when it was read (the sentence after the commit uses it).
    counts: TransferCounts,
}

/// A fresh check of the person (Windows Hello): `Ok(true)` verified, `Ok(false)` cancelled or
/// failed, `Err` when there is no Hello. Replaced in tests.
pub type Verifier = Arc<dyn Fn(&str, Option<isize>) -> keylet_platform::Result<bool> + Send + Sync>;

/// Where the app keeps things. `vault_file` is `<dir>/vault.keyletdb` unless `--vault-path` (debug).
#[derive(Debug, Clone)]
pub struct Paths {
    pub vault_file: PathBuf,
    /// The vault file's folder: device keys, quick-unlock blobs and state, extension key and pairs.
    pub dir: PathBuf,
    pub settings_file: PathBuf,
    /// The sync server address (`sync.json`, next to the settings).
    pub sync_file: PathBuf,
    /// The favicon cache's folder. It lives in the app's cache folder, so a remote wipe needs to
    /// be told where (`with_icons_dir`).
    pub icons_dir: PathBuf,
}

impl Paths {
    pub fn new(vault_file: PathBuf, config_dir: &Path) -> Self {
        let dir = vault_file
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Self {
            vault_file,
            settings_file: config_dir.join("settings.json"),
            sync_file: config_dir.join("sync.json"),
            icons_dir: dir.join("site-icons"),
            dir,
        }
    }

    /// Where the favicon cache is kept (the app's cache folder).
    pub fn with_icons_dir(mut self, dir: PathBuf) -> Self {
        self.icons_dir = dir;
        self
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
    /// The fresh check before an SSH private key is copied (ADR 0011 section 11).
    verifier: Arc<Mutex<Verifier>>,
    /// The Agent Bridge (ADR 0009): `keylet-agent` connections, prompts and grants.
    agents: Agents,
    /// What deletes this device's files, keys and Hello credential when it is removed (ADR 0008).
    eraser: Arc<Eraser>,
    /// This device was removed and erased itself: every command answers `device_removed` until
    /// `removal_ack`.
    wiped: AtomicBool,
    /// "Locked from <device> at <time>", until the next unlock.
    remote_lock: Mutex<Option<RemoteLockNotice>>,
    /// The master password between the two steps of the upgraded vault's Recovery Kit (ADR 0013
    /// V6), until commit, cancel or lock.
    chain_kit_pw: Mutex<Option<Zeroizing<String>>>,
    /// A joiner's post-quantum seeds, under a pending name until the vault id is known.
    pair_pq: Mutex<Option<Arc<crate::pqkeys::DesktopPqKeyStore>>>,
    /// Held while an unfinished wipe is finished, and while a vault is made or joined: the two
    /// share a folder, and the first must not delete the second's files.
    wipe_retry: Mutex<()>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    pub fn new(paths: Paths, shell: Arc<dyn Shell>) -> Self {
        Self::with_hello(paths, shell, Arc::new(SystemHello))
    }

    /// `new`, with another Windows Hello key store (tests).
    pub fn with_hello(paths: Paths, shell: Arc<dyn Shell>, hello: Arc<dyn HelloKey>) -> Self {
        let settings = Settings::load(&paths.settings_file);
        let eraser = Arc::new(Eraser::new(
            paths.dir.clone(),
            paths.icons_dir.clone(),
            hello,
        ));
        let hub = Arc::new(Hub::new(
            Arc::clone(&shell),
            Arc::new(Clip::default()),
            settings.clipboard_clear_seconds,
        ));
        let verifier: Arc<Mutex<Verifier>> = Arc::new(Mutex::new(Arc::new(|message, hwnd| {
            keylet_platform::quick::verify_user(message, hwnd)
        })));
        let agents = Agents::new(Arc::clone(&hub), Arc::clone(&shell), Arc::clone(&verifier));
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
            verifier,
            agents,
            eraser,
            wiped: AtomicBool::new(false),
            remote_lock: Mutex::new(None),
            chain_kit_pw: Mutex::new(None),
            pair_pq: Mutex::new(None),
            wipe_retry: Mutex::new(()),
        }));
        // The agent bridge reaches the vault the way the commands do: the file is opened on first use.
        let weak = Arc::downgrade(&state.0);
        state.0.agents.set_vault_provider(Arc::new(move || {
            let s = Self(weak.upgrade()?);
            s.handle().ok().flatten()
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

    /// The favicon cache's folder.
    pub fn icons_dir(&self) -> &Path {
        &self.0.paths.icons_dir
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.0.hub
    }

    /// The Agent Bridge (Settings > Agents, the approval prompts).
    pub fn agents(&self) -> &Agents {
        &self.0.agents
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
        self.prepare(&v);
        Ok(Some(self.0.slot.set_if_empty(v)))
    }

    /// Puts a new vault's handle in the shared slot.
    fn install(&self, v: Arc<KeyletVault>) {
        self.prepare(&v);
        self.0.slot.set(v);
    }

    /// Sets the wipe executor: a device that was removed erases itself at its next unlock or sync
    /// round (ADR 0008 section 3).
    fn prepare(&self, v: &KeyletVault) {
        let eraser: Arc<dyn core::WipeExecutor> = self.0.eraser.clone();
        let _ = v.set_wipe_executor(eraser);
        // This device's post-quantum seeds (ADR 0013 C10), before any unlock.
        if let Ok(id) = v.vault_id() {
            let _ = v.set_key_store(self.key_store_for(&id));
        }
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
        *self.0.remote_lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        let none = |state| VaultStatus {
            state,
            vault_id: None,
            quick: Vec::new(),
            quick_needs_password: false,
            keyring_warning: false,
            remote_lock: None,
        };
        if self.0.wiped.load(Ordering::SeqCst) {
            return Ok(none(VaultState::Removed));
        }
        let Some(v) = self.handle()? else {
            return Ok(none(VaultState::None));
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
            remote_lock: self
                .0
                .remote_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|_| !v.is_unlocked()),
            vault_id: Some(id),
            quick,
        })
    }

    fn wipe_retry(&self) -> MutexGuard<'_, ()> {
        self.0.wipe_retry.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Finishes wipes that could not finish before the app closed (ADR 0013, roadmap 1.4e). Runs
    /// at every start, in the background: the Linux keyring step may take seconds.
    pub fn resume_wipes(&self) {
        let _retry = self.wipe_retry();
        let dir = &self.0.paths.dir;
        for id in crate::wipe::unfinished(dir) {
            // Asked for each marker, as late as possible.
            let vault = match self.handle() {
                Ok(v) => v,
                // There is a vault file that can't be read now: it may be any vault, so delete
                // nothing. The marker stays for the next start.
                Err(_) => return,
            };
            let left = match vault {
                Some(v) => match v.vault_id() {
                    // This device joined the same vault again: the old order must not run on it.
                    Ok(now) if now == id => {
                        if !v.is_wiped() {
                            let _ = std::fs::remove_file(core::wipe_marker(dir, &id));
                        }
                        continue;
                    }
                    Ok(_) => self.0.eraser.resume(&id, None),
                    Err(_) => return,
                },
                // "No vault" must be certain: a folder that can't be read is not an empty one.
                None if !matches!(self.0.paths.vault_file.try_exists(), Ok(false)) => return,
                None => self.0.eraser.resume(&id, Some(&self.0.paths.vault_file)),
            };
            if !left.is_empty() {
                eprintln!("keylet: a wipe is not finished: {}", left.join(", "));
            }
        }
    }

    /// Call after saving keys of vault `id`. A sync round can wipe this device at any moment, also
    /// between two steps of an unlock; what was saved after the wipe is then deleted again.
    fn undo_if_wiped(&self, v: &KeyletVault, id: &str) -> ApiResult<()> {
        if !v.is_wiped() {
            return Ok(());
        }
        self.0.eraser.finish(id);
        Err(self.unlock_failed(v, KeyletError::DeviceRemoved))
    }

    pub fn create_vault(&self, password: String) -> ApiResult<RecoveryKit> {
        let password = Zeroizing::new(password);
        let _retry = self.wipe_retry();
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
        self.install(v);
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
        self.refuse_when_wiped()?;
        let v = self.handle_or_no_vault()?;
        let id = v.vault_id()?;
        let keys = self.device_keys(&id)?;
        self.undo_if_wiped(&v, &id)?;
        let was = v.is_unlocked();
        v.unlock((*password).clone(), keys.to_vec())
            .map_err(|e| self.unlock_failed(&v, e))?;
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
        self.refuse_when_wiped()?;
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
        self.undo_if_wiped(&v, &id)?;
        let was = v.is_unlocked();
        match v.unlock_with_secret(luk.to_vec(), keys.to_vec()) {
            Ok(()) => {}
            Err(KeyletError::WrongPassword) => {
                // The password changed since: every wrap is stale (ADR 0005).
                self.wipe_quick(&id);
                return Err(KeyletError::WrongPassword.into());
            }
            Err(e) => return Err(self.unlock_failed(&v, e)),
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
        self.chain_kit_cancel();
        if let Some(v) = self.0.slot.handle() {
            v.lock()?;
            // Again: a pairing that was just starting has its session in place by now, or sees the
            // lock itself (`pair_start_net`).
            self.cancel_pair();
            // Whatever sheet was open is gone with the lock; a lock that waited for it is now
            // done, and the unlock screen says who asked for it.
            if let Ok(Some(rec)) = v.set_admin_sheet_open(false) {
                *self.0.remote_lock.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(RemoteLockNotice::from_core(&rec));
                let _ = v.take_remote_lock();
            }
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
        // Every agent grant ends with the lock (ADR 0009 section 3).
        self.0.agents.locked();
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
        self.refuse_when_wiped()?;
        let v = self.handle_or_no_vault()?;
        let id = v.vault_id()?;
        let keys = self.device_keys(&id)?;
        self.undo_if_wiped(&v, &id)?;
        v.recover((*key).clone(), (*new).clone(), keys.to_vec())
            .map_err(|e| self.unlock_failed(&v, e))?;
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
            .map(|r| {
                let passkey = r.kind == core::ItemKind::Login && Self::passkey_flag(v, &r.id);
                ItemSummary::from_core(r, passkey)
            })
            .collect()
    }

    /// Whether `r` belongs in a list narrowed to a kind and/or one collection.
    fn in_scope(r: &core::ItemSummary, kind: Option<ItemKind>, collection: Option<&str>) -> bool {
        kind.is_none_or(|k| ItemKind::from_core(r.kind) == k)
            && collection.is_none_or(|c| r.collections.iter().any(|x| x == c))
    }

    /// Every kind, newest first.
    pub fn list(
        &self,
        trashed: bool,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> ApiResult<Page<ItemSummary>> {
        self.list_in(trashed, None, None, cursor, limit)
    }

    /// The list of one sidebar entry: a kind (None = All Items) and/or one collection.
    pub fn list_in(
        &self,
        trashed: bool,
        kind: Option<ItemKind>,
        collection: Option<String>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> ApiResult<Page<ItemSummary>> {
        let v = self.open_vault()?;
        let mut rows: Vec<core::ItemSummary> = v
            .list()?
            .into_iter()
            .filter(|r| r.trashed == trashed && Self::in_scope(r, kind, collection.as_deref()))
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

    /// Search over every kind, inside the sidebar entry the person is in. The core decides what
    /// matches: titles, logins' sites and users, identities' names, card holders, SSH comments
    /// and secure note bodies, never a secret field (ADR 0011 section 6).
    pub fn search(&self, query: String, limit: Option<u32>) -> ApiResult<Vec<ItemSummary>> {
        self.search_in(query, None, None, limit)
    }

    pub fn search_in(
        &self,
        query: String,
        kind: Option<ItemKind>,
        collection: Option<String>,
        limit: Option<u32>,
    ) -> ApiResult<Vec<ItemSummary>> {
        let v = self.open_vault()?;
        let limit = limit.map_or(DEFAULT_PAGE, |l| (l as usize).clamp(1, MAX_PAGE));
        let rows: Vec<_> = v
            .search(query)?
            .into_iter()
            .filter(|r| !r.trashed && Self::in_scope(r, kind, collection.as_deref()))
            .take(limit)
            .collect();
        Ok(Self::summaries(&v, &rows))
    }

    /// The detail of any kind. A card's number, an identity's ID numbers and an SSH key's private
    /// half are flags only: `reveal_field` and `copy_field` read them.
    fn detail_of(v: &KeyletVault, id: &str) -> ApiResult<ItemDetail> {
        let id = id.to_owned();
        Ok(match v.item_kind(id.clone())? {
            core::ItemKind::Login => {
                ItemDetail::from_record(&v.get(id.clone())?).in_collections(v.item_collections(id)?)
            }
            core::ItemKind::Note => ItemDetail::from_note(&v.get_note(id)?),
            core::ItemKind::Card => ItemDetail::from_card(&v.get_card(id)?),
            core::ItemKind::Identity => ItemDetail::from_identity(&v.get_identity(id)?),
            core::ItemKind::SshKey => ItemDetail::from_ssh(&v.get_ssh_key(id)?),
        })
    }

    pub fn get_item(&self, id: String) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        Self::detail_of(&v, &id)
    }

    pub fn add_item(&self, draft: ItemDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let id = v.add(draft.into_input(None))?;
        self.kick_sync();
        Self::detail_of(&v, &id)
    }

    pub fn update_item(&self, id: String, draft: ItemDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let base = v.get(id.clone())?;
        v.update(id.clone(), draft.into_input(Some(&base)))?;
        self.passkeys_changed();
        Self::detail_of(&v, &id)
    }

    /// A new secure note, card, identity or SSH key (the key is made by `ssh_key_generate` or
    /// `ssh_key_import`; a bare SSH draft is `bad_request`).
    pub fn add_other(&self, draft: OtherDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let id = match draft {
            OtherDraft::Note(d) => v.add_note(d.into_input(None))?,
            OtherDraft::Card(d) => v.add_card(d.into_input(None))?,
            OtherDraft::Identity(d) => v.add_identity(d.into_input(None))?,
            OtherDraft::SshKey(_) => {
                return Err(ApiError::bad_request(
                    "Generate a key or import one to make an SSH key.",
                ));
            }
        };
        self.kick_sync();
        Self::detail_of(&v, &id)
    }

    /// Saves the edits of a secure note, card, identity or SSH key (its title, notes, star and
    /// comment: the key never changes). Omitted text fields keep their value.
    pub fn update_other(&self, id: String, draft: OtherDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        match draft {
            OtherDraft::Note(d) => {
                let input = d.into_input(Some(&v.get_note(id.clone())?));
                v.update_note(id.clone(), input)?;
            }
            OtherDraft::Card(d) => {
                let input = d.into_input(Some(&v.get_card(id.clone())?));
                v.update_card(id.clone(), input)?;
            }
            OtherDraft::Identity(d) => {
                let input = d.into_input(Some(&v.get_identity(id.clone())?));
                v.update_identity(id.clone(), input)?;
            }
            OtherDraft::SshKey(d) => {
                let base = v.get_ssh_key(id.clone())?;
                v.update_ssh_key(
                    id.clone(),
                    d.title.trim().to_owned(),
                    d.notes.unwrap_or(base.notes),
                    d.favorite.unwrap_or(base.favorite),
                    d.comment,
                )?;
            }
        }
        self.kick_sync();
        Self::detail_of(&v, &id)
    }

    /// Makes an ed25519 key in the core. `comment` is published wherever the public key goes;
    /// it defaults to the title.
    pub fn ssh_key_generate(
        &self,
        title: String,
        comment: Option<String>,
    ) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let comment = comment
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        let id = v.ssh_key_generate(title.trim().to_owned(), comment)?;
        self.kick_sync();
        Self::detail_of(&v, &id)
    }

    /// Imports an OpenSSH private key the person pasted or picked. A protected key needs its
    /// passphrase (`ssh_passphrase_required`, `ssh_wrong_passphrase`); neither it nor the key is
    /// kept anywhere but the vault.
    pub fn ssh_key_import(
        &self,
        title: String,
        private_key: String,
        passphrase: Option<String>,
        comment: Option<String>,
    ) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let comment = comment
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        let passphrase = passphrase.filter(|p| !p.is_empty());
        let id = v.ssh_key_import(title.trim().to_owned(), private_key, passphrase, comment)?;
        self.kick_sync();
        Self::detail_of(&v, &id)
    }

    /// Copies an SSH private key in Rust, after a fresh check of the person: Windows Hello, or the
    /// master password when none is given and Hello isn't available (`password_required`). The key
    /// never reaches the page, and a refused check reads nothing from the vault (ADR 0011 section 11).
    pub fn ssh_private_copy(&self, id: String, password: Option<String>) -> ApiResult<()> {
        let v = self.open_vault()?;
        if v.item_kind(id.clone())? != core::ItemKind::SshKey {
            return Err(ApiError::bad_request("That isn't an SSH key."));
        }
        let pem = match password.filter(|p| !p.is_empty()) {
            // The core checks the password with the same throttle as an unlock.
            Some(p) => Zeroizing::new(v.ssh_key_private(id, p)?),
            None => {
                let verify = self
                    .0
                    .verifier
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match verify("Copy this SSH private key", self.0.shell.main_hwnd()) {
                    // The core can't see this check: nothing else may call the unchecked read.
                    Ok(true) => Zeroizing::new(v.ssh_key_private_after_local_auth(id)?),
                    Ok(false) => return Err(ApiError::new("cancelled", "Cancelled.")),
                    Err(_) => {
                        return Err(ApiError::new(
                            "password_required",
                            "Windows Hello isn't available. Enter your master password.",
                        ));
                    }
                }
            }
        };
        self.0.hub.copy(&pem);
        Ok(())
    }

    /// Replaces the fresh-check step (tests).
    pub fn set_verifier(&self, verifier: Verifier) {
        *self.0.verifier.lock().unwrap_or_else(|e| e.into_inner()) = verifier;
    }

    // ------------------------------------------------------------ collections (ADR 0011 section 5)

    /// The sidebar in one answer: counts for every entry and the collections in order.
    pub fn scopes(&self) -> ApiResult<Scopes> {
        let v = self.open_vault()?;
        let mut c = Counts::default();
        for r in v.list()? {
            if r.trashed {
                c.trash += 1;
                continue;
            }
            c.all += 1;
            match r.kind {
                core::ItemKind::Login => {
                    c.login += 1;
                    c.codes += u32::from(r.has_totp);
                }
                core::ItemKind::Note => c.note += 1,
                core::ItemKind::Card => c.card += 1,
                core::ItemKind::Identity => c.identity += 1,
                core::ItemKind::SshKey => c.ssh_key += 1,
            }
        }
        let collections: Vec<CollectionInfo> = v
            .collections()?
            .iter()
            .map(CollectionInfo::from_core)
            .collect();
        c.trash += u32::try_from(collections.iter().filter(|x| x.trashed).count()).unwrap_or(0);
        Ok(Scopes {
            counts: c,
            collections,
        })
    }

    fn collection_info(v: &KeyletVault, id: &str) -> ApiResult<CollectionInfo> {
        v.collections()?
            .iter()
            .find(|c| c.id == id)
            .map(CollectionInfo::from_core)
            .ok_or_else(ApiError::not_found)
    }

    /// A new collection at the end of the sidebar. `icon` and `color` are keys of the fixed Keylet
    /// sets ("" = the default).
    pub fn collection_create(
        &self,
        name: String,
        icon: String,
        color: String,
    ) -> ApiResult<CollectionInfo> {
        let v = self.open_vault()?;
        let id = v.create_collection(name.trim().to_owned(), icon, color)?;
        self.kick_sync();
        Self::collection_info(&v, &id)
    }

    pub fn collection_update(
        &self,
        id: String,
        name: String,
        icon: String,
        color: String,
    ) -> ApiResult<CollectionInfo> {
        let v = self.open_vault()?;
        v.update_collection(id.clone(), name.trim().to_owned(), icon, color)?;
        self.kick_sync();
        Self::collection_info(&v, &id)
    }

    /// Moves a collection to just after `after` (a collection id), or to the top when none.
    pub fn collection_move(&self, id: String, after: Option<String>) -> ApiResult<()> {
        self.open_vault()?.move_collection(id, after)?;
        self.kick_sync();
        Ok(())
    }

    /// To the Trash; its items are not touched.
    pub fn collection_trash(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.trash_collection(id)?;
        self.kick_sync();
        Ok(())
    }

    pub fn collection_restore(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.restore_collection(id)?;
        self.kick_sync();
        Ok(())
    }

    pub fn collection_delete_forever(&self, id: String) -> ApiResult<()> {
        self.open_vault()?.delete_collection_forever(id)?;
        self.kick_sync();
        Ok(())
    }

    /// "Add to…", the chips in a detail and a drop on a collection: adds every item to every
    /// collection of `add` and removes it from every one of `remove`. Returns how many items changed.
    pub fn set_collections(
        &self,
        item_ids: Vec<String>,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let n = v.set_collections(item_ids, add, remove)?;
        if n > 0 {
            self.kick_sync();
        }
        Ok(n)
    }

    /// The one-time notice after the first note, card, identity, SSH key or collection is made:
    /// other devices may not show them yet. `None` once it has been shown, and while this is the
    /// vault's only device (asked again on the next new kind). Returning it counts as shown.
    pub fn new_types_notice(&self) -> ApiResult<Option<NewTypesNotice>> {
        let v = self.open_vault()?;
        if self.settings().new_types_notice_shown {
            return Ok(None);
        }
        let Some(notice) = NewTypesNotice::make(&v.devices()?) else {
            return Ok(None);
        };
        self.settings_set(&SettingsPatch {
            new_types_notice_shown: Some(true),
            ..Default::default()
        })?;
        Ok(Some(notice))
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

    /// "Delete forever" needs the master password (ADR 0010 R2); a wrong one counts toward the same
    /// back-off as unlocking.
    pub fn delete_forever(&self, id: String, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        self.open_vault()?.delete_forever(id, (*password).clone())?;
        self.passkeys_changed();
        Ok(())
    }

    /// Items need the master password (one check for all of them); a Trash that holds only
    /// collections does not.
    pub fn empty_trash(&self, password: Option<String>) -> ApiResult<u32> {
        let password = password.map(Zeroizing::new);
        let v = self.open_vault()?;
        let ids: Vec<String> = v
            .list()?
            .into_iter()
            .filter(|r| r.trashed)
            .map(|r| r.id)
            .collect();
        let mut n = 0;
        if !ids.is_empty() {
            let Some(password) = password else {
                return Err(ApiError::bad_request(
                    "Enter your master password to delete items for good.",
                ));
            };
            n += ids.len() as u32;
            v.delete_forever_many(ids, (*password).clone())?;
        }
        // Collections in the Trash go too; their items were never touched.
        for c in v
            .collections()?
            .into_iter()
            .filter(|c| c.trashed_ms.is_some())
        {
            v.delete_collection_forever(c.id)?;
            n += 1;
        }
        self.passkeys_changed();
        Ok(n)
    }

    /// Moves each item to the Trash (bulk selection). Returns how many moved; the first failure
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

    /// Writes the favourite flag of one item of any kind, leaving every other field as it is.
    fn set_favorite(v: &KeyletVault, id: &str, on: bool) -> ApiResult<()> {
        let id = id.to_owned();
        match v.item_kind(id.clone())? {
            core::ItemKind::Login => {
                let base = v.get(id.clone())?;
                if base.favorite != on {
                    let draft = ItemDraft {
                        title: base.title.clone(),
                        favorite: Some(on),
                        ..ItemDraft::default()
                    };
                    v.update(id, draft.into_input(Some(&base)))?;
                }
            }
            core::ItemKind::Note => {
                let b = v.get_note(id.clone())?;
                if b.favorite != on {
                    v.update_note(
                        id,
                        core::NoteInput {
                            title: b.title,
                            body: b.body,
                            favorite: on,
                        },
                    )?;
                }
            }
            core::ItemKind::Card => {
                let b = v.get_card(id.clone())?;
                if b.favorite != on {
                    v.update_card(
                        id,
                        core::CardInput {
                            title: b.title,
                            holder: b.holder,
                            brand: b.brand,
                            number: b.number,
                            expiry_month: b.expiry_month,
                            expiry_year: b.expiry_year,
                            code: b.code,
                            notes: b.notes,
                            favorite: on,
                        },
                    )?;
                }
            }
            core::ItemKind::Identity => {
                let b = v.get_identity(id.clone())?;
                if b.favorite != on {
                    v.update_identity(
                        id,
                        core::IdentityInput {
                            title: b.title,
                            name_title: b.name_title,
                            first_name: b.first_name,
                            middle_name: b.middle_name,
                            last_name: b.last_name,
                            address1: b.address1,
                            address2: b.address2,
                            address3: b.address3,
                            city: b.city,
                            region: b.region,
                            postal_code: b.postal_code,
                            country: b.country,
                            email: b.email,
                            phone: b.phone,
                            company: b.company,
                            username: b.username,
                            national_id: b.national_id,
                            passport: b.passport,
                            license: b.license,
                            notes: b.notes,
                            favorite: on,
                        },
                    )?;
                }
            }
            core::ItemKind::SshKey => {
                let b = v.get_ssh_key(id.clone())?;
                if b.favorite != on {
                    v.update_ssh_key(id, b.title, b.notes, on, None)?;
                }
            }
        }
        Ok(())
    }

    /// Stars (or un-stars) each item (bulk selection, and the star in a detail). Only the
    /// favourite flag changes.
    pub fn favorite_many(&self, ids: Vec<String>, on: bool) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let mut n = 0;
        let result = ids.into_iter().try_for_each(|id| {
            Self::set_favorite(&v, &id, on)?;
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
        let wrong = || ApiError::bad_request("That item doesn't have that field.");
        let id_owned = id.to_owned();
        let value = match (v.item_kind(id_owned.clone())?, field) {
            (core::ItemKind::Login, _) => {
                let r = v.get(id_owned)?;
                match field {
                    Field::Username => r.username.clone(),
                    Field::Password => r.password.clone(),
                    Field::Url => r.urls.first().cloned().unwrap_or_default(),
                    Field::Notes => r.notes.clone(),
                    Field::Totp if reveal => r.totp.clone().unwrap_or_default(),
                    Field::Totp => v
                        .totp(id.to_owned(), unix_secs())?
                        .map(|c| c.code)
                        .unwrap_or_default(),
                    _ => return Err(wrong()),
                }
            }
            (core::ItemKind::Note, Field::Body | Field::Notes) => v.get_note(id_owned)?.body,
            (core::ItemKind::Card, Field::CardNumber) => v.get_card(id_owned)?.number,
            (core::ItemKind::Card, Field::CardCode) => v.get_card(id_owned)?.code,
            (core::ItemKind::Card, Field::Notes) => v.get_card(id_owned)?.notes,
            (core::ItemKind::Identity, Field::NationalId) => v.get_identity(id_owned)?.national_id,
            (core::ItemKind::Identity, Field::Passport) => v.get_identity(id_owned)?.passport,
            (core::ItemKind::Identity, Field::License) => v.get_identity(id_owned)?.license,
            (core::ItemKind::Identity, Field::Notes) => v.get_identity(id_owned)?.notes,
            (core::ItemKind::SshKey, Field::Notes) => v.get_ssh_key(id_owned)?.notes,
            _ => return Err(wrong()),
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

    /// "Delete existing history…" (ADR 0010 C): every replaced value of every item goes; current
    /// values stay. Needs the master password, which the core checks and counts toward the same
    /// back-off as unlocking. The password stays in Rust. Other devices apply it on their next sync.
    pub fn history_delete_all(&self, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        v.delete_account_history((*password).clone())?;
        self.kick_sync();
        Ok(())
    }

    /// "Remove this and older values" (ADR 0010 D): the earlier value named by `key` and every
    /// older value of the same field of this item. The current value, other fields and other
    /// items stay. Needs the master password (same back-off as unlocking).
    pub fn history_remove_older(&self, id: String, key: String, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        let e = Self::history_entry(&v, &id, &key)?;
        v.remove_history_value_and_older(
            (*password).clone(),
            id,
            e.field,
            e.write_hlc,
            e.device_id.clone(),
        )?;
        self.kick_sync();
        Ok(())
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
        let counts = TransferCounts {
            logins: pending.login_count(),
            passkeys: pending.passkey_count(),
            notes: pending.note_count(),
            cards: pending.card_count(),
            identities: pending.identity_count(),
            ssh_keys: pending.ssh_key_count(),
            collections: pending.collection_count(),
        };
        let preview = ImportPreview {
            import_id: id.clone(),
            source: dto::format_name(pending.format()).to_owned(),
            count: counts.logins,
            duplicates: 0,
            warnings: transfer::skip_notes(&skipped),
            counts,
            summary: counts.sentence(),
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
                counts,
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
        self.kick_sync();
        Ok(ImportResult {
            added: r.added,
            skipped: p.skipped,
            duplicates: r.duplicates_skipped,
            other_added: r.other_items_added,
            collections_added: r.collections_added,
            summary: transfer::added(&r, &p.counts),
            notes: transfer::added_notes(&r),
        })
    }

    /// Re-authenticates with the master password. The format follows the extension:
    /// `.json` Bitwarden JSON, `.keylet` an encrypted archive (the master password is its password),
    /// anything else CSV.
    pub fn export(&self, path: String, password: String) -> ApiResult<ExportReport> {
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
        Ok(ExportReport {
            count: s.logins + s.notes + s.cards + s.identities + s.ssh_keys,
            summary: transfer::exported(&s),
            left_out: transfer::left_out(&s),
        })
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
        let enabled = quick::enable(method, dir, &id, &luk);
        self.undo_if_wiped(&v, &id)?;
        enabled?;
        let mut on = files::enabled_quick(dir, &id);
        if let Some(other) = quick::excludes(method) {
            on.retain(|m| *m != other);
        }
        if !on.contains(&method) {
            on.push(method);
        }
        let saved = files::set_enabled_quick(dir, &id, &on);
        self.undo_if_wiped(&v, &id)?;
        saved?;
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
        self.start_ext_in(None);
    }

    /// `start_ext` on the sockets of `namespace` (DEBUG builds only: tests run beside a real
    /// Keylet). The agent bridge listens on its own pipe next to the extension's.
    pub fn start_ext_in(&self, namespace: Option<&str>) {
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
        let server = match ext_server_config(namespace) {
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
        // The agent bridge shares the extension's channel for the browser half of a fill.
        self.0.agents.start(namespace, core.clone());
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
        self.0.agents.stop();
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
                        needs_update: e.core.update_needed(&p.pub_key),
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

    // ------------------------------------------------------------ lock all and remote wipe (ADR 0008)

    /// "Lock all devices" (section 2): queues the request, sends it in a sync round now, and locks
    /// this device too when `include_self`. No password. At most one per 30 seconds.
    pub fn lock_all_devices(&self, include_self: bool) -> ApiResult<LockAllOutcome> {
        let v = self.open_vault()?;
        let said = |message: String| LockAllOutcome {
            message,
            locked_self: false,
            recipients: 0,
            unconfirmed: 0,
            sent: false,
        };
        // This device locks after the round, not inside the core: a round already running when the
        // request was queued may end before it sends it.
        let queued = match v.lock_all_devices(false) {
            Ok(q) => q,
            Err(KeyletError::TooManyAttempts { retry_after_ms }) => {
                let secs = retry_after_ms.div_ceil(1000).max(1);
                let unit = if secs == 1 { "second" } else { "seconds" };
                return Ok(said(format!(
                    "You just locked all devices. Try again in {secs} {unit}."
                )));
            }
            Err(KeyletError::ReadOnly) => {
                return Ok(said(
                    "This device can't lock the others: it isn't an active device of this vault."
                        .to_owned(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let syncing = self.server().is_some();
        let mut sent = false;
        if syncing && let Some(d) = self.driver() {
            // Waits for a round already running, then runs one that carries the request.
            let before = now_ms();
            let st = d.run_now();
            sent = st.last_error.is_none() && st.last_synced_at.is_some_and(|t| t >= before);
        }
        let locked_self = include_self && self.is_unlocked();
        if locked_self {
            self.lock()?;
        }
        Ok(LockAllOutcome {
            message: lock_all_summary(queued.recipients, queued.unconfirmed, sent, syncing),
            locked_self,
            recipients: queued.recipients,
            unconfirmed: queued.unconfirmed,
            sent,
        })
    }

    /// An admin sheet (remove, wipe, change password) opened or closed. While one is open a remote
    /// lock waits (review S3), so a thief's lock loop can't interrupt the owner removing their
    /// device; closing it applies a waiting lock.
    pub fn admin_sheet(&self, open: bool) -> ApiResult<()> {
        let Some(v) = self.0.slot.handle() else {
            return Ok(());
        };
        if let Some(rec) = v.set_admin_sheet_open(open)? {
            self.after_remote_lock(&rec);
        }
        Ok(())
    }

    /// Another device locked this one (the core already dropped every key): clear a copied
    /// secret, close the Pocket, end the extension sessions, and keep the notice for the unlock
    /// screen.
    fn after_remote_lock(&self, rec: &core::RemoteLockRecord) {
        if let Some(v) = self.0.slot.handle() {
            let _ = v.take_remote_lock();
        }
        self.0.hub.clear_clipboard();
        self.0.shell.hide_pocket();
        *self.0.remote_lock.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(RemoteLockNotice::from_core(rec));
        let _ = self.lock();
    }

    /// Removes the devices `ids`, orders each to erase itself and rotates the vault key, in one
    /// transaction (section 3). Needs the master password. This device can't be among them.
    pub fn device_wipe(&self, ids: Vec<String>, password: String) -> ApiResult<()> {
        let password = Zeroizing::new(password);
        if ids.is_empty() {
            return Err(ApiError::bad_request("Choose a device to remove."));
        }
        let ids = ids
            .iter()
            .map(|id| dto::unhex(id).filter(|b| b.len() == 16))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ApiError::bad_request("Bad device id."))?;
        let v = self.open_vault()?;
        if v.devices()?
            .iter()
            .any(|d| d.this_device && ids.contains(&d.id))
        {
            return Err(ApiError::bad_request(
                "This device can't remove itself. Do it from another device.",
            ));
        }
        v.wipe_devices(ids, (*password).clone())?;
        self.kick_sync();
        Ok(())
    }

    /// This device erased itself (the core's wipe ran): drop what is open, tell Windows, post the
    /// signed `wiped` report and show the removed screen. Runs once. `retry` runs the platform half
    /// again first, after it failed.
    fn after_wipe(&self, retry: bool) {
        if self.0.wiped.swap(true, Ordering::SeqCst) {
            return;
        }
        if retry
            && let Some(v) = self.0.slot.handle()
            && let Err(e) = v.wipe_this_device()
        {
            eprintln!("keylet: erasing this device did not finish: {e}");
        }
        self.invalidate_sync();
        self.cancel_pair();
        self.0
            .imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self.0.remote_lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(ext) = self
            .0
            .ext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ext.core.lock_changed(true);
        }
        // The agents, their grants and connections belonged to the vault that was just erased.
        self.0.agents.reset();
        // Windows' own passkey list names this vault's sites and users: empty it.
        if self.settings().windows_passkeys {
            let s = self.clone();
            std::thread::spawn(move || {
                let _one = s.0.plugin_sync.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.plugin().sync(&[]);
            });
        }
        self.post_wiped_report();
        self.0.shell.emit("vault-locked", serde_json::Value::Null);
        self.0.shell.emit("vault-removed", serde_json::Value::Null);
    }

    /// The signed `wiped` report goes to the sync server once, best effort: the answers don't
    /// matter (section 3, step 4).
    fn post_wiped_report(&self) {
        let (Some(server), Some(v), Some(d)) = (self.server(), self.0.slot.handle(), self.driver())
        else {
            return;
        };
        std::thread::spawn(move || {
            if let Ok(requests) = v.take_wiped_report(server) {
                d.send_all(&requests);
            }
        });
    }

    /// Every command that would open a removed device's vault answers the same thing.
    fn refuse_when_wiped(&self) -> ApiResult<()> {
        if self.0.wiped.load(Ordering::SeqCst) {
            return Err(ApiError::new(
                "device_removed",
                "This device was removed from the vault.",
            ));
        }
        Ok(())
    }

    /// An unlock failed. If the core found a wipe order and erased this device, show it.
    fn unlock_failed(&self, v: &KeyletVault, e: KeyletError) -> ApiError {
        if matches!(e, KeyletError::DeviceRemoved) {
            self.after_wipe(false);
        } else if v.is_wiped() {
            self.after_wipe(true);
        }
        e.into()
    }

    /// The removed screen's button: on to setting Keylet up again (a new vault, or joining one).
    pub fn removal_ack(&self) -> ApiResult<()> {
        if self.0.wiped.load(Ordering::SeqCst) {
            self.0.slot.clear();
            self.0.agents.reset();
            self.0.wiped.store(false, Ordering::SeqCst);
        }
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
        self.discard_pair_seeds();
    }

    fn set_pair(&self, s: Arc<pair::Session>) {
        let old = self
            .0
            .pair
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(s);
        if let Some(old) = old {
            old.cancel();
        }
    }

    /// The QR to show above the six words, or nothing: only while this device is unlocked and
    /// waits as the sponsor. The page asks on its own, so this is not activity for the idle lock.
    pub fn pair_qr(&self) -> ApiResult<Option<pair::QrSquares>> {
        if !self.handle()?.is_some_and(|v| v.is_unlocked()) {
            return Ok(None);
        }
        let session = self
            .0
            .pair
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(session
            .and_then(|s| s.qr())
            .and_then(|text| pair::qr_squares(&text)))
    }

    /// Sponsor: shows a new 6-word code (and a QR, see [`Self::pair_qr`]) and waits for the new device on this network.
    pub fn pair_start(&self) -> ApiResult<String> {
        self.pair_start_net(pair::DISCOVERY_PORT, Some(Net::Lan))
            .map(|(code, _)| code)
    }

    fn pair_start_net(&self, discovery_port: u16, mdns: Option<Net>) -> ApiResult<(String, u16)> {
        let v = self.open_vault()?;
        let id = v.vault_id()?;
        let keys = self.device_keys(&id)?;
        self.undo_if_wiped(&v, &id)?;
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
            mdns,
            qr_rotate: pair::QR_ROTATE,
            qr_life: pair::QR_LIFE,
        };
        let (session, port) = pair::start_sponsor(cfg, &code, self.pair_host())
            .map_err(|e| ApiError::new("pair_failed", e.to_string()))?;
        self.set_pair(session);
        // A lock that came while this was starting found no session to cancel.
        if !v.is_unlocked() {
            self.cancel_pair();
            return Err(ApiError::locked());
        }
        Ok((code.as_str().to_owned(), port))
    }

    /// Joiner (a device with no vault yet): looks for the sponsor that shows `code`.
    pub fn pair_join(&self, code: &str) -> ApiResult<()> {
        self.pair_join_net(code, pair::Targets::default())
    }

    fn pair_join_net(&self, code: &str, targets: impl Into<pair::Targets>) -> ApiResult<()> {
        if self.handle()?.is_some() || self.0.paths.vault_file.exists() {
            return Err(ApiError::new("vault_exists", "A vault already exists."));
        }
        let code = WordCode::parse(code)
            .map_err(|_| ApiError::bad_request("Check the six words and try again."))?;
        self.cancel_pair();
        let keys = Zeroizing::new(core::generate_device_keys()?);
        let record = self.joiner_record(&keys)?;
        let session = pair::start_joiner(
            keys,
            record,
            platform_label(),
            &code,
            targets.into(),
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
        let _retry = self.wipe_retry();
        // The keys first, as in `create_vault`: a crash never leaves a vault whose keys were lost.
        std::fs::create_dir_all(&self.0.paths.dir)?;
        keylet_platform::devkeys::save(&self.0.paths.dir, &id, &keys)
            .map_err(|_| ApiError::internal("The device keys could not be saved."))?;
        // The seeds `joiner_record` made; a pairing from before has none (a classic join).
        let seeds = self.pair_pq().clone();
        // ADR 0013 build note 3e-4: the seeds move under the vault id before the join, as the
        // device keys are saved first, so a join never commits a vault whose seeds are stranded
        // under the pending name. No vault exists yet, so seeds already under this id are an
        // earlier membership's leftovers.
        if let Some(s) = &seeds {
            let _ = keylet_platform::pqkeys::delete(&self.0.paths.dir, &id);
            if s.adopt(&id).is_err() {
                let _ = keylet_platform::devkeys::delete(&self.0.paths.dir, &id);
                self.discard_pair_seeds();
                session.cancel();
                return Err(ApiError::internal(
                    "The post-quantum keys could not be saved. Pair again.",
                ));
            }
        }
        let store: Arc<dyn core::PqKeyStore> = match &seeds {
            Some(s) => s.clone(),
            None => self.key_store_for(&id),
        };
        // A Welcome from an upgraded vault makes a vault on its post-quantum chain (ADR 0013 V10).
        let joined = KeyletVault::join_with_key_store(
            self.0.paths.vault_file.to_string_lossy().into_owned(),
            welcome,
            password.to_owned(),
            kdf_class(),
            keys.to_vec(),
            export,
            store,
        );
        let v = match joined {
            Ok(v) => v,
            Err(e) => {
                let _ = keylet_platform::devkeys::delete(&self.0.paths.dir, &id);
                self.discard_pair_seeds();
                session.cancel();
                return Err(e.into());
            }
        };
        // The seeds already live under the vault id (moved before the join).
        self.pair_pq().take();
        self.install(v);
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
    fn round_ended(&self, report: Option<&SyncReportRecord>) {
        let Some(i) = self.0.upgrade() else {
            return;
        };
        let app = AppState(i);
        let Some(v) = app.0.slot.handle() else {
            return;
        };
        // This device was removed and the core erased it in the round. A round that ended with an
        // error (no report) may have stopped in the platform half: run that again.
        if v.is_wiped() {
            app.after_wipe(report.is_none());
            return;
        }
        let Some(r) = report else {
            return;
        };
        // Another device locked this one. A lock that waits for an admin sheet leaves the vault
        // unlocked: the sheet closing applies it (`admin_sheet`).
        if let Some(from) = &r.locked_from
            && !v.is_unlocked()
        {
            app.after_remote_lock(from);
        } else if r.locked_self && !v.is_unlocked() {
            let _ = app.lock();
        }
    }
}

/// The line under "Lock all devices" (the Mac's wording).
pub fn lock_all_summary(recipients: u32, unconfirmed: u32, sent: bool, sync_on: bool) -> String {
    if recipients + unconfirmed == 0 {
        return "There are no other devices to lock.".to_owned();
    }
    if !sync_on {
        return "Turn on sync to lock your other devices.".to_owned();
    }
    let mut text = if sent {
        "Lock sent. Your other devices lock the next time they sync, within a minute when they're online."
    } else {
        "Lock queued. It goes out with the next sync."
    }
    .to_owned();
    match unconfirmed {
        0 => {}
        1 => text.push_str(" 1 device can't receive it yet."),
        n => text.push_str(&format!(" {n} devices can't receive it yet.")),
    }
    text
}

struct PairEmit(Arc<dyn Shell>);

impl PairHost for PairEmit {
    fn progress(&self, p: &pair::Progress) {
        if let Ok(v) = serde_json::to_value(p) {
            self.0.emit("pair-progress", v);
        }
    }
}

fn ext_server_config(namespace: Option<&str>) -> std::io::Result<ServerConfig> {
    Ok(ServerConfig {
        name: keylet_ext_host::default_name(namespace)?,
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

mod cutover;

#[cfg(test)]
mod cutover_tests;

#[cfg(test)]
mod items_tests;

#[cfg(test)]
mod agents_tests;

#[cfg(test)]
mod wipe_tests;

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
        assert_eq!(s.empty_trash(Some("correct horse".into())).unwrap(), 1);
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

    /// ADR 0010 C/D: both deletes sit behind the master password (a wrong one deletes nothing), keep
    /// the current value, and the history card reads the smaller history afterwards.
    #[test]
    fn deleting_history_needs_the_master_password_and_keeps_current_values() {
        let (_d, s) = state_with(Arc::new(NullShell));
        s.create_vault("history pass".into()).unwrap();
        let id = s.add_item(draft("Site", "pw-one")).unwrap().summary.id;
        let other = s.add_item(draft("Other", "other-one")).unwrap().summary.id;
        for (who, pw) in [
            (&id, "pw-two"),
            (&id, "pw-three"),
            (&id, "pw-four"),
            (&other, "other-two"),
        ] {
            std::thread::sleep(std::time::Duration::from_millis(3));
            s.update_item(
                who.clone(),
                ItemDraft {
                    title: "Site".into(),
                    username: Some("sam".into()),
                    password: Some(pw.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let revealed = |item: &str| -> Vec<String> {
            s.item_history(item.to_owned())
                .unwrap()
                .rows
                .iter()
                .filter(|r| r.field == dto::HistoryField::Password)
                .map(|r| s.history_reveal(item.to_owned(), r.key.clone()).unwrap())
                .collect()
        };
        assert_eq!(
            revealed(&id).len(),
            3,
            "pw-one, pw-two and pw-three are history"
        );
        let key_of = |item: &str, value: &str| -> String {
            s.item_history(item.to_owned())
                .unwrap()
                .rows
                .into_iter()
                .filter(|r| r.field == dto::HistoryField::Password)
                .find(|r| s.history_reveal(item.to_owned(), r.key.clone()).unwrap() == value)
                .unwrap()
                .key
        };
        // A wrong password deletes nothing and is `wrong_password`, for both calls.
        let two = key_of(&id, "pw-two");
        let e = s
            .history_remove_older(id.clone(), two.clone(), "not it".into())
            .unwrap_err();
        assert_eq!(e.code, "wrong_password");
        assert_eq!(
            s.history_delete_all("not it".into()).unwrap_err().code,
            "wrong_password"
        );
        assert_eq!(revealed(&id).len(), 3);
        // A key that isn't there is `not_found`, even with the right password.
        assert_eq!(
            s.history_remove_older(
                id.clone(),
                "password:1:nobody".into(),
                "history pass".into()
            )
            .unwrap_err()
            .code,
            "not_found"
        );
        // "Remove this and older values": pw-two and pw-one go; pw-three stays, and so does the other login.
        s.history_remove_older(id.clone(), two, "history pass".into())
            .unwrap();
        assert_eq!(revealed(&id), vec!["pw-three".to_owned()]);
        assert_eq!(revealed(&other), vec!["other-one".to_owned()]);
        assert_eq!(
            s.reveal_field(id.clone(), Field::Password).unwrap(),
            "pw-four"
        );
        // "Delete existing history…": every login's history goes, current values stay.
        s.history_delete_all("history pass".into()).unwrap();
        assert!(s.item_history(id.clone()).unwrap().rows.is_empty());
        assert!(s.item_history(other.clone()).unwrap().rows.is_empty());
        assert_eq!(s.reveal_field(id, Field::Password).unwrap(), "pw-four");
        assert_eq!(s.reveal_field(other, Field::Password).unwrap(), "other-two");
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
                .unwrap()
                .count,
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

        let (code, port) = a.pair_start_net(0, None).unwrap();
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
        // The first new kind made on either PC warns about the other one, once (ADR 0011 section 7).
        let notice = a
            .new_types_notice()
            .unwrap()
            .expect("a second device is warned about");
        assert!(
            notice.message.contains("may not have updated Keylet"),
            "{}",
            notice.message
        );
        assert!(a.settings().new_types_notice_shown);
        assert_eq!(a.new_types_notice().unwrap(), None, "only once");
        assert!(b.new_types_notice().unwrap().is_some(), "it is kept per PC");
        assert_eq!(sb.pair_phase().unwrap().0, "done");
        assert_eq!(sa.pair_phase().unwrap().0, "done");
        // The joiner's vault opens again with the same keys.
        b.lock().unwrap();
        b.unlock("shared pass".into()).unwrap();
    }

    #[test]
    fn a_device_pairs_onto_an_upgraded_vault() {
        // Two devices here means two keystores. On Linux both would use this session's one keyring,
        // under the same vault id, which two real devices never do.
        if cfg!(target_os = "linux") {
            return;
        }
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("chain pass".into()).unwrap();
        a.add_item(draft("From A", "pw-a")).unwrap();
        let p = a.upgrade_preview().unwrap();
        assert!(p.blocked.is_none() && p.invitees.is_empty());
        a.upgrade_start("chain pass".into(), p.invitees).unwrap();
        // Leftovers of an earlier membership under this vault id on B (build note 3e-4: the
        // joiner's seeds replace them before the join).
        let a_id = a.status().unwrap().vault_id.unwrap();
        std::fs::create_dir_all(&b.0.paths.dir).unwrap();
        for slot in keylet_platform::pqkeys::Slot::ALL {
            keylet_platform::pqkeys::store(&b.0.paths.dir, &a_id, slot, &[9; 32]).unwrap();
        }

        let (code, port) = a.pair_start_net(0, None).unwrap();
        b.pair_join_net(&code, vec![([127, 0, 0, 1], port).into()])
            .unwrap();
        wait_for("both emoji screens", || {
            sa.pair_phase().is_some_and(|(p, _)| p == "confirm")
                && sb.pair_phase().is_some_and(|(p, _)| p == "confirm")
        });
        a.pair_confirm(true, "chain pass".into()).unwrap();
        b.pair_confirm(true, "chain pass".into()).unwrap();
        assert_eq!(b.status().unwrap().state, VaultState::Unlocked);

        // A vault on the chain only, under seeds that moved from the pending name to the vault id.
        let st = b.cutover_status().unwrap();
        assert_eq!(st.phase, dto::ProtectionPhase::Upgraded);
        assert!(st.has_device_keys);
        let id = b.status().unwrap().vault_id.unwrap();
        let dir = b.0.paths.dir.clone();
        for slot in keylet_platform::pqkeys::Slot::ALL {
            let seed = keylet_platform::pqkeys::load(&dir, &id, slot).unwrap();
            assert!(
                seed.is_some_and(|s| *s != [9; 32]),
                "the joiner's own seeds"
            );
        }
        let pending = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("pending-"))
            .count();
        assert_eq!(pending, 0, "no pending seeds are left");
        let titles: Vec<_> = b
            .list(false, None, None)
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.title)
            .collect();
        assert_eq!(titles, ["From A"]);
        // The sponsor names the new device on the chain.
        let rows = a.chain_devices().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|d| !d.this_device && d.name.is_some()));
        b.lock().unwrap();
        b.unlock("chain pass".into()).unwrap();
        assert_eq!(
            b.cutover_status().unwrap().phase,
            dto::ProtectionPhase::Upgraded
        );
    }

    #[test]
    fn a_cancelled_join_leaves_no_seeds() {
        use keylet_ffi::PqKeyStore as _;
        let (_da, a) = state_with(Arc::new(NullShell));
        let (_db, b) = state_with(Arc::new(NullShell));
        a.create_vault("cancel pass".into()).unwrap();
        let (code, port) = a.pair_start_net(0, None).unwrap();
        b.pair_join_net(&code, vec![([127, 0, 0, 1], port).into()])
            .unwrap();
        // Asked of the store itself: the seeds are files or, on Linux, keyring items.
        let store = b.pair_pq().clone().expect("a join has a pending store");
        let seeds = || {
            [
                keylet_ffi::PqKeySlot::MlDsaSeed,
                keylet_ffi::PqKeySlot::XWingSeed,
            ]
            .into_iter()
            .filter(|s| store.load(*s).unwrap().is_some())
            .count()
        };
        if crate::pqkeys::real() {
            assert_eq!(seeds(), 2, "the joiner made its seeds for the record");
        }
        b.pair_cancel();
        assert_eq!(seeds(), 0);
        a.pair_cancel();
    }

    #[test]
    fn a_wrong_code_ends_the_pairing_for_good() {
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("pass".into()).unwrap();
        let (_code, port) = a.pair_start_net(0, None).unwrap();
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

    /// Plays a phone: reads the squares the page draws and joins with what they say.
    fn join_with_qr(b: &AppState, qr: &pair::QrSquares, port: u16) {
        let text = pair::tests::scan(qr);
        let payload = keylet_pair::code::QrPayload::decode(&text).unwrap();
        let keys = Zeroizing::new(core::generate_device_keys().unwrap());
        let record = b.joiner_record(&keys).unwrap();
        let session = pair::start_joiner_with(
            keys,
            record,
            platform_label(),
            &payload.secret,
            keylet_pair::code::lan_instance_name_qr(&payload.secret),
            vec![([127, 0, 0, 1], port).into()].into(),
            b.pair_host(),
        )
        .unwrap();
        b.set_pair(session);
    }

    /// Roadmap 1.4: a join through the QR payload, from the squares on screen to the vault.
    #[test]
    fn a_device_joins_with_the_qr() {
        let sa = Arc::new(Collect::default());
        let sb = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        let (_db, b) = state_with(sb.clone());
        a.create_vault("shared pass".into()).unwrap();
        a.add_item(draft("From A", "pw-a")).unwrap();
        assert!(
            a.pair_qr().unwrap().is_none(),
            "nothing before Add a device"
        );

        let (code, port) = a.pair_start_net(0, None).unwrap();
        let qr = a.pair_qr().unwrap().expect("the QR is ready at once");
        join_with_qr(&b, &qr, port);
        wait_for("both emoji screens", || {
            sa.pair_phase().is_some_and(|(p, _)| p == "confirm")
                && sb.pair_phase().is_some_and(|(p, _)| p == "confirm")
        });
        assert_eq!(
            sa.pair_phase().unwrap().1["sas"],
            sb.pair_phase().unwrap().1["sas"],
            "both screens show the same four emoji"
        );
        assert!(a.pair_qr().unwrap().is_none(), "used up");
        assert!(b.pair_qr().unwrap().is_none(), "a joiner shows no QR");

        let b2 = b.clone();
        let joiner = std::thread::spawn(move || b2.pair_confirm(true, "shared pass".into()));
        a.pair_confirm(true, "shared pass".into()).unwrap();
        joiner.join().unwrap().unwrap();
        assert_eq!(b.status().unwrap().state, VaultState::Unlocked);
        assert_eq!(b.list(false, None, None).unwrap().items[0].title, "From A");
        assert_eq!(a.devices().unwrap().len(), 2);
        assert!(a.pair_qr().unwrap().is_none());

        // Nothing the pages were sent holds the code, in either form.
        let secret = pair::tests::scan(&qr);
        for shell in [&sa, &sb] {
            for (_, p) in shell.0.lock().unwrap().iter() {
                let p = p.to_string();
                assert!(!p.contains(&secret) && !p.contains(&qr.squares) && !p.contains(&code));
            }
        }
    }

    /// The two programs below pair with a real second machine (roadmap 1.5), each with a throwaway
    /// vault in a temporary folder. Off by default: they need the home network and somebody, or
    /// `LanPairingTests.swift`, at the other end. They confirm by themselves.
    fn two_machines_wait(shell: &Collect) {
        let seconds = std::env::var("KEYLET_PAIR_SECONDS").ok();
        let seconds = seconds.and_then(|s| s.parse().ok()).unwrap_or(120);
        let start = std::time::Instant::now();
        loop {
            match shell.pair_phase() {
                Some((p, e)) if p == "confirm" => {
                    println!("HARNESS found after {:?}: {e}", start.elapsed());
                    return;
                }
                Some((p, e)) if p == "failed" => panic!("HARNESS failed: {e}"),
                _ => assert!(start.elapsed().as_secs() < seconds, "HARNESS nobody came"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    const TWO_MACHINES_PASSWORD: &str = "correct horse battery staple";

    /// `cargo test two_machines_offer -- --ignored --nocapture`, then type the printed words into
    /// the other device.
    #[test]
    #[ignore = "needs a second machine on the home network"]
    fn two_machines_offer() {
        let shell = Arc::new(Collect::default());
        let (_d, s) = state_with(shell.clone());
        s.create_vault(TWO_MACHINES_PASSWORD.into()).unwrap();
        s.add_item(draft("From the desktop", "pw-a")).unwrap();
        println!("HARNESS code: {}", s.pair_start().unwrap());
        two_machines_wait(&shell);
        s.pair_confirm(true, TWO_MACHINES_PASSWORD.into()).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(s.devices().unwrap().len(), 2);
        println!("HARNESS shared");
    }

    /// `KEYLET_PAIR_CODE="six words" cargo test two_machines_join -- --ignored --nocapture`.
    /// `KEYLET_PAIR_BONJOUR_ONLY=1` sends no broadcast, to see whether Bonjour alone is enough.
    #[test]
    #[ignore = "needs a second machine on the home network"]
    fn two_machines_join() {
        let code = std::env::var("KEYLET_PAIR_CODE").expect("set KEYLET_PAIR_CODE");
        let shell = Arc::new(Collect::default());
        let (_d, s) = state_with(shell.clone());
        let mut targets = pair::Targets::default();
        if std::env::var_os("KEYLET_PAIR_BONJOUR_ONLY").is_some() {
            targets.fixed.clear();
        }
        s.pair_join_net(&code, targets).unwrap();
        two_machines_wait(&shell);
        s.pair_confirm(true, TWO_MACHINES_PASSWORD.into()).unwrap();
        assert_eq!(s.list(false, None, None).unwrap().items.len(), 1);
        println!("HARNESS joined, {} devices", s.devices().unwrap().len());
    }

    #[test]
    fn cancel_lock_and_a_new_start_take_the_qr_away() {
        let sa = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        a.create_vault("shared pass".into()).unwrap();

        a.pair_start_net(0, None).unwrap();
        let first = a.pair_qr().unwrap().unwrap();
        a.pair_cancel();
        assert!(a.pair_qr().unwrap().is_none());

        a.pair_start_net(0, None).unwrap();
        let second = a.pair_qr().unwrap().unwrap();
        assert_ne!(first.squares, second.squares);
        a.lock().unwrap();
        assert!(a.pair_qr().unwrap().is_none());
        assert_eq!(a.pair_start_net(0, None).unwrap_err().code, "locked");
        a.unlock("shared pass".into()).unwrap();
        assert!(
            a.pair_qr().unwrap().is_none(),
            "unlocking brings nothing back"
        );

        // Starting twice: only the newest QR counts, and the older session is over.
        let (_, old_port) = a.pair_start_net(0, None).unwrap();
        let old = a.pair_qr().unwrap().unwrap();
        a.pair_start_net(0, None).unwrap();
        assert_ne!(a.pair_qr().unwrap().unwrap().squares, old.squares);
        let sb = Arc::new(Collect::default());
        let (_db, b) = state_with(sb.clone());
        join_with_qr(&b, &old, old_port);
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert_eq!(sb.pair_phase().unwrap().0, "waiting", "no one answers");
        b.pair_cancel();
        assert!(a.pair_qr().unwrap().is_some());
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
        let (code, port) = a.pair_start_net(0, None).unwrap();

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

    /// ADR 0013 owner answer Q1: a pairing-v1 joiner reaches the handshake (its v1 probe is still
    /// answered) and the v2 sponsor refuses it with the update message and no emoji.
    #[test]
    fn an_old_joiner_is_told_to_update() {
        use keylet_pair::{Handshake, HelloFields};
        use std::io::{Read, Write};
        use std::net::{TcpStream, UdpSocket};
        let frame = |s: &mut TcpStream, d: &[u8]| {
            s.write_all(&(d.len() as u32).to_be_bytes()).unwrap();
            s.write_all(d).unwrap();
        };
        let sa = Arc::new(Collect::default());
        let (_da, a) = state_with(sa.clone());
        a.create_vault("shared pass".into()).unwrap();
        let (code, port) = a.pair_start_net(0, None).unwrap();
        let code = WordCode::parse(&code).unwrap();
        let probe = [
            b"KEYLETPAIR1".as_slice(),
            keylet_pair::code::lan_instance_name(&code).as_bytes(),
        ]
        .concat();
        let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        udp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        udp.send_to(&probe, ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let tcp_port = u16::from_be_bytes([buf[n - 2], buf[n - 1]]);

        let keys = keylet_crypto::DeviceKeys::generate().unwrap();
        let fields = HelloFields::from_keys(&keys, [7; 16], "Windows");
        let (mut hs, msg1) = Handshake::scanner(code.prs(), false, &keys, fields).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
        frame(&mut c, &msg1);
        let mut len = [0u8; 4];
        c.read_exact(&mut len).unwrap();
        let mut msg2 = vec![0u8; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut msg2).unwrap();
        let msg3 = hs.handle(&msg2).unwrap().remove(0);
        let hello_v1 = hs.v1_hello_frame_for_tests().unwrap();
        frame(&mut c, &msg3);
        frame(&mut c, &hello_v1);
        wait_for("the sponsor refuses", || {
            sa.pair_phase().is_some_and(|(p, _)| p == "failed")
        });
        let (_, p) = sa.pair_phase().unwrap();
        assert_eq!(
            p["error"].as_str(),
            Some("Update Keylet on the other device first.")
        );
    }
}
