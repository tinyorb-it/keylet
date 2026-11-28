//! `AppState`: everything the commands do, with no window or Tauri types in it (windows are behind
//! [`Shell`]). Commands in `commands.rs` are thin wrappers, so this is what the tests exercise.

use crate::bridge::{Hub, HubUi, VaultSlot};
use crate::clip::Clip;
use crate::dto::{
    self, ExtDevice, Field, ImportPreview, ImportResult, ItemDetail, ItemDraft, ItemSummary,
    NmBrowser, Page, PassphraseOptions, PasswordOptions, QuickMethodId, QuickMethodInfo,
    RecoveryKit, Strength, TotpCode, VaultState, VaultStatus,
};
use crate::error::{ApiError, ApiResult};
use crate::files;
use crate::quick;
use crate::settings::{Settings, SettingsPatch};
use crate::shell::Shell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tuck_ext_host::{BridgeCore, ExtStore, ServerConfig, ServerHandle, UsageStore};
use tuck_ffi::{self as core, ExportFormat, KdfClass, PendingImport, TuckError, TuckVault};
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

/// Where the app keeps things. `vault_file` is `<dir>/vault.tuckdb` unless `--vault-path` (debug).
#[derive(Debug, Clone)]
pub struct Paths {
    pub vault_file: PathBuf,
    /// The vault file's folder: device keys, quick-unlock blobs and state, extension key and pairs.
    pub dir: PathBuf,
    pub settings_file: PathBuf,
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
    nm: Mutex<Option<Vec<NmBrowser>>>,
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
        Self(Arc::new(Inner {
            paths,
            slot: Arc::new(VaultSlot::default()),
            shell,
            hub,
            settings: Mutex::new(settings),
            ext: Mutex::new(None),
            imports: Mutex::new(HashMap::new()),
            next_import: AtomicU64::new(1),
            last_activity: AtomicI64::new(now_ms()),
            nm: Mutex::new(None),
        }))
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
    fn handle(&self) -> ApiResult<Option<Arc<TuckVault>>> {
        if let Some(v) = self.0.slot.handle() {
            return Ok(Some(v));
        }
        if !self.0.paths.vault_file.is_file() {
            return Ok(None);
        }
        let v = TuckVault::open(self.0.paths.vault_file.to_string_lossy().into_owned())?;
        self.0.slot.set(Arc::clone(&v));
        Ok(Some(v))
    }

    fn handle_or_no_vault(&self) -> ApiResult<Arc<TuckVault>> {
        self.handle()?
            .ok_or_else(|| ApiError::new("no_vault", "There is no vault yet."))
    }

    /// The vault, which must be unlocked. Counts as activity for the idle lock.
    fn open_vault(&self) -> ApiResult<Arc<TuckVault>> {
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
            });
        };
        let id = v.vault_id()?;
        let quick = files::enabled_quick(&self.0.paths.dir, &id);
        Ok(VaultStatus {
            state: if v.is_unlocked() {
                VaultState::Unlocked
            } else {
                VaultState::Locked
            },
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
        let v = TuckVault::create(
            self.0.paths.vault_file.to_string_lossy().into_owned(),
            (*password).clone(),
            if cfg!(test) {
                KdfClass::Constrained
            } else {
                KdfClass::Desktop
            },
            keys.to_vec(),
            id.clone(),
            None,
        )?;
        let kit = v
            .take_recovery_kit()
            .ok_or_else(|| ApiError::internal("No Recovery Key was made."))?;
        self.0.slot.set(v);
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
        if !was {
            self.unlocked_event();
        }
        self.status()
    }

    pub fn unlock_quick(&self, method: QuickMethodId) -> ApiResult<VaultStatus> {
        let v = self.handle_or_no_vault()?;
        let id = v.vault_id()?;
        let dir = &self.0.paths.dir;
        if !files::enabled_quick(dir, &id).contains(&method) {
            return Err(ApiError::unsupported("Quick unlock is not turned on."));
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
            Err(TuckError::WrongPassword) => {
                // The password changed since: every wrap is stale (ADR 0005).
                self.wipe_quick(&id);
                return Err(TuckError::WrongPassword.into());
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
        Ok(())
    }

    pub fn recovery_kit(&self, password: String) -> ApiResult<RecoveryKit> {
        let password = Zeroizing::new(password);
        let v = self.open_vault()?;
        let kit = v.begin_recovery_rotation(Some((*password).clone()))?;
        v.commit_recovery_rotation()?;
        Ok(RecoveryKit {
            key: kit,
            vault_id: v.vault_id()?,
            created_at: dto::iso8601(dto::now_secs()),
        })
    }

    pub fn verify_password(&self, password: String) -> ApiResult<bool> {
        let password = Zeroizing::new(password);
        match self.open_vault()?.verify_password((*password).clone()) {
            Ok(ok) => Ok(ok),
            Err(TuckError::WrongPassword) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    // ------------------------------------------------------------ items

    fn passkey_flag(v: &TuckVault, id: &str) -> bool {
        v.get(id.to_owned()).is_ok_and(|r| r.passkey.is_some())
    }

    fn summaries(v: &TuckVault, rows: &[core::ItemSummary]) -> Vec<ItemSummary> {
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
            .filter(|r| r.trashed == trashed)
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
            .filter(|r| !r.trashed)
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
        Ok(ItemDetail::from_record(&v.get(id)?))
    }

    pub fn update_item(&self, id: String, draft: ItemDraft) -> ApiResult<ItemDetail> {
        let v = self.open_vault()?;
        let base = v.get(id.clone())?;
        v.update(id.clone(), draft.into_input(Some(&base)))?;
        Ok(ItemDetail::from_record(&v.get(id)?))
    }

    pub fn trash(&self, id: String) -> ApiResult<()> {
        Ok(self.open_vault()?.trash(id)?)
    }

    pub fn restore(&self, id: String) -> ApiResult<()> {
        Ok(self.open_vault()?.restore(id)?)
    }

    pub fn delete_forever(&self, id: String) -> ApiResult<()> {
        Ok(self.open_vault()?.delete_forever(id)?)
    }

    pub fn empty_trash(&self) -> ApiResult<u32> {
        let v = self.open_vault()?;
        let mut n = 0;
        for r in v.list()?.into_iter().filter(|r| r.trashed) {
            v.delete_forever(r.id)?;
            n += 1;
        }
        Ok(n)
    }

    /// The text of one field. Empty is `bad_request`. For `totp` this is the current code.
    fn field_value(
        v: &TuckVault,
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

    pub fn reveal_field(&self, id: String, field: Field) -> ApiResult<String> {
        let v = self.open_vault()?;
        Ok(Self::field_value(&v, &id, field, true)?.to_string())
    }

    pub fn totp_codes(&self, ids: Option<Vec<String>>) -> ApiResult<Vec<TotpCode>> {
        let v = self.open_vault()?;
        let rows: Vec<core::ItemSummary> = match ids {
            Some(ids) => ids
                .into_iter()
                .filter_map(|id| v.get(id.clone()).ok().map(|r| (id, r)))
                .map(|(id, r)| core::ItemSummary {
                    id,
                    title: r.title,
                    username: r.username,
                    primary_host: None,
                    has_totp: r.totp.is_some(),
                    favorite: r.favorite,
                    modified_ms: r.modified_ms,
                    trashed: r.trashed_ms.is_some(),
                })
                .collect(),
            None => v.list()?.into_iter().filter(|r| !r.trashed).collect(),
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

    pub fn import_begin(&self, path: String) -> ApiResult<ImportPreview> {
        self.open_vault()?;
        let pending = core::read_import_file(path, None)?;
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
        Ok(ImportResult {
            added: r.added,
            skipped: p.skipped,
        })
    }

    /// Re-authenticates with the master password. The format follows the extension:
    /// `.json` Bitwarden JSON, `.tuck` an encrypted archive (the master password is its password),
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
            Some("tuck") => (ExportFormat::TuckArchive, Some((*password).clone())),
            _ => (ExportFormat::Csv, None),
        };
        let s = v.export_to_file(path, format, (*password).clone(), export_pw)?;
        Ok(s.logins)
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
            return Err(TuckError::WrongPassword.into());
        }
        let id = v.vault_id()?;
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
        let server = match ext_server_config() {
            Ok(cfg) => {
                tauri::async_runtime::block_on(async { tuck_ext_host::start(core.clone(), cfg) })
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

    // ------------------------------------------------------------ browser manifests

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

    // ------------------------------------------------------------ settings, idle, session

    pub fn settings_set(&self, patch: &SettingsPatch) -> ApiResult<Settings> {
        let old = self.settings();
        let new = old.patched(patch)?;
        if new.shortcut != old.shortcut {
            crate::shell::parse_shortcut(&new.shortcut).map_err(ApiError::bad_request)?;
            self.0
                .shell
                .apply_shortcut(&old.shortcut, &new.shortcut)
                .map_err(ApiError::bad_request)?;
        }
        if new.open_at_login != old.open_at_login {
            self.0.shell.set_autostart(new.open_at_login);
        }
        new.save(&self.0.paths.settings_file)?;
        self.0
            .hub
            .clear_secs
            .store(new.clipboard_clear_seconds, Ordering::Relaxed);
        *self.0.settings.lock().unwrap_or_else(|e| e.into_inner()) = new.clone();
        Ok(new)
    }

    /// Called every few seconds: locks once the idle time passes the setting.
    pub fn idle_tick(&self) {
        let mins = self.settings().auto_lock_minutes;
        if mins == 0 || !self.is_unlocked() {
            return;
        }
        let idle_ms = now_ms() - self.0.last_activity.load(Ordering::Relaxed);
        if idle_ms >= i64::from(mins) * 60_000 {
            let _ = self.lock();
        }
    }

    /// The screen locked or the machine is going to sleep.
    pub fn session_lock(&self) {
        if self.settings().lock_on_screen_lock && self.is_unlocked() {
            let _ = self.lock();
        }
    }
}

fn ext_server_config() -> std::io::Result<ServerConfig> {
    Ok(ServerConfig {
        name: tuck_ext_host::default_name(None)?,
        #[cfg(windows)]
        user_sid: Some(tuck_ext_host::address::current_user_sid()?),
        #[cfg(not(windows))]
        user_sid: None,
    })
}

fn install_manifests() -> Vec<NmBrowser> {
    let host = std::env::current_exe().ok().and_then(|p| {
        let name = if cfg!(windows) {
            "keylet-nm.exe"
        } else {
            "keylet-nm"
        };
        p.parent().map(|d| d.join(name))
    });
    let Some(host) = host.filter(|h| h.is_file()) else {
        return vec![NmBrowser {
            browser: "All browsers".into(),
            installed: false,
            detail: Some("The keylet-nm helper was not found next to Keylet.".into()),
        }];
    };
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
            dir.path().join("vault").join("v.tuckdb"),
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
        let again = s.recovery_kit("second pass".into()).unwrap();
        assert_ne!(again.key, kit.key, "a new kit replaces the old one");
        s.lock().unwrap();
        let st = s.recover(again.key, "third pass".into()).unwrap();
        assert_eq!(st.state, VaultState::Unlocked);
        s.lock().unwrap();
        assert_eq!(
            s.recover("bad".into(), "x".into()).unwrap_err().code,
            "bad_recovery_key"
        );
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
        let preview = s.import_begin(out.to_string_lossy().into()).unwrap();
        assert_eq!(preview.count, 1);
        let r = s.import_commit(&preview.import_id).unwrap();
        assert_eq!(r.added, 1);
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
        s.idle_tick();
        assert!(s.is_unlocked(), "not idle yet");
        s.0.last_activity
            .store(now_ms() - 61_000, Ordering::Relaxed);
        s.idle_tick();
        assert!(!s.is_unlocked());
        s.unlock("idle pass".into()).unwrap();
        s.session_lock();
        assert!(!s.is_unlocked());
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
            if cfg!(windows) {
                "locked"
            } else {
                "unsupported"
            }
        );
    }
}
