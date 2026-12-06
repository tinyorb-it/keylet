//! The Tauri commands of `web/desktop/API.md`. Each is a thin async wrapper over `AppState`; the
//! work runs on the blocking pool so Argon2 never stalls the UI thread. Arguments are never logged.

use crate::dto::{
    DeviceInfo, ExtDevice, Field, GeneratorKind, GeneratorRow, ImportPreview, ImportResult,
    ItemDetail, ItemDraft, ItemHistory, ItemSummary, NmBrowser, Page, PassphraseOptions,
    PasswordOptions, QuickMethodId, QuickMethodInfo, RecoveryKit, Strength, TotpCode, VaultStatus,
};
use crate::error::{ApiError, ApiResult};
use crate::settings::{Settings, SettingsPatch};
use crate::state::AppState;
use crate::sync::SyncStatus;
use tauri::State;

async fn run<T: Send + 'static>(
    state: &State<'_, AppState>,
    f: impl FnOnce(&AppState) -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    let s = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || f(&s))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
}

// ---------------------------------------------------------------- vault
#[tauri::command]
pub async fn vault_status(state: State<'_, AppState>) -> ApiResult<VaultStatus> {
    run(&state, |s| s.status()).await
}

#[tauri::command]
pub async fn create_vault(state: State<'_, AppState>, password: String) -> ApiResult<RecoveryKit> {
    run(&state, move |s| s.create_vault(password)).await
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, password: String) -> ApiResult<VaultStatus> {
    run(&state, move |s| s.unlock(password)).await
}

#[tauri::command]
pub async fn unlock_quick(
    state: State<'_, AppState>,
    method: QuickMethodId,
) -> ApiResult<VaultStatus> {
    run(&state, move |s| s.unlock_quick(method)).await
}

#[tauri::command]
pub async fn lock(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.lock()).await
}

#[tauri::command]
pub async fn recover(
    state: State<'_, AppState>,
    recovery_key: String,
    new_password: String,
) -> ApiResult<VaultStatus> {
    run(&state, move |s| s.recover(recovery_key, new_password)).await
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    current: String,
    next: String,
) -> ApiResult<()> {
    run(&state, move |s| s.change_password(current, next)).await
}

#[tauri::command]
pub async fn has_recovery(state: State<'_, AppState>) -> ApiResult<bool> {
    run(&state, |s| s.has_recovery()).await
}

/// Makes a new Recovery Key without storing it; the old kit works until `recovery_commit`.
#[tauri::command]
pub async fn recovery_begin(
    state: State<'_, AppState>,
    password: String,
) -> ApiResult<RecoveryKit> {
    run(&state, move |s| s.recovery_begin(password)).await
}

#[tauri::command]
pub async fn recovery_commit(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.recovery_commit()).await
}

#[tauri::command]
pub async fn recovery_cancel(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.recovery_cancel()).await
}

#[tauri::command]
pub async fn verify_password(state: State<'_, AppState>, password: String) -> ApiResult<bool> {
    run(&state, move |s| s.verify_password(password)).await
}

// ---------------------------------------------------------------- items
#[tauri::command]
pub async fn list(
    state: State<'_, AppState>,
    trashed: Option<bool>,
    cursor: Option<String>,
    limit: Option<u32>,
) -> ApiResult<Page<ItemSummary>> {
    run(&state, move |s| {
        s.list(trashed.unwrap_or(false), cursor, limit)
    })
    .await
}

#[tauri::command]
pub async fn search(
    state: State<'_, AppState>,
    query: String,
    limit: Option<u32>,
) -> ApiResult<Vec<ItemSummary>> {
    run(&state, move |s| s.search(query, limit)).await
}

#[tauri::command]
pub async fn get_item(state: State<'_, AppState>, item_id: String) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.get_item(item_id)).await
}

#[tauri::command]
pub async fn add_item(state: State<'_, AppState>, draft: ItemDraft) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.add_item(draft)).await
}

#[tauri::command]
pub async fn update_item(
    state: State<'_, AppState>,
    item_id: String,
    draft: ItemDraft,
) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.update_item(item_id, draft)).await
}

#[tauri::command]
pub async fn trash(state: State<'_, AppState>, item_id: String) -> ApiResult<()> {
    run(&state, move |s| s.trash(item_id)).await
}

/// Bulk selection: moves each login to the Trash. Returns how many moved.
#[tauri::command]
pub async fn trash_many(state: State<'_, AppState>, item_ids: Vec<String>) -> ApiResult<u32> {
    run(&state, move |s| s.trash_many(item_ids)).await
}

/// Bulk selection: stars (or un-stars) each login. Returns how many were handled.
#[tauri::command]
pub async fn favorite_many(
    state: State<'_, AppState>,
    item_ids: Vec<String>,
    on: bool,
) -> ApiResult<u32> {
    run(&state, move |s| s.favorite_many(item_ids, on)).await
}

#[tauri::command]
pub async fn restore(state: State<'_, AppState>, item_id: String) -> ApiResult<()> {
    run(&state, move |s| s.restore(item_id)).await
}

#[tauri::command]
pub async fn delete_forever(state: State<'_, AppState>, item_id: String) -> ApiResult<()> {
    run(&state, move |s| s.delete_forever(item_id)).await
}

#[tauri::command]
pub async fn empty_trash(state: State<'_, AppState>) -> ApiResult<u32> {
    run(&state, |s| s.empty_trash()).await
}

#[tauri::command]
pub async fn copy_field(
    state: State<'_, AppState>,
    item_id: String,
    field: Field,
) -> ApiResult<()> {
    run(&state, move |s| s.copy_field(item_id, field)).await
}

#[tauri::command]
pub async fn copy_secret(state: State<'_, AppState>, value: String) -> ApiResult<()> {
    let value = zeroize::Zeroizing::new(value);
    run(&state, move |s| s.copy_secret(&value)).await
}

/// The website's own icon for a list row, when Settings › Show website icons is on.
#[tauri::command]
pub async fn site_icon(
    state: State<'_, AppState>,
    icons: State<'_, std::sync::Arc<crate::icons::IconCache>>,
    host: String,
) -> ApiResult<Option<crate::icons::SiteIcon>> {
    if !state.settings().site_icons {
        return Ok(None);
    }
    let icons = std::sync::Arc::clone(icons.inner());
    // The cache is encrypted under keys from the vault's unlock secret: locked, it has none.
    let Some((vault_id, secret)) = state.icon_key() else {
        icons.lock();
        return Ok(None);
    };
    tauri::async_runtime::spawn_blocking(move || {
        icons.get(&host, &secret, &vault_id).map(|i| (*i).clone())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))
}

#[tauri::command]
pub async fn reveal_field(
    state: State<'_, AppState>,
    item_id: String,
    field: Field,
) -> ApiResult<String> {
    run(&state, move |s| s.reveal_field(item_id, field)).await
}

// ---------------------------------------------------------------- history
#[tauri::command]
pub async fn item_history(state: State<'_, AppState>, item_id: String) -> ApiResult<ItemHistory> {
    run(&state, move |s| s.item_history(item_id)).await
}

#[tauri::command]
pub async fn history_reveal(
    state: State<'_, AppState>,
    item_id: String,
    key: String,
) -> ApiResult<String> {
    run(&state, move |s| s.history_reveal(item_id, key)).await
}

#[tauri::command]
pub async fn history_copy(
    state: State<'_, AppState>,
    item_id: String,
    key: String,
) -> ApiResult<()> {
    run(&state, move |s| s.history_copy(item_id, key)).await
}

#[tauri::command]
pub async fn history_restore(
    state: State<'_, AppState>,
    item_id: String,
    key: String,
) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.history_restore(item_id, key)).await
}

#[tauri::command]
pub async fn generator_history(state: State<'_, AppState>) -> ApiResult<Vec<GeneratorRow>> {
    run(&state, |s| s.generator_history()).await
}

#[tauri::command]
pub async fn generator_reveal(state: State<'_, AppState>, at_ms: i64) -> ApiResult<String> {
    run(&state, move |s| s.generator_reveal(at_ms)).await
}

#[tauri::command]
pub async fn generator_copy(state: State<'_, AppState>, at_ms: i64) -> ApiResult<()> {
    run(&state, move |s| s.generator_copy(at_ms)).await
}

#[tauri::command]
pub async fn generator_record(
    state: State<'_, AppState>,
    value: String,
    kind: GeneratorKind,
) -> ApiResult<()> {
    let value = zeroize::Zeroizing::new(value);
    run(&state, move |s| s.generator_record(&value, kind)).await
}

#[tauri::command]
pub async fn generator_clear(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.generator_clear()).await
}

#[tauri::command]
pub async fn totp_codes(
    state: State<'_, AppState>,
    item_ids: Option<Vec<String>>,
) -> ApiResult<Vec<TotpCode>> {
    run(&state, move |s| s.totp_codes(item_ids)).await
}

#[tauri::command]
pub async fn generate_password(opts: Option<PasswordOptions>) -> ApiResult<String> {
    AppState::generate_password(opts.unwrap_or_default())
}

#[tauri::command]
pub async fn generate_passphrase(opts: Option<PassphraseOptions>) -> ApiResult<String> {
    AppState::generate_passphrase(opts.unwrap_or_default())
}

#[tauri::command]
pub async fn estimate_strength(password: String) -> ApiResult<Strength> {
    Ok(AppState::estimate_strength(&password))
}

// ---------------------------------------------------------------- import / export
#[tauri::command]
pub async fn import_begin(
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
) -> ApiResult<ImportPreview> {
    run(&state, move |s| s.import_begin(path, password)).await
}

#[tauri::command]
pub async fn import_commit(
    state: State<'_, AppState>,
    import_id: String,
) -> ApiResult<ImportResult> {
    run(&state, move |s| s.import_commit(&import_id)).await
}

#[tauri::command]
pub async fn export(state: State<'_, AppState>, path: String, password: String) -> ApiResult<u32> {
    run(&state, move |s| s.export(path, password)).await
}

// ---------------------------------------------------------------- quick unlock
#[tauri::command]
pub async fn quick_methods(state: State<'_, AppState>) -> ApiResult<Vec<QuickMethodInfo>> {
    run(&state, |s| s.quick_methods()).await
}

#[tauri::command]
pub async fn quick_enable(
    state: State<'_, AppState>,
    method: QuickMethodId,
    password: String,
) -> ApiResult<Vec<QuickMethodInfo>> {
    run(&state, move |s| s.quick_enable(method, password)).await
}

#[tauri::command]
pub async fn quick_disable(
    state: State<'_, AppState>,
    method: Option<QuickMethodId>,
) -> ApiResult<Vec<QuickMethodInfo>> {
    run(&state, move |s| s.quick_disable(method)).await
}

// ---------------------------------------------------------------- extension + browsers
#[tauri::command]
pub async fn ext_list(state: State<'_, AppState>) -> ApiResult<Vec<ExtDevice>> {
    run(&state, |s| {
        s.require_unlocked()?;
        Ok(s.ext_list())
    })
    .await
}

#[tauri::command]
pub async fn ext_remove(state: State<'_, AppState>, id: String) -> ApiResult<()> {
    run(&state, move |s| {
        s.require_unlocked()?;
        s.ext_remove(&id)
    })
    .await
}

#[tauri::command]
pub async fn nm_install_status(state: State<'_, AppState>) -> ApiResult<Vec<NmBrowser>> {
    run(&state, |s| {
        s.require_unlocked()?;
        Ok(s.nm_status())
    })
    .await
}

/// One row per supported browser (Settings > Browser).
#[tauri::command]
pub async fn browsers(state: State<'_, AppState>) -> ApiResult<Vec<crate::browsers::BrowserRow>> {
    run(&state, |s| {
        s.require_unlocked()?;
        Ok(s.browsers())
    })
    .await
}

/// Registers the helper for one browser and returns the new rows.
#[tauri::command]
pub async fn browser_install(
    state: State<'_, AppState>,
    id: String,
) -> ApiResult<Vec<crate::browsers::BrowserRow>> {
    run(&state, move |s| {
        s.require_unlocked()?;
        s.browser_install(&id)
    })
    .await
}

/// Opens the extension's store page, or the browser's extensions page, in that browser.
#[tauri::command]
pub async fn browser_open(
    state: State<'_, AppState>,
    id: String,
    target: crate::browsers::Target,
) -> ApiResult<()> {
    run(&state, move |s| {
        s.require_unlocked()?;
        s.browser_open(&id, target)
    })
    .await
}

#[tauri::command]
pub async fn nm_install(state: State<'_, AppState>) -> ApiResult<Vec<NmBrowser>> {
    run(&state, |s| {
        s.require_unlocked()?;
        Ok(s.nm_install())
    })
    .await
}

#[tauri::command]
pub async fn ext_pair_respond(
    state: State<'_, AppState>,
    id: String,
    accept: bool,
) -> ApiResult<()> {
    state.ext_pair_respond(&id, accept)
}

/// Prompts still waiting (`{event, payload}`): a window created after they were sent replays them.
#[tauri::command]
pub async fn pending_prompts(state: State<'_, AppState>) -> ApiResult<Vec<serde_json::Value>> {
    Ok(state.pending_prompts())
}

#[tauri::command]
pub async fn passkey_confirm_respond(
    state: State<'_, AppState>,
    id: String,
    accept: bool,
) -> ApiResult<()> {
    state.passkey_confirm_respond(&id, accept)
}

#[tauri::command]
pub async fn passkey_choose_respond(
    state: State<'_, AppState>,
    id: String,
    credential_id: Option<String>,
) -> ApiResult<()> {
    state.passkey_choose_respond(&id, credential_id)
}

// ---------------------------------------------------------------- settings
#[tauri::command]
pub async fn settings_get(state: State<'_, AppState>) -> ApiResult<Settings> {
    Ok(state.settings())
}

#[tauri::command]
pub async fn settings_set(
    state: State<'_, AppState>,
    icons: State<'_, std::sync::Arc<crate::icons::IconCache>>,
    patch: SettingsPatch,
) -> ApiResult<Settings> {
    // Show website icons turned off: the saved icons are deleted, not just hidden.
    let off = patch.site_icons == Some(false);
    let out = run(&state, move |s| s.settings_set(&patch)).await?;
    if off {
        icons.purge();
    }
    Ok(out)
}

#[tauri::command]
pub async fn blocked_site_add(state: State<'_, AppState>, input: String) -> ApiResult<Settings> {
    run(&state, move |s| s.blocked_site_add(&input)).await
}

#[tauri::command]
pub async fn blocked_site_remove(state: State<'_, AppState>, site: String) -> ApiResult<Settings> {
    run(&state, move |s| s.blocked_site_remove(&site)).await
}

/// "Save account history" (ADR 0010 B): on or off for the whole vault.
#[tauri::command]
pub async fn account_history_get(state: State<'_, AppState>) -> ApiResult<bool> {
    run(&state, |s| s.account_history()).await
}

#[tauri::command]
pub async fn account_history_set(state: State<'_, AppState>, on: bool) -> ApiResult<bool> {
    run(&state, move |s| s.set_account_history(on)).await
}

// ---------------------------------------------------------------- windows
#[tauri::command]
pub async fn hide_pocket(state: State<'_, AppState>) -> ApiResult<()> {
    state.shell().hide_pocket();
    Ok(())
}

#[tauri::command]
pub async fn open_main(state: State<'_, AppState>) -> ApiResult<()> {
    state.shell().show_main();
    Ok(())
}

/// The one-time "Keylet stays in the tray" hint was read: remember it and hide the window.
#[tauri::command]
pub async fn tray_hint_done(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.tray_hint_done()).await
}

/// True when the main window has a Mica backdrop, so the page lets it show through.
#[tauri::command]
pub async fn window_material() -> ApiResult<bool> {
    Ok(crate::shell::material_active())
}

// ---------------------------------------------------------------- sync, devices, pairing
#[tauri::command]
pub async fn sync_status(state: State<'_, AppState>) -> ApiResult<SyncStatus> {
    run(&state, |s| Ok(s.sync_status())).await
}

#[tauri::command]
pub async fn sync_set_server(
    state: State<'_, AppState>,
    url: Option<String>,
) -> ApiResult<SyncStatus> {
    run(&state, move |s| s.sync_set_server(url)).await
}

#[tauri::command]
pub async fn sync_now(state: State<'_, AppState>) -> ApiResult<SyncStatus> {
    run(&state, |s| s.sync_now()).await
}

#[tauri::command]
pub async fn devices(state: State<'_, AppState>) -> ApiResult<Vec<DeviceInfo>> {
    run(&state, |s| s.devices()).await
}

#[tauri::command]
pub async fn device_remove(
    state: State<'_, AppState>,
    id: String,
    password: String,
    lost: bool,
) -> ApiResult<()> {
    run(&state, move |s| s.device_remove(&id, password, lost)).await
}

#[tauri::command]
pub async fn pair_start(state: State<'_, AppState>) -> ApiResult<String> {
    run(&state, |s| s.pair_start()).await
}

#[tauri::command]
pub async fn pair_join(state: State<'_, AppState>, code: String) -> ApiResult<()> {
    run(&state, move |s| s.pair_join(&code)).await
}

#[tauri::command]
pub async fn pair_confirm(
    state: State<'_, AppState>,
    accept: bool,
    password: String,
) -> ApiResult<()> {
    run(&state, move |s| s.pair_confirm(accept, password)).await
}

#[tauri::command]
pub async fn pair_cancel(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| {
        s.pair_cancel();
        Ok(())
    })
    .await
}
