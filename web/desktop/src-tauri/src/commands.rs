//! The Tauri commands of `web/desktop/API.md`. Each is a thin async wrapper over `AppState`; the
//! work runs on the blocking pool so Argon2 never stalls the UI thread. Arguments are never logged.

use crate::dto::{ChainDevice, ProtectionPreview, ProtectionStatus};
use crate::dto::{
    DeviceInfo, ExportReport, ExtDevice, Field, GeneratorKind, GeneratorRow, ImportPreview,
    ImportResult, ItemDetail, ItemDraft, ItemHistory, ItemKind, ItemSummary, LockAllOutcome,
    NmBrowser, Page, PassphraseOptions, PasswordOptions, QuickMethodId, QuickMethodInfo,
    RecoveryKit, Strength, TotpCode, VaultStatus,
};
use crate::error::{ApiError, ApiResult};
use crate::kinds::{CollectionInfo, NewTypesNotice, OtherDraft, Scopes};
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

// ---------------------------------------------------------------- vault protection (ADR 0013 3e)

#[tauri::command]
pub async fn cutover_status(state: State<'_, AppState>) -> ApiResult<ProtectionStatus> {
    run(&state, |s| s.cutover_status()).await
}

#[tauri::command]
pub async fn chain_devices(state: State<'_, AppState>) -> ApiResult<Vec<ChainDevice>> {
    run(&state, |s| s.chain_devices()).await
}

#[tauri::command]
pub async fn upgrade_preview(state: State<'_, AppState>) -> ApiResult<ProtectionPreview> {
    run(&state, |s| s.upgrade_preview()).await
}

/// "Upgrade vault protection" for the confirmed devices (the preview's `invitees`).
#[tauri::command]
pub async fn upgrade_start(
    state: State<'_, AppState>,
    password: String,
    confirmed: Vec<String>,
) -> ApiResult<()> {
    run(&state, move |s| s.upgrade_start(password, confirmed)).await
}

#[tauri::command]
pub async fn reset_preview(state: State<'_, AppState>) -> ApiResult<ProtectionPreview> {
    run(&state, |s| s.reset_preview()).await
}

/// "Reset vault keys" for the confirmed devices.
#[tauri::command]
pub async fn reset_start(
    state: State<'_, AppState>,
    password: String,
    confirmed: Vec<String>,
) -> ApiResult<()> {
    run(&state, move |s| s.reset_start(password, confirmed)).await
}

/// ADR 0013 3g (O1): the waiting upgrade invite, opened with the master password used before.
#[tauri::command]
pub async fn open_invite_earlier(
    state: State<'_, AppState>,
    password: String,
    earlier: String,
) -> ApiResult<()> {
    run(&state, move |s| s.open_invite_earlier(password, earlier)).await
}

/// ADR 0013 F6: "Unknown device in this upgrade": Continue (`join`) or Don't join.
#[tauri::command]
pub async fn answer_unknown_invitees(state: State<'_, AppState>, join: bool) -> ApiResult<()> {
    run(&state, move |s| s.answer_unknown_invitees(join)).await
}

/// ADR 0013 F6b: "Remove this device" on "Unknown device in this upgrade" (master password).
#[tauri::command]
pub async fn remove_unknown_invitee(
    state: State<'_, AppState>,
    device_id: String,
    password: String,
) -> ApiResult<()> {
    run(&state, move |s| {
        s.remove_unknown_invitee(&device_id, password)
    })
    .await
}

/// "Make a new Recovery Kit" for the upgraded vault, step 1 (checks the master password).
#[tauri::command]
pub async fn chain_kit_begin(
    state: State<'_, AppState>,
    password: String,
) -> ApiResult<RecoveryKit> {
    run(&state, move |s| s.chain_kit_begin(password)).await
}

#[tauri::command]
pub async fn chain_kit_commit(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.chain_kit_commit()).await
}

#[tauri::command]
pub async fn chain_kit_cancel(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| {
        s.chain_kit_cancel();
        Ok(())
    })
    .await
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
    kind: Option<ItemKind>,
    collection: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
) -> ApiResult<Page<ItemSummary>> {
    run(&state, move |s| {
        s.list_in(trashed.unwrap_or(false), kind, collection, cursor, limit)
    })
    .await
}

#[tauri::command]
pub async fn search(
    state: State<'_, AppState>,
    query: String,
    kind: Option<ItemKind>,
    collection: Option<String>,
    limit: Option<u32>,
) -> ApiResult<Vec<ItemSummary>> {
    run(&state, move |s| s.search_in(query, kind, collection, limit)).await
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

/// A new secure note, card or identity (`{kind: "note"|"card"|"identity", ...}`).
#[tauri::command]
pub async fn add_other(state: State<'_, AppState>, draft: OtherDraft) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.add_other(draft)).await
}

#[tauri::command]
pub async fn update_other(
    state: State<'_, AppState>,
    item_id: String,
    draft: OtherDraft,
) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.update_other(item_id, draft)).await
}

/// Makes an ed25519 key in the core.
#[tauri::command]
pub async fn ssh_key_generate(
    state: State<'_, AppState>,
    title: String,
    comment: Option<String>,
) -> ApiResult<ItemDetail> {
    run(&state, move |s| s.ssh_key_generate(title, comment)).await
}

/// Imports an OpenSSH private key the person pasted or picked.
#[tauri::command]
pub async fn ssh_key_import(
    state: State<'_, AppState>,
    title: String,
    private_key: String,
    passphrase: Option<String>,
    comment: Option<String>,
) -> ApiResult<ItemDetail> {
    run(&state, move |s| {
        s.ssh_key_import(title, private_key, passphrase, comment)
    })
    .await
}

/// Copies an SSH private key in Rust after Windows Hello (no `password`) or the master password.
#[tauri::command]
pub async fn ssh_private_copy(
    state: State<'_, AppState>,
    item_id: String,
    password: Option<String>,
) -> ApiResult<()> {
    run(&state, move |s| s.ssh_private_copy(item_id, password)).await
}

// ---------------------------------------------------------------- collections
#[tauri::command]
pub async fn scopes(state: State<'_, AppState>) -> ApiResult<Scopes> {
    run(&state, |s| s.scopes()).await
}

#[tauri::command]
pub async fn collection_create(
    state: State<'_, AppState>,
    name: String,
    icon: String,
    color: String,
) -> ApiResult<CollectionInfo> {
    run(&state, move |s| s.collection_create(name, icon, color)).await
}

#[tauri::command]
pub async fn collection_update(
    state: State<'_, AppState>,
    id: String,
    name: String,
    icon: String,
    color: String,
) -> ApiResult<CollectionInfo> {
    run(&state, move |s| s.collection_update(id, name, icon, color)).await
}

#[tauri::command]
pub async fn collection_move(
    state: State<'_, AppState>,
    id: String,
    after: Option<String>,
) -> ApiResult<()> {
    run(&state, move |s| s.collection_move(id, after)).await
}

#[tauri::command]
pub async fn collection_trash(state: State<'_, AppState>, id: String) -> ApiResult<()> {
    run(&state, move |s| s.collection_trash(id)).await
}

#[tauri::command]
pub async fn collection_restore(state: State<'_, AppState>, id: String) -> ApiResult<()> {
    run(&state, move |s| s.collection_restore(id)).await
}

#[tauri::command]
pub async fn collection_delete_forever(state: State<'_, AppState>, id: String) -> ApiResult<()> {
    run(&state, move |s| s.collection_delete_forever(id)).await
}

/// Adds items to and removes them from collections; returns how many items changed.
#[tauri::command]
pub async fn set_collections(
    state: State<'_, AppState>,
    item_ids: Vec<String>,
    add: Vec<String>,
    remove: Vec<String>,
) -> ApiResult<u32> {
    run(&state, move |s| s.set_collections(item_ids, add, remove)).await
}

/// The one-time "other devices may not show this yet" notice, once, and only with other devices.
#[tauri::command]
pub async fn new_types_notice(state: State<'_, AppState>) -> ApiResult<Option<NewTypesNotice>> {
    run(&state, |s| s.new_types_notice()).await
}

#[tauri::command]
pub async fn trash(state: State<'_, AppState>, item_id: String) -> ApiResult<()> {
    run(&state, move |s| s.trash(item_id)).await
}

/// Bulk selection: moves each item to the Trash. Returns how many moved.
#[tauri::command]
pub async fn trash_many(state: State<'_, AppState>, item_ids: Vec<String>) -> ApiResult<u32> {
    run(&state, move |s| s.trash_many(item_ids)).await
}

/// Bulk selection: stars (or un-stars) each item. Returns how many were handled.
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
pub async fn delete_forever(
    state: State<'_, AppState>,
    item_id: String,
    password: String,
) -> ApiResult<()> {
    run(&state, move |s| s.delete_forever(item_id, password)).await
}

#[tauri::command]
pub async fn empty_trash(state: State<'_, AppState>, password: Option<String>) -> ApiResult<u32> {
    run(&state, move |s| s.empty_trash(password)).await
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

/// "Delete existing history…" (ADR 0010 C). The password goes into Rust and is not returned.
#[tauri::command]
pub async fn history_delete_all(state: State<'_, AppState>, password: String) -> ApiResult<()> {
    run(&state, move |s| s.history_delete_all(password)).await
}

/// "Remove this and older values" (ADR 0010 D).
#[tauri::command]
pub async fn history_remove_older(
    state: State<'_, AppState>,
    item_id: String,
    key: String,
    password: String,
) -> ApiResult<()> {
    run(&state, move |s| {
        s.history_remove_older(item_id, key, password)
    })
    .await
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
pub async fn export(
    state: State<'_, AppState>,
    path: String,
    password: String,
) -> ApiResult<ExportReport> {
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

/// Removes devices, orders each to erase itself and rotates the vault key (ADR 0008 section 3).
#[tauri::command]
pub async fn device_wipe(
    state: State<'_, AppState>,
    ids: Vec<String>,
    password: String,
) -> ApiResult<()> {
    run(&state, move |s| s.device_wipe(ids, password)).await
}

/// "Lock all devices" (ADR 0008 section 2). No password.
#[tauri::command]
pub async fn lock_all_devices(
    state: State<'_, AppState>,
    include_self: bool,
) -> ApiResult<LockAllOutcome> {
    run(&state, move |s| s.lock_all_devices(include_self)).await
}

/// A sheet that asks for the master password (remove, wipe, change password) opened or closed: a
/// remote lock waits while one is open (ADR 0008 review S3).
#[tauri::command]
pub async fn admin_sheet(state: State<'_, AppState>, open: bool) -> ApiResult<()> {
    run(&state, move |s| s.admin_sheet(open)).await
}

/// The removed screen's button: on to setting Keylet up again.
#[tauri::command]
pub async fn removal_ack(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.removal_ack()).await
}

#[tauri::command]
pub async fn pair_start(state: State<'_, AppState>) -> ApiResult<String> {
    run(&state, |s| s.pair_start()).await
}

/// Main window only (`capabilities/pair-qr.json`).
#[tauri::command]
pub async fn pair_qr(state: State<'_, AppState>) -> ApiResult<Option<crate::pair::QrSquares>> {
    run(&state, |s| s.pair_qr()).await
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

// ---------------------------------------------------------------- agents (ADR 0009)

/// Settings > Agents: the connected agents, their grants and whether the pipe is listening.
#[tauri::command]
pub async fn agents_overview(state: State<'_, AppState>) -> ApiResult<crate::agents::Overview> {
    run(&state, |s| s.agents().overview()).await
}

/// The encrypted activity log, newest first.
#[tauri::command]
pub async fn agents_audit(state: State<'_, AppState>) -> ApiResult<Vec<crate::agents::AuditDto>> {
    run(&state, |s| s.agents().audit()).await
}

/// Adds an agent and returns the exact config to show (nothing is written yet).
#[tauri::command]
pub async fn agent_connect(
    state: State<'_, AppState>,
    label: String,
    client: String,
) -> ApiResult<crate::agents::Connect> {
    run(&state, move |s| s.agents().connect(&label, &client)).await
}

/// The same config again, for an agent that exists.
#[tauri::command]
pub async fn agent_connect_info(
    state: State<'_, AppState>,
    agent_id: String,
    client: String,
) -> ApiResult<crate::agents::Connect> {
    run(&state, move |s| s.agents().connect_info(&agent_id, &client)).await
}

/// Adds the entry to the config file the owner picked; everything else in the file is kept.
#[tauri::command]
pub async fn agent_config_write(
    state: State<'_, AppState>,
    agent_id: String,
    client: String,
    path: String,
) -> ApiResult<crate::agents::WrittenConfig> {
    run(&state, move |s| {
        s.agents().write_config(&agent_id, &client, &path)
    })
    .await
}

#[tauri::command]
pub async fn agent_disconnect(state: State<'_, AppState>, agent_id: String) -> ApiResult<()> {
    run(&state, move |s| s.agents().disconnect(&agent_id)).await
}

#[tauri::command]
pub async fn agent_set_may_list_all(
    state: State<'_, AppState>,
    agent_id: String,
    allow: bool,
) -> ApiResult<()> {
    run(&state, move |s| {
        s.agents().set_may_list_all(&agent_id, allow)
    })
    .await
}

/// Lets a paused agent (10 prompts in an hour) ask again.
#[tauri::command]
pub async fn agent_resume(state: State<'_, AppState>, agent_id: String) -> ApiResult<()> {
    run(&state, move |s| s.agents().resume(&agent_id)).await
}

#[tauri::command]
pub async fn agent_revoke(state: State<'_, AppState>, grant_id: String) -> ApiResult<()> {
    run(&state, move |s| s.agents().revoke(&grant_id)).await
}

#[tauri::command]
pub async fn agent_clear_log(state: State<'_, AppState>) -> ApiResult<()> {
    run(&state, |s| s.agents().clear_audit()).await
}

/// The owner's answer to an `agent-prompt`. An Allow is confirmed with Windows Hello, or the master
/// password (`password_required` asks the page to show the field).
#[tauri::command]
pub async fn agent_prompt_respond(
    state: State<'_, AppState>,
    id: String,
    allow: bool,
    origin: Option<String>,
    scope: Option<String>,
    totp: Option<bool>,
    password: Option<String>,
) -> ApiResult<()> {
    run(&state, move |s| {
        s.touch();
        s.agents()
            .respond(&id, allow, origin, scope, totp.unwrap_or(false), password)
    })
    .await
}
