# Keylet desktop IPC contract (UI = `src/api.ts`, backend = step 3 `src-tauri`)

Invoke names are snake_case; JS args are camelCase (Tauri converts). DTO fields are camelCase JSON (`#[serde(rename_all = "camelCase")]`). Types live in `src/api.ts`.
Errors reject with `{code, message}`; codes: `locked wrong_password no_vault vault_exists not_found bad_request bad_recovery_key rate_limited unsupported cancelled io internal`. Messages hold no secrets.
**Secrets:** only `reveal_field` returns a password. `copy_field` copies in Rust (history-excluded, auto-clear). `create_vault`/`recovery_kit` return the Recovery Key once (shown to the user, never stored in JS). Never log args.
Every command except `vault_status create_vault unlock unlock_quick recover settings_* generate_* estimate_strength open_main hide_pocket` fails `locked` while the vault is locked.

## Vault
- `vault_status() -> VaultStatus {state: none|locked|unlocked, vaultId, quick: QuickMethodId[]}`
- `create_vault(password) -> RecoveryKit {key, vaultId, createdAt}`; leaves vault unlocked. Errs `vault_exists`.
- `unlock(password) -> VaultStatus`; errs `wrong_password`, `rate_limited`, `no_vault`.
- `unlock_quick(method: hello|session|keyring|polkit) -> VaultStatus`; errs `unsupported`, `cancelled` (user dismissed prompt), `wrong_password` (wrap invalid: UI falls back to password).
- `lock() -> ()`. Emits `vault-locked`.
- `recover(recoveryKey, newPassword) -> VaultStatus`; errs `bad_recovery_key`.
- `change_password(current, next)`, `recovery_kit(password) -> RecoveryKit`, `verify_password(password) -> bool` (recent-auth gate; false, not an error, when wrong).

## Items (DTOs never carry a password)
- `list({trashed?, cursor?, limit?}) -> Page<ItemSummary> {items, next}` newest-updated first, default limit 50.
- `search(query, limit?) -> ItemSummary[]` ranked, default 50.
- `get_item(itemId) -> ItemDetail`; errs `not_found`.
- `add_item(draft: ItemDraft) -> ItemDetail`; `update_item(itemId, draft) -> ItemDetail` (omitted password/totpSecret = unchanged, "" = clear).
- `trash(itemId)`, `restore(itemId)`, `delete_forever(itemId)`, `empty_trash() -> count`.
- `copy_field(itemId, field: username|password|totp|url|notes) -> ()`; errs `not_found`, `bad_request` (field empty).
- `reveal_field(itemId, field) -> string`.
- `totp_codes(itemIds?) -> TotpCode[] {itemId, title, code, remaining, period}`; no ids = all items with a code.
- `generate_password({length?, lower?, upper?, digits?, symbols?, avoidAmbiguous?}) -> string`; `generate_passphrase({words?, separator?, capitalize?, includeNumber?}) -> string`; `estimate_strength(password) -> Strength {score 0-4, label, crackTime}`.

## Import / export (UI picks the path with the dialog plugin)
- `import_begin(path) -> ImportPreview {importId, source, count, duplicates, warnings}`; `import_commit(importId) -> {added, skipped}`.
- `export(path, password) -> count` (re-auths with the master password; errs `wrong_password`).

## Quick unlock, extension, settings
- `quick_methods() -> QuickMethodInfo[] {method, label, description, available, enabled}`; `quick_enable(method, password)` and `quick_disable(method?)` (none = all) return the new list. Enable errs `wrong_password`, `unsupported`.
- `ext_list() -> ExtDevice[] {id, name, pairedAt, lastSeen}`; `ext_remove(id)`.
- `nm_install_status() -> NmBrowser[] {browser, installed, detail}`; `nm_install() -> NmBrowser[]`.
- `settings_get() -> Settings`; `settings_set(patch: Partial<Settings>) -> Settings` {autoLockMinutes, lockOnScreenLock, clipboardClearSeconds, shortcut, openAtLogin, theme}.

## Additions beyond Step 3's list (needed by the UI)
- `ext_pair_respond(id, accept: bool) -> ()` answers a `pair-request`; unknown id errs `not_found`.
- `hide_pocket() -> ()`; `open_main() -> ()` shows and focuses `main` (the Pocket uses it for "Set up Keylet").

## Events (Rust `emit` to all windows)
- `vault-locked`, `vault-unlocked` (no payload); on lock the UI drops all item state.
- `pair-request {name, sas, id}`: also shows the `main` window. The UI answers with `ext_pair_respond`.
- `pocket-shown`: emitted each time the Pocket becomes visible (UI refocuses search, reloads).
