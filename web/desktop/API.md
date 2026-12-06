# Keylet desktop IPC contract (UI = `src/api.ts`, backend = step 3 `src-tauri`)

Invoke names are snake_case; JS args are camelCase (Tauri converts). DTO fields are camelCase JSON (`#[serde(rename_all = "camelCase")]`). Types live in `src/api.ts`.
Errors reject with `{code, message}`; codes: `locked wrong_password no_vault vault_exists not_found bad_request bad_recovery_key rate_limited unsupported cancelled io internal archive_password_required archive_wrong_password network sync_failed pair_failed`. Messages hold no secrets.
**Secrets:** only `reveal_field` returns a password. `copy_field` copies in Rust (history-excluded, auto-clear); `copy_secret(value)` does the same for a value the page holds (a generated password, the Recovery Key). The page never writes the clipboard itself. `create_vault`/`recovery_begin` return the Recovery Key once (shown to the user, never stored in JS). Never log args.
Every command except `vault_status create_vault unlock unlock_quick recover settings_* generate_* estimate_strength copy_secret open_main hide_pocket pending_prompts` fails `locked` while the vault is locked.

## Vault
- `vault_status() -> VaultStatus {state: none|locked|unlocked, vaultId, quick: QuickMethodId[], keyringWarning}`; `keyringWarning` is true on Linux when no keyring answered and the device keys sit in a 0600 file (Settings › Vault warns).
- `create_vault(password) -> RecoveryKit {key, vaultId, createdAt}`; leaves vault unlocked. Errs `vault_exists`.
- `unlock(password) -> VaultStatus`; errs `wrong_password`, `rate_limited`, `no_vault`.
- `unlock_quick(method: hello|session|keyring|polkit) -> VaultStatus`; errs `unsupported`, `cancelled` (user dismissed prompt), `wrong_password` (wrap invalid: UI falls back to password).
- `lock() -> ()`. Emits `vault-locked`.
- `recover(recoveryKey, newPassword) -> VaultStatus`; errs `bad_recovery_key`.
- `change_password(current, next)`, `verify_password(password) -> bool` (recent-auth gate; false, not an error, when wrong).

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
- `import_begin(path, password?) -> ImportPreview {importId, source, count, duplicates, warnings}`; `import_commit(importId) -> {added, skipped, duplicates}`.
  - An encrypted `.keylet` / password-protected Bitwarden file needs `password` (the file's own, not the master password): without it `import_begin` errs `archive_password_required`; a wrong one errs `archive_wrong_password`. Neither is `wrong_password`, so they never reach the unlock back-off (CRYPTO §11).
- `export(path, password) -> count` (re-auths with the master password; errs `wrong_password`).

## Quick unlock, extension, settings
- `quick_methods() -> QuickMethodInfo[] {method, label, description, available, enabled}`; `quick_enable(method, password)` and `quick_disable(method?)` (none = all) return the new list. Enable errs `wrong_password`, `unsupported`.
- `ext_list() -> ExtDevice[] {id, name, pairedAt, lastSeen}`; `ext_remove(id)`.
- `nm_install_status() -> NmBrowser[] {browser, installed, detail}`; `nm_install() -> NmBrowser[]`.
- `browsers() -> BrowserRow[] {id, name, found, helperInstalled, connected}` (Windows and Linux; `id` is `chrome|edge|brave|chromium|vivaldi`): one row per supported browser. `found` = the browser is installed; `helperInstalled` = its native-messaging key (Windows: `HKCUSoftware<vendor>NativeMessagingHostsapp.keylet.nm`; Linux: the manifest file) points at the current `keylet-nm` and its manifest is valid; `connected` = an extension paired from that browser is in `ext_list`. `browser_install(id) -> BrowserRow[]` writes the helper for that one browser (errs `not_found` for an unknown id or a browser that is not installed). `browser_open(id, target: "store"|"extensions")` opens the store page (`https://` only) or that browser's extensions page in it.
- `tray_hint_done()`: the one-time "Keylet keeps running in the tray" hint was acknowledged; saves `trayHintShown`. The app emits `tray-hint` when the main window is closed for the first time. `window_material() -> bool`: the main window has a Mica backdrop (Windows 11 only), so the page may go translucent; the app also emits `material` with that value.
- `settings_get() -> Settings`; `settings_set(patch: Partial<Settings>) -> Settings` {autoLockMinutes, lockOnScreenLock, clipboardClearSeconds, shortcut, openAtLogin, theme, windowsPasskeys, siteIcons, stayUnlocked, trayHintShown}. `stayUnlocked` is `"session"` (default, "While I'm using this PC"), `"1h"`, `"4h"` or `"8h"`. `session`: the vault locks on Win+L, sleep or sign-out (`lockOnScreenLock`) and after `autoLockMinutes` with no use of Keylet **and** no keyboard or mouse use anywhere on the PC (Windows `GetLastInputInfo`; whichever idle time is shorter counts). A fixed choice ignores those and locks only that long after the unlock (Ctrl+L and the Lock button still lock at once). One unlock covers the window, Pocket and extension; keys stay in memory only while unlocked.
- `site_icon(host) -> {dataUrl, full} | null`: the website's own icon, fetched from that website only (`<link rel=icon>`/`apple-touch-icon` on its home page, then `/favicon.ico`), HTTPS, public host names only (no IPs, `localhost`, `.local`/`.lan`…), checked by magic bytes, at most 300 KB, cached in the app cache dir (`site-icons/`, host hashed; misses retried after 3 days, hits refreshed after 30). `null` when `siteIcons` is off (default on). `ItemSummary` and `TotpCode` carry `host` (the first website's host) for it.

## Sync, devices, adding a device (step 6)
- `sync_status() -> SyncStatus {configured, server, syncing, lastSyncedAt (unix ms), lastError, recordsReceived, segmentsUploaded}`.
- `sync_set_server(url: string|null) -> SyncStatus`: `null`/"" clears it. Only `https`, or `http` on the user's own network (`localhost`, `*.local`, loopback, private and link-local addresses; no user, query or fragment); else `bad_request`.
- `sync_now() -> SyncStatus` runs one round now (errs `locked`). A failed round is not an error here: it shows in `lastError` (`network` text for an unreachable server).
- `devices() -> DeviceInfo[] {id (hex), thisDevice, status: active|removed|lost, trusted, name, platform, model, clockDrift, equivocation, upToDate}`, this device first.
- `device_remove(id, password, lost)`: re-authenticates with the master password in the core (`wrong_password`); removing this device is `bad_request`.
- `pair_start() -> string` (the sponsor, an unlocked vault): returns the 6-word code to show and listens on the local network. `pair_join(code)` (the joiner, no vault yet; errs `vault_exists`, `bad_request` for a bad code). `pair_confirm(accept, password)`: "They match" with the master password (sponsor: to admit the device; joiner: to open the vault it gets), or "They don't match". A wrong password errs `wrong_password` and leaves the pairing open. `pair_cancel()`.
- Any pairing failure (wrong code, lost connection, timeout) ends that pairing: the `pair-progress` event says `failed`; start again for a new code. Errs `pair_failed` when no pairing is in progress.

## Additions beyond Step 3's list (needed by the UI)
- `ext_pair_respond(id, accept: bool) -> ()` answers a `pair-request`; unknown id errs `not_found`.
- `pending_prompts() -> {event, payload}[]`: the `pair-request`, `passkey-confirm` and `passkey-choose` events still waiting for an answer, oldest first. Windows are created when first shown (and the Pocket is destroyed after 60 s hidden), so a page that just loaded calls this once its listeners are attached and treats each entry as if the event had arrived.
- `passkey_confirm_respond(id, accept: bool) -> ()` answers a `passkey-confirm` event; `passkey_choose_respond(id, credentialId: string|null) -> ()` answers a `passkey-choose` event (`null` cancels). Unknown or expired ids err `not_found`.
- `hide_pocket() -> ()`; `open_main() -> ()` shows and focuses `main` (the Pocket uses it for "Set up Keylet").

## History (round 8 #35, #26)
- `item_history(itemId) -> ItemHistory {enabled, canRestore, rows[]}`: the earlier values of a login, grouped by field by the page. A row is `{key, field, secret, empty, value, atMs, deviceName, thisDevice}`; a secret field's `value` is always `""`. `enabled` is the vault-wide "Save account history" setting; `canRestore` is false on a device that can't write. A trashed login keeps its history.
- `history_reveal(itemId, key) -> string` and `history_copy(itemId, key)` (Rust copies, auto-clear) take one value by its `key`. An unknown key errs `not_found`.
- `history_restore(itemId, key) -> ItemDetail` writes the earlier value back as the current one, a normal edit: the value it replaces joins the history.
- Generator history (local to this device, encrypted in the vault, never synced, 50 at most): `generator_history() -> [{atMs, kind: password|passphrase}]`, `generator_reveal(atMs)`, `generator_copy(atMs)`, `generator_record(value, kind)` (called on a copy or a save, never on a slider tick or a roll; empty is ignored), `generator_clear()`.

## Events (Rust `emit` to all windows)
- `vault-locked`, `vault-unlocked` (no payload); on lock the UI drops all item state.
- `pair-request {name, sas, id}`: also shows the `main` window. The UI answers with `ext_pair_respond`.
- `passkey-confirm {id, rpId, userName}` (Windows passkey plugin; shows the Pocket): Windows Hello was not available, so the owner approves using the passkey. Answer with `passkey_confirm_respond`; no answer within 90 s is a refusal.
- `passkey-choose {id, rpId, options: [{credentialId (hex), userName}]}` (shows the Pocket): the request named no credential and several match. Answer with `passkey_choose_respond`; no answer within 90 s cancels.
- `items-changed` (no payload): the browser extension added or changed a login or passkey; reload the lists.
- `sync-status {SyncStatus}` on every change of the sync state; `sync-changed` after a round that brought in records (reload lists).
- `pair-progress {role: sponsor|joiner, phase: waiting|confirm|done|failed, sas: string[4]|null, peer, error}`; at `confirm` both screens show the same four emoji.
- `pocket-shown`: emitted each time the Pocket becomes visible (UI refocuses search, reloads).

## Backend behaviour the UI can rely on (step 3)
- `copy_field(totp)` copies the current code; `reveal_field(totp)` returns the stored secret (for the editor). Other fields are the same in both.
- `export(path, password)` picks the format from the file extension: `.csv` (default), `.json` (Bitwarden JSON), `.keylet` (encrypted archive; the master password is its password). It never overwrites a file (`bad_request`).
- `import_begin` reads CSV/JSON files. The preview's `duplicates` is always 0. At commit the core skips any login that is an exact copy of a live one (title, username, password, URLs, one-time code, notes), and passkeys for an account it already holds: `import_commit.duplicates` counts the skipped logins, `skipped` the entries the file held that Keylet does not import. Importing the same file twice adds nothing the second time.
- Recovery Kit (round 8 #37): `has_recovery() -> bool`; `recovery_begin(password) -> RecoveryKit` makes a new key held in memory only (never stored; a lock drops it) while the old kit keeps working; `recovery_commit()` writes it once the person pressed "I've saved it" (only then does the old kit stop working); `recovery_cancel()` drops it. Changing the master password, or recovering, turns every quick-unlock method off.
- `quick_methods()` lists only what the OS offers: Windows `hello` + `session`; Linux `keyring` (+ `polkit` when the policy file is installed). It is empty on macOS dev builds. `keyring` and `polkit` share one keyring item, so enabling one disables the other.
- `nm_install_status()` returns what the last install (at startup or `nm_install`) found; it does not touch disk itself.
- `ext_list` ids are the extension's public key (pass them back to `ext_remove`); `lastSeen` is always `null` for now.
- A pairing request that nobody answers within 90 s is refused; a late `ext_pair_respond` errs `not_found`.
- Closing the main window hides it (no `CloseRequested` reaches the page); Keylet stays in the tray with "Open Keylet" and "Quit Keylet". The first close also emits `tray-hint` and the page shows a one-time dialog ("Got it" calls `tray_hint_done`). Quitting is only from the tray menu. The Pocket is created when first shown and a hidden Pocket is destroyed after 60 s, so idle Keylet holds only one WebView2 (the hidden main window). The Pocket opens beside the tray icon (its rect, any taskbar edge, per-monitor DPI, clamped to that monitor's work area), or around the pointer when the icon's position is unknown; a blur within 500 ms of showing is ignored, because a freshly built Pocket gets one while WebView2 takes over the focus. `--hidden` (used by Open at login) starts without showing it.
- Sync runs on a worker thread: after an edit made through these commands (2 s debounce), after an unlock, and every 5 minutes while the vault is unlocked. Edits saved by the browser extension wait for the next round. The server address is kept in `sync.json` next to the settings. The transport is reqwest over rustls; redirects are never followed and nothing is logged.
- Device keys live in the platform secure store (`keylet-platform::devkeys`: DPAPI blob, Secret Service item, or a 0600 file where there is no keyring). This device's name and platform are sealed into the vault for the Devices list.
- Pairing uses the LAN only: the joiner broadcasts a UDP probe on port 47831 (the first word of the code, hashed), the sponsor answers with a TCP port, and the `keylet-pair` handshake runs over it. Bluetooth is not used yet.
- `windowsPasskeys` (Windows only; the UI shows the switch only there): `settings_set({windowsPasskeys: true})` registers Keylet as a passkey provider in Windows (`add_authenticator`), `false` unregisters it. It errs `unsupported` (message shown to the user) without package identity or off Windows 11, and then saves nothing. While on, Keylet pushes passkey metadata (rp id, user handle, user name and display name, credential id; never keys) to Windows after each unlock and each passkey add or delete (the app, the extension, an import, trash or delete). Windows asks Keylet for passkeys through COM (`--plugin-activate` starts the app hidden); a locked vault tries Windows Hello, else shows the Pocket unlock and waits up to 60 s.
