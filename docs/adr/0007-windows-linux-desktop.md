# ADR 0007 — Windows and Linux desktop app

**Status:** Accepted (2026-11-28). **Scope:** PLAN Phase 7 (7.1–7.3): one Tauri 2 app for Windows 10/11 and Linux, the browser-extension channel on both, quick unlock, the Windows 11 passkey plugin, and packaging. Opus decision. Runtime testing waits for the owner's Windows PC (T3 linked environment `DESKTOP-9UEH4F5`) and a Linux desktop.

## 1. One app, two systems
- **Shell:** Tauri 2 in `web/desktop`. `src-tauri/` is the Rust crate `keylet-desktop`. `src/` is the Svelte 5 UI, built with esbuild + esbuild-svelte like `web/extension` (no Vite), on `web/ui/src/tokens.css`.
- **Core:** `keylet-desktop` links `keylet-ffi` as a plain Rust library and calls `KeyletVault` directly (no UniFFI scaffolding is used). Records are mapped to `serde` DTOs in `src-tauri/src/dto.rs`, so the core crates stay serde-free.
- **Platform code** lives in a separate crate, `core/keylet-platform`. It has no C dependencies, so `cargo check --target x86_64-pc-windows-msvc` and `--target x86_64-unknown-linux-gnu` both work from the Mac. Modules: `quick` (quick unlock), `clipboard`, `session` (lock on screen lock and sleep), `nmhost` (installs the browser manifests), `paths`, and `win_passkey` (only on Windows).
- **Identifiers** keep the ADR 0005 §6 rule: the Tauri `identifier` is `app.keylet.Keylet`, the Flatpak id is `app.keylet.Keylet`, and the product name is "Keylet".
- **Vault folder** comes from `paths::vault_dir()`: `%APPDATA%\Keylet\vault` on Windows, `$XDG_DATA_HOME/keylet/vault` on Linux (Flatpak: the sandbox data dir). The DEBUG-only `--vault-path` flag matches the Mac app.

## 2. Secrets and the webview
- The webview is treated as untrusted UI. It never receives the master password back, the unlock secret (LUK), keys, or a password except when the user reveals or edits that one field.
- **Copy happens in Rust.** The command is `copy_field(item_id, field)`. The value never crosses into JS.
- **CSP:** `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src ipc: http://ipc.localhost`. There is no remote content and no `dangerousRemoteDomainIpcAccess`.
- Tauri capabilities allow only our own commands and the plugins we list in `capabilities/default.json`: window, tray, global-shortcut, single-instance, autostart and dialog (for import/export file pickers). No `fs` or `shell` plugin goes to JS.
- The password entry field is cleared in JS right after `unlock` returns. The Rust side wraps it in `Zeroizing<String>`.

## 3. Window, tray and Pocket
- **Two windows:**
  - `main` is the full window: sidebar Logins · Codes · Trash, then the list, then the detail and editor. It also has Generator, Import/Export, Change Master Password, Recovery Kit and Settings.
  - `pocket` is a frameless 360×560 flyout shown at the tray icon (`tauri-plugin-positioner`, `TrayBottomCenter` on Windows, `TrayCenter` on Linux). It hides when it loses focus. Each window is the same bundle with a different route (`#/pocket`, `#/main`).
- **Tray:** Tauri's tray icon. On Linux it is a StatusNotifierItem through libayatana-appindicator. Left click toggles the Pocket. The menu has Open Keylet · Lock · Quit.
- **Global shortcut:** Ctrl+Shift+Space toggles the Pocket. It can be changed in Settings.
- **Single instance:** a second launch focuses the running app (`tauri-plugin-single-instance`). Open at login uses `tauri-plugin-autostart`, and it is off by default.
- **Material:** `window-vibrancy`, with Mica on Windows 11 and Acrylic on Windows 10. If that fails, and always on Linux, the window is opaque `--surface`. `prefers-reduced-transparency` forces opaque.
- **Keyboard:** the Pocket follows PLAN §7.3 with Ctrl in place of ⌘. Search is focused on open. ↑↓ move, ⏎ copies the password, Shift+⏎ the username, Alt+⏎ the code.

## 4. Extension channel on Windows and Linux (extends ADR 0006)
- ADR 0006 §2–§3 (pairing, session crypto, messages, ops) is unchanged. Only the transport changes.
- **Bridge in Rust:** the new crate `core/keylet-ext-host` is a port of `ExtensionBridgeCore.swift`, `ExtensionStore.swift` and `ExtensionSocketServer.swift`. It has the same ops, the same JSON, and the same `ev` pushes. The app adapts the vault behind a `BridgeVault` trait, so the crate is tested without Tauri.
- **Local socket** (crate `interprocess`):
  - **Linux:** `$XDG_RUNTIME_DIR/keylet/kx.sock`. The directory is 0700 and the socket 0600. The server checks `SO_PEERCRED` uid == own uid. If `XDG_RUNTIME_DIR` is unset it falls back to `~/.local/state/keylet/kx.sock`.
  - **Windows:** a named pipe `\\.\pipe\keylet-kx-<user SID>`. It has a DACL that grants only the current user SID, plus `PIPE_REJECT_REMOTE_CLIENTS` and `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, so another process can't squat the name.
  - The channel is end-to-end encrypted (ADR 0006 §3), so these checks are defence in depth.
- **Host `keylet-nm`:** a Rust port of `apple/KeyletNM/main.swift` in `core/keylet-nm`. It uses the same framing, limits, host-only messages (`ping`, `launch`, `noapp`, `closed`) and `argv[1]` origin check.
  - **Windows:** Chrome passes the origin as `argv[1]` and may add `--parent-window=`. The host ignores extra arguments.
  - **Launch:** the host starts the app binary next to itself (`keylet.exe` / `keylet`), detached.
- **Manifests** (`app.keylet.nm.json`, `allowed_origins` = the fixed extension ID) are written by the app at start and from Settings › Browser:
  - **Linux:** one file per browser that exists, under `~/.config/{google-chrome,chromium,microsoft-edge,BraveSoftware/Brave-Browser,vivaldi}/NativeMessagingHosts/`.
  - **Windows:** the manifest goes in `%LOCALAPPDATA%\Keylet\app.keylet.nm.json`. Each browser gets an `HKCU\Software\<browser>\NativeMessagingHosts\app.keylet.nm` default value pointing at it. The browser keys are `Google\Chrome`, `Microsoft\Edge`, `Chromium` and `BraveSoftware\Brave-Browser`.
  - **Flatpak:** a browser outside the sandbox can't start a host inside it. The Flatpak build says so in Settings › Browser and points to the AppImage or .deb. This is a known limit.

## 5. Quick unlock
- It stores the LUK, as in ADR 0005 §1, and never the password.
- **Blobs:** `<vault dir>/.keylet-quick-<method>-<vault_id>.bin`, 0600 (Windows: inherits the per-user `%APPDATA%` ACL). The format is the ADR 0005 layout with method names `hello` and `session`.
- A password change or a `WrongPassword` deletes every wrap, as in ADR 0005.
- **Windows Hello** (`hello`):
  - Setup: `KeyCredentialManager::RequestCreateAsync("Keylet-<vault_id>", ReplaceExisting)` makes a TPM-backed RSA-2048 key behind Hello's PIN, face or fingerprint. A random 32-byte `chal` is stored in the blob.
  - Unlock: `KeyCredentialManager::OpenAsync` → `RequestSignAsync(chal)`. RSASSA-PKCS1-v1_5 is deterministic, so the signature `sig` is the same every time.
  - `k = HKDF-SHA256(ikm = sig, salt = chal, info = "keylet/v1/win-hello/" ‖ vault_id, 32)`, then `AES-256-GCM(k, nonce12, LUK, aad = "keylet/v1/win-quick" ‖ "hello" ‖ vault_id)`.
  - The whole blob is also wrapped with DPAPI (`CryptProtectData`, user scope), so it is tied to this Windows account.
  - `KeyCredentialManager::IsSupportedAsync()` false → the option is hidden.
  - The Hello prompt is parented to our window: `IUserConsentVerifierInterop` / `IKeyCredentialManagerInterop::RequestSignAsync` with the HWND, so it does not open behind the app.
- **Windows "Unlock when I sign in to Windows"** (`session`): the LUK is wrapped with DPAPI only (user scope, plus `CRYPTPROTECT_UI_FORBIDDEN`). This is the same trust as the Mac's `macLogin` method: anyone signed in as this user can unlock. It is off by default, and Settings says what it means.
- **Linux "Unlock with my login keyring"** (`session`):
  - The LUK is stored as a Secret Service item through `oo7`. On Flatpak, `oo7` uses the Secret portal. The item has the attributes `{app: "app.keylet.Keylet", vault: <vault_id>, kind: "luk"}` and the label "Keylet quick unlock".
  - The login keyring is unlocked by the user's login password, so the trust is the same as Windows `session`. There is no blob file for this method.
- **Linux polkit gate (optional):**
  - If the action `app.keylet.Keylet.unlock` is installed (the .deb ships `/usr/share/polkit-1/actions/app.keylet.Keylet.policy` with `auth_self`), the "Require my system password or fingerprint" option appears.
  - Before it reads the keyring item, the app runs `pkcheck --action-id app.keylet.Keylet.unlock --process <pid> --allow-user-interaction`.
  - AppImage and Flatpak can't install the policy, so they don't show the option.
- **No app PIN on Windows or Linux:** Windows Hello already gives a TPM-backed PIN. On Linux a PIN would have no hardware key behind it, so a copied disk could be brute-forced offline.
- **Re-auth:** a quick unlock never opens the recent-auth window. Change Password, Recovery Kit, Export, device removal and turning methods on all ask for the master password, as in ADR 0005.

## 5a. Device keys (ADR 0003 §1)
- The 96-byte device-key secret goes in the platform's secure store, as the Mac keeps it in the keychain. It is never stored in a plain file.
- **Windows:** `<vault dir>/.keylet-device-keys-<vault_id>.bin` holds `0x01 ‖ u16be len ‖ DPAPI(keys)`. It uses user scope with `CRYPTPROTECT_UI_FORBIDDEN`, the same as the `session` blob.
- **Linux:** a Secret Service item with the attributes `{app: "app.keylet.Keylet", vault: <vault_id>, kind: "device-keys"}`.
  - If no Secret Service answers (for example a bare window manager), the keys fall back to a 0600 file at the same path as on Windows, holding the raw keys.
  - Settings › Vault then warns: "Your system has no keyring; device keys are stored in a private file."
- The code is `keylet-platform::devkeys` (`load`, `save`, `delete` by vault id).

## 6. Lock, clipboard, memory
- **Lock:**
  - Auto-lock after the idle timeout (Settings, default 15 min).
  - Lock on screen lock and sleep. Windows uses `WTSRegisterSessionNotification` (`WTS_SESSION_LOCK`) and `WM_POWERBROADCAST` (`PBT_APMSUSPEND`) on a hidden message window. Linux uses logind D-Bus (`zbus`): `org.freedesktop.login1.Session.Lock` and `Manager.PrepareForSleep(true)`.
  - Lock drops the `KeyletVault` state, closes extension sessions (`ev: locked`), and clears both webviews' state.
- **Clipboard** (crate `arboard` with `exclude_from_history()`):
  - Windows sets `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`, so the copy stays out of Win+V history and cloud sync.
  - Linux sets `x-kde-passwordManagerHint: secret` (Klipper and others skip it).
  - Auto-clear after 90 s (setting) only if the clipboard still holds our value. It compares SHA-256 hashes and keeps no copy of the value.
- **Memory:** `big_alloc` stays `cfg(unix)`, so Linux gets the Argon2 unmap fix. Windows' heap returns large blocks with `VirtualFree` by itself (≥ 512 KiB allocations are direct `VirtualAlloc`), so it needs no allocator.

## 7. Windows 11 passkey plugin
- Since the Windows 11 November 2025 update, a third-party passkey manager can register as a plugin authenticator (`webauthn.dll`: `WebAuthNPluginAddAuthenticator`, `WebAuthNPluginAuthenticatorAddCredentials`, and the COM interface `IPluginAuthenticator` with `MakeCredential`, `GetAssertion`, `CancelOperation` and `GetLockStatus`). Windows then shows Keylet in its own passkey dialog, for every browser and app.
- **Package identity is required.** The NSIS installer registers a **sparse MSIX package** (`AppxManifest.xml` with `com:Extension`/`com3:Extension` for the COM server class `KeyletPasskeyPlugin`) next to the unpackaged app. This uses `PackageManager.AddPackageByUriAsync` with `ExternalLocation`, which needs a signed package. Until there is a code-signing certificate, the plugin is built and can be registered with a self-signed test certificate in developer mode only.
- **Requests** are CTAP2 CBOR `authenticatorMakeCredential` / `authenticatorGetAssertion`. They are parsed with `keylet-cbor` and answered with `KeyletVault::passkey_register` / `passkey_assert` (the same software authenticator the extension uses).
  - The plugin process is the app itself, started with `--plugin-activate` by COM.
  - If the vault is locked, it shows the Pocket unlock (Windows Hello first) and then answers.
  - After every add or delete, the plugin pushes credential metadata (rp id, user name, credential id, never keys) with `WebAuthNPluginAuthenticatorAddCredentials` / `RemoveCredentials`, so Windows can list them.
- **Bindings:** the plugin API is new and may be missing from the `windows` crate. If so, `keylet-platform::win_passkey::sys` declares the few functions and the COM interface by hand from `webauthnplugin.h` (Windows SDK 10.0.26100+), behind `cfg(windows)`.

## 8. Packaging
- **Windows:** Tauri NSIS installer (`keylet-setup.exe`, per-user install, no admin). It includes `keylet-nm.exe` and the sparse package. WebView2 uses the evergreen bootstrapper.
- **Linux:** Tauri AppImage and .deb. The .deb adds the polkit policy and depends on `libayatana-appindicator3-1` and `libwebkit2gtk-4.1-0`. The Flatpak manifest `web/desktop/flatpak/app.keylet.Keylet.yml` uses the GNOME 49 runtime, with `--talk-name=org.freedesktop.secrets`, `--talk-name=org.kde.StatusNotifierWatcher`, `--system-talk-name=org.freedesktop.login1` and `--share=network` (for sync).
- **Builds** run on each OS, or in a Linux container. There is no cross-compiled release. A GitHub Actions workflow `.github/workflows/desktop.yml` builds on `windows-latest` and `ubuntu-24.04`. It is added but never run, because there is no remote.
- **Budgets** (PLAN §8): installer < 15 MB, idle < 60 MB RSS. They are measured in the testing round.

## 9. Not in this ADR
- Sync and pairing with phones on desktop follow the Mac app's `VaultService` + `HTTPTransport` design, ported to `reqwest`. Bluetooth pairing (`keylet-ble-desktop`, btleplug) is still a stub. Desktop pairing uses the 6-word code over the local network only (PLAN §6.1 step 6) until 3.2 lands.
