# Windows + Linux desktop working plan (branch `phase-3`)

**Goal:** PLAN Phase 7 (7.1 + 7.2 + 7.3). Build one Tauri 2 Keylet app for Windows and Linux that does everything the Mac app does that makes sense on a PC: vault, Pocket tray flyout, full window, extension channel, quick unlock, the Windows passkey plugin, and packages.

**Spec:** `docs/adr/0007-windows-linux-desktop.md` (every step follows it exactly), ADR 0006 for the extension protocol, DESIGN.md and `web/ui/src/tokens.css` for the look.

**Testing is deferred** (owner's call, 2026-11-28). Nothing is run on Windows or Linux in this round. Every step's done-check is a compile check on the Mac and the unit tests that run here:
- the Rust crates with `cargo test`,
- Windows/Linux-only code with `cargo check --target x86_64-pc-windows-msvc` / `x86_64-unknown-linux-gnu` on `keylet-platform`,
- the Tauri crate with `cargo check` on macOS,
- the UI with `pnpm run typecheck && pnpm run build`.

The runtime round happens later on the owner's PC (T3 linked environment `DESKTOP-9UEH4F5`).

**Acceptance (this round):** all done-checks below pass, and the tree is ready for a first run on Windows and Linux.

**Rules for every step:**
- Rust 2024, toolchain 1.99 (rust-toolchain.toml). Pin new crates exactly (`=x.y.z`), as the workspace does.
- `#![deny(unsafe_code)]` except in the modules that need FFI. Those use `#[allow(unsafe_code)]` with a `// SAFETY:` comment on each block.
- No secrets in logs. Zeroize secrets.
- **Disk is tight (~16 GB free).** Build into `core/target`: from `web/desktop/src-tauri`, `.cargo/config.toml` sets `target-dir = "../../../core/target"`. Never `cargo clean` the whole target.
- Don't touch `apple/`, `android/` or the owner's apps. Commit after each green step (pre-authorised), with the attribution line.

## Steps
- [x] **1 `core/keylet-ext-host` + `core/keylet-nm` (sonnet).** These are Rust ports of the Mac bridge, per ADR 0007 §4.
  - **`keylet-ext-host`:**
    - It ports `apple/KeyletKit/Sources/KeyletKit/Extension/{ExtensionBridgeCore,ExtensionStore,ExtensionSocketServer,ExtensionOrigin}.swift`. It has the same ops (`status matches list item fill copy totp generate save_check save_commit active_site passkey_candidates passkey_get passkey_create`), pairing (`pair1/2/3`, `busy`), `open`/session, and the `ev` pushes (`locked unlocked fill`), byte for byte the same JSON.
    - Vault access goes through `trait BridgeVault`, implemented in step 3. UI hooks go through `trait BridgeUi`: `confirm_pairing(name, sas) -> bool` async, `copy(value)`, `active_site()`.
    - The local socket server uses `interprocess` (Linux path + `SO_PEERCRED`, Windows pipe name + DACL + reject-remote + first-instance), with the u32 BE framing and 64 KiB limit. It uses tokio.
    - Port the cases from `apple/KeyletKit/Tests/*/ExtensionBridgeTests.swift` and `ExtensionSiteTests.swift` to Rust tests with a fake `BridgeVault`.
  - **`keylet-nm`:**
    - A binary that ports `apple/KeyletNM/main.swift`: stdio native framing (LE) ↔ socket (BE), with the limits, `ping`/`launch`/`noapp`/`closed`, and the origin check against `web/extension/extension-id.txt` (embedded with `include_str!`).
    - On Windows it ignores extra args. It launches the sibling `keylet(.exe)` detached.
    - Add a test that pipes `ping` through the built binary with no app running → `{"t":"pong","app":false}`.
  - Add both crates to `core/Cargo.toml` members.
  - Done: `cd core && cargo fmt --all --check && cargo clippy -p keylet-ext-host -p keylet-nm --all-targets -- -D warnings && cargo test -p keylet-ext-host -p keylet-nm`.
- [x] **2 `core/keylet-platform` (sonnet; opus reviews §5 code).** This is ADR 0007 §1 and §5–§6. It has no C deps.
  - **Modules:**
    - `paths`: `vault_dir`, `nm_manifest_dir`, `runtime_socket`.
    - `clipboard`: arboard `exclude_from_history`, plus auto-clear by SHA-256 compare.
    - `session`: a lock-event stream. Windows: WTS + power broadcast on a hidden window. Linux: logind via zbus. Other OS: never fires.
    - `nmhost`: `install(host_path, ext_id) -> Report` for each browser. Linux writes files; Windows writes the manifest + `winreg` HKCU keys. `uninstall()`.
    - `quick`: `trait QuickUnlock { available(), enable(vault_id, luk), unlock(vault_id, hwnd) -> Zeroizing<[u8;32]>, disable() }`. Implementations: `WinHello` (`windows` crate: `Security.Credentials` KeyCredentialManager, HKDF + AES-GCM, DPAPI outer wrap, HWND interop), `WinSession` (DPAPI), `LinuxKeyring` (`oo7`), and an optional polkit gate via `pkcheck`. Blob format per ADR 0005/0007.
  - Unit tests for the parts that run on any OS: blob encode/decode round-trip, HKDF/AAD labels (add the vectors to `core/vectors/hkdf-labels.json` if that file lists labels), clipboard hash compare, and manifest JSON content.
  - Done:
    - `cd core && cargo clippy -p keylet-platform --all-targets -- -D warnings && cargo test -p keylet-platform`
    - `rustup target add x86_64-pc-windows-msvc x86_64-unknown-linux-gnu` once
    - `cargo check -p keylet-platform --target x86_64-pc-windows-msvc && cargo check -p keylet-platform --target x86_64-unknown-linux-gnu`
- [x] **3 Tauri shell + backend (sonnet).** Needs 1 and 2.
  - `web/desktop/src-tauri`: crate `keylet-desktop`, binary `keylet`, Tauri 2 with the plugins in ADR 0007 §2–§3 (single-instance, autostart, global-shortcut, positioner, dialog) and `window-vibrancy`. Its own Cargo workspace with path deps on core crates and `.cargo/config.toml` target-dir.
  - **`tauri.conf.json`:** identifier `app.keylet.Keylet`, productName Keylet, the two windows `main` and `pocket` (hidden, frameless, skipTaskbar, 360×560), the CSP from §2, and bundle targets `nsis`, `appimage`, `deb`.
  - **`capabilities/default.json`:** least privilege.
  - **`AppState`:** `Mutex` around the vault handle, settings (JSON in the config dir), idle timer, ext-host server, clipboard clearer, and session-lock listener → `lock()`.
  - **Commands** (all return DTOs from `dto.rs`, errors as `{code, message}`):
    - vault: `vault_status create_vault unlock unlock_quick lock recover change_password recovery_kit verify_password`
    - items: `list search get_item add_item update_item trash restore delete_forever empty_trash`
    - `copy_field reveal_field totp_codes generate_password generate_passphrase estimate_strength`
    - `import_begin import_commit export`
    - `quick_methods quick_enable quick_disable`
    - `ext_list ext_remove nm_install_status nm_install`
    - `settings_get settings_set`
  - The extension pairing confirm shows the `main` window with a dialog. It is an event to the UI plus a command reply.
  - **Tray:** the icon (from `web/extension/icons` or `design/`), toggle Pocket, and a menu. The global shortcut toggles the Pocket. Blur hides the Pocket.
  - DEBUG-only `--vault-path`.
  - Done: `cd web/desktop/src-tauri && cargo clippy --all-targets -- -D warnings && cargo test` on macOS (Tauri builds there). Windows-only `cfg` paths in this crate stay thin and call `keylet-platform`.
- [x] **4 UI: shell, onboarding, unlock, Pocket (sonnet + `design-taste-frontend` for look only).**
  - `web/desktop/package.json` (`@keylet/desktop`), `build.mjs` (esbuild + esbuild-svelte, same versions as `web/extension`), `index.html`, and `src/` with a hash router (`#/pocket`, `#/main`).
  - `src/api.ts` is a typed wrapper over `@tauri-apps/api` `invoke`/`listen` matching step 3's commands.
  - Screens:
    - Onboarding (create vault + Recovery Kit; or "I have Keylet on another device", which is step 6's join).
    - Unlock (password, plus Windows Hello / keyring button when enabled).
    - The Pocket: search-first, rows like `web/extension/src/popup.svelte` (copy its visual patterns, not its chrome APIs), keyboard per ADR 0007 §3, a codes strip, and a generator sheet.
  - Use `web/ui/src/tokens.css`, light/dark via `prefers-color-scheme`, and the reduced-transparency fallback. Meet WCAG 2.2 AA: labels on icon buttons, focus rings, full keyboard.
  - Done: `cd web && pnpm install && cd desktop && pnpm run typecheck && pnpm run build` (svelte-check, 0 errors/warnings).
- [x] **5 UI: full window (sonnet).** Needs 4.
  - Sidebar Logins · Codes · Trash; list + detail + editor (title, username, password with generator + strength, URLs, TOTP, notes, passkeys read-only).
  - Codes view with countdown rings, Trash with restore/delete forever/empty.
  - Settings tabs: Unlock (quick methods, auto-lock, lock on sleep/screen lock), Browser (paired extensions, manifest status + "Install for browsers"), General (open at login, shortcut, clipboard clear), Vault (change master password, Recovery Kit, import, export).
  - Ctrl shortcuts mirroring the Mac menu commands (HANDOFF: View/Item/Vault) with Ctrl for ⌘.
  - Done: same as step 4, plus `pnpm -C ../extension run typecheck` still passes (no shared-file breakage).
- [x] **6 Sync + devices (sonnet; opus reviews).**
  - Port the Mac sync driver (`apple/KeyletKit/Sources/KeyletKit/{VaultService,HTTPTransport,Devices,DeviceKeyStore,SyncSettings}.swift`) to `src-tauri/src/sync.rs` using `reqwest` (rustls, no native-tls) over `KeyletVault`'s join/sponsor/begin_sync/`SyncSession`.
  - Event-driven: after an edit, on unlock, and on a 5-minute timer only while unlocked.
  - Add a Devices view in the window (list, remove with re-auth, add a device / join with the 6-word code).
  - Done: `cargo clippy --all-targets -- -D warnings && cargo test` in src-tauri, with a sync unit test against a fake transport. Plus the UI checks.
- [x] **7 Windows passkey plugin (sonnet; opus reviews).** This is ADR 0007 §7.
  - `keylet-platform::win_passkey`: hand-declared `webauthnplugin.h` bindings if the `windows` crate lacks them, and the COM class factory + `IPluginAuthenticator`.
  - CTAP2 MakeCredential/GetAssertion CBOR → `keylet-cbor` → a callback trait implemented in src-tauri with `passkey_register`/`passkey_assert`.
  - Credential metadata sync with Add/RemoveCredentials.
  - `--plugin-activate` startup path.
  - The sparse package `AppxManifest.xml` + register/unregister code.
  - Done: `cargo check -p keylet-platform --target x86_64-pc-windows-msvc` and CBOR round-trip unit tests (they run on the Mac).
- [x] **8 Packaging (sonnet).**
  - NSIS per-user config that bundles `keylet-nm.exe` as a resource and registers the sparse package when signed.
  - Linux AppImage + deb with deps and `app.keylet.Keylet.policy`, a `.desktop` file and icons.
  - `web/desktop/flatpak/app.keylet.Keylet.yml` per ADR 0007 §8.
  - `.github/workflows/desktop.yml` (windows-latest + ubuntu-24.04: pnpm build, `cargo tauri build`, upload artifacts).
  - `web/desktop/README.md` with build steps per OS and the first-run checklist for the testing round.
  - Done: `tauri.conf.json` validates (`pnpm tauri info` or a schema check), the YAML lints (`python3 -c 'import yaml…'`), and the README lists the Windows + Linux first-run checks.
- [x] **9 Verify (checker).** Run every done-check above from a clean shell, read the diff against ADR 0007 (secrets never reach JS, CSP, capabilities, pipe DACL, `SO_PEERCRED`, quick-unlock labels) and report.

## Decisions
- One Tauri app for both systems. The platform code sits in a C-free crate, so both targets type-check from the Mac.
- The extension bridge is ported to Rust (`keylet-ext-host`), not shared with Swift. The Mac keeps its Swift bridge, and both implement ADR 0006.
- No PIN on Windows or Linux (Hello already gives one; Linux has no hardware key). ADR 0007 §5.
- The Windows plugin needs package identity. It works with a self-signed certificate in developer mode until there is a real certificate.

## Risks
- The Windows plugin API is new, and there may be no Rust bindings. It can't be run here.
- The Linux tray differs by desktop (GNOME needs the AppIndicator extension).
- Flatpak can't host native messaging for outside browsers.
- Disk space.
