# Keylet desktop (Windows and Linux)

The Tauri 2 shell: a tray icon with Pocket, the main window, the vault commands over `KeyletVault`, the browser extension bridge, quick unlock, clipboard handling, session lock and (on Windows 11) the passkey plugin. See `docs/adr/0007-windows-linux-desktop.md` and `PLAN.md`.

## Layout
- `src/`: Svelte UI. `build.mjs` bundles it into `dist/`.
- `src-tauri/`: the Rust app (binary `keylet`) and `tauri.conf.json`.
- `packaging/windows/`: sparse package manifest, NSIS hooks (`installer-hooks.nsh`).
- `packaging/linux/`: polkit policy, `.desktop` file and template, AppStream metainfo.
- `flatpak/app.keylet.Keylet.yml`: Flatpak manifest.
- `scripts/stage-sidecar.mjs`: builds `keylet-nm` and stages it as the Tauri sidecar.

## The keylet-nm sidecar
`keylet-nm` (the native messaging host) is bundled with `bundle.externalBin = ["binaries/keylet-nm"]`. Tauri installs it **next to `keylet`** without the target triple (`keylet-nm.exe` or `keylet-nm`), which is exactly where `state.rs::install_manifests` looks. Run the stage script before `cargo tauri build`, which fails without the staged files:

```sh
node scripts/stage-sidecar.mjs            # host target, release
node scripts/stage-sidecar.mjs --target x86_64-pc-windows-msvc
```

## Tests
```sh
cd src-tauri && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
```
These need no frontend and no staged helpers: a debug build leaves out what isn't there and says so in a warning (`build.rs`).

## Build

All builds write into `core/target` (see `src-tauri/.cargo/config.toml`). Bundles land in `core/target/release/bundle/`. Install the CLI once: `cargo install tauri-cli --version "^2" --locked`.

### Windows 11
Needs Rust (MSVC), Node 22, pnpm, and the WebView2 runtime (the installer downloads it if missing).
```powershell
cd web; pnpm install --frozen-lockfile
cd desktop; pnpm run build
node scripts/stage-sidecar.mjs
cd src-tauri; cargo tauri build          # NSIS: bundle\nsis\Keylet_*_x64-setup.exe, per-user, no admin
```
Passkey plugin (needs a signed sparse package; see `packaging/windows/README.md` for the self-signed developer-mode flow). To bundle a signed package into the installer, place it at `packaging/windows/out/keylet-sparse.msix` and build with the overlay config. The installer hook registers it on install and removes it on uninstall; without the file the step is skipped silently.
```powershell
cargo tauri build --config tauri.sparse.conf.json
```

### Ubuntu 24.04 / Debian
```sh
sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev libxdo-dev patchelf libdbus-1-dev pkg-config
cd web && pnpm install --frozen-lockfile && cd desktop
pnpm run build
node scripts/stage-sidecar.mjs
cd src-tauri && cargo tauri build        # bundle/deb/*.deb and bundle/appimage/*.AppImage
```
The `.deb` depends on `libayatana-appindicator3-1` and `libwebkit2gtk-4.1-0`, and installs `/usr/share/polkit-1/actions/app.keylet.Keylet.policy` (action `app.keylet.Keylet.unlock`, `auth_self`). The AppImage cannot install the policy, so it does not offer the "Require my system password" option.

### Flatpak
```sh
flatpak install flathub org.gnome.Platform//49 org.gnome.Sdk//49 org.freedesktop.Sdk.Extension.rust-stable//25.08 org.freedesktop.Sdk.Extension.node22//25.08
flatpak-builder --user --install --force-clean build-dir flatpak/app.keylet.Keylet.yml
```
The manifest builds with network access for now. TODO: offline cargo and node sources. A browser outside the sandbox cannot start the native host inside it, so the Flatpak build cannot pair the extension; Settings says so and points to the `.deb` or AppImage.

### CI
`.github/workflows/desktop.yml` runs the tests above and the same build steps on `windows-latest` and `ubuntu-24.04`, and uploads the installers.

## Automated UI tests (Windows)
`test/e2e` drives the real debug build through WebView2's DevTools port (Playwright `connectOverCDP`, no browser download). It uses a throwaway vault under `%TEMP%\keylet-e2e` and saves screenshots there. It covers onboarding and the Recovery Kit, unlock, add/edit/search, copying (clipboard history exclusion included), favorites, Codes, Trash, the generator, Settings, Devices, the Recovery Kit and password change, "Windows sign-in" quick unlock, export/import (duplicates skipped), Pocket through the global shortcut, recovery, the dark theme, and the Windows title bar the app draws (drag, double-click to maximize, minimize/maximize/close, close to tray).
```powershell
cd web/desktop; pnpm run build; cd src-tauri; cargo build    # the debug build embeds dist/
cd ../test/e2e; npm install; npm test                       # 70 checks, ~4 min; takes focus and moves the mouse (title-bar probe)
node t6-wave2.mjs                                        # 50 checks for round 8 wave 2: codes copy, generator, list rows, blur, site icons and the encrypted cache, Pocket icons (needs the internet for the icons)
node t5-round8.mjs                                       # 34 checks for round 8: sidebar, resize snap, Esc, generator, settings, layout shift, close to tray, Pocket on both screens (moves the pointer, sends the shortcut)
node r8-pocket-shot.mjs                                  # Pocket on the real taskbar, light and dark, into test/screens-round8/
npm run test:browser                                     # 17 checks: the extension in Playwright Chromium, real native messaging (build web/extension first)
```
Round 8 checks use their own vault (`%TEMP%keylet-e2eault-r8`, `r8lib.mjs`) and need the taskbar tray to be on the primary screen. Not covered: native file dialogs (export/import call the commands directly), the tray menu, a real Windows Hello prompt, Win+L, extension pairing, and the passkey plugin.

## Before you test
- Verify every `// UNVERIFIED:` in `core/keylet-platform/src/win_passkey/` against `webauthnplugin.h` (Windows SDK 10.0.26100 or later): function names, struct layouts, the `IPluginAuthenticator` vtable order, and the GUIDs. Also check the `com3` extension markup marked UNVERIFIED in `packaging/windows/AppxManifest.xml`. Search with `grep -rn "UNVERIFIED" core/keylet-platform/src/win_passkey web/desktop/packaging`.
- Use a throwaway vault and a test browser profile. Do not use your real vault.

## First-run checklist: Windows 11 (build 26100+)
Installers
- [ ] NSIS installer runs without an admin prompt, installs per user, and the WebView2 bootstrapper runs if the runtime is missing. Installer is under 15 MB.
- [ ] `keylet.exe` and `keylet-nm.exe` sit in the same folder. Start menu entry works.
- [ ] Uninstall removes the app and the sparse package (`Get-AppxPackage app.keylet.Keylet` is empty). With no `.msix` bundled, install and uninstall still succeed.

Tray, Pocket, window (Steps 3)
- [ ] First start shows the tray icon and no window flash. Left click opens Pocket; Esc or focus loss closes it. Right click shows the menu.
- [ ] Open the main window from the tray; closing it keeps the app in the tray. Start a second copy: it focuses the first.
- [ ] Create a vault, add, edit and delete an item, search, generate a password, and see TOTP codes tick.
- [ ] Idle memory under 60 MB RSS with the window closed.

Extension pairing (Step 3, ADR 0006)
- [ ] Install the extension in Chrome and in Edge. Settings > Autofill & browsers lists both as installed. `reg query HKCU\Software\Google\Chrome\NativeMessagingHosts\app.keylet.nm` and the Edge key point at `%LOCALAPPDATA%\Keylet\app.keylet.nm.json`.
- [ ] Pair: the SAS words match in the browser and the app, and Cancel works. Fill, copy, TOTP, save a new login, and passkey create and sign in from the extension.
- [ ] With the app closed, the extension launches it through `keylet-nm`. A locked vault shows Pocket unlock.
- [ ] Round 8 #34: block a website in Settings > Autofill & browsers. In the paired browser the key icon, the list and the save offers stop on that site and its subdomains; allow it again and they come back. With "Open the list on focus" off, a click on a login field shows only the key icon.
- [ ] Check the pipe: `\\.\pipe\keylet-kx-<SID>` exists, and a second Windows user cannot open it.

Add a device (ADR 0003 §9)
- [ ] Devices > Add a device shows six words and a QR. The QR changes about once a minute; the words stay.
- [ ] Scan the QR with Keylet on an iPhone on the same network: both screens show the same four pictures, and the vault arrives after both master passwords. The QR goes away as soon as the iPhone connects. (Needs roadmap 1.5 first: today an iPhone may not find a Windows or Linux PC.)
- [ ] Cancel, and lock during pairing: the QR and the words go away.

Quick unlock (Step 4)
- [ ] Windows Hello: enable, lock, unlock with PIN, face or fingerprint. The prompt opens in front of the app, not behind it.
- [ ] "Unlock when I sign in to Windows" (DPAPI): off by default, wording explains the trust, works once enabled.
- [ ] Change the master password: both quick unlock methods are cleared. A wrong password does the same.
- [ ] Change Password, Recovery Kit, Export and turning methods on still ask for the master password.
- [ ] Round 8 #34: turn on Settings > Security > Password after restart, then restart Windows (a sign-out is not a restart). The unlock screen says the PC restarted and offers only the password; after typing it once, Windows Hello and Windows sign-in are offered again. (`test/e2e/t7-wave3.mjs` fakes the boot time; only a real restart proves the boot time Windows reports.)
- [ ] Round 8 #19: Settings with Narrator: each switch reads its visible name and state, the segmented choices read as radio groups, the drawers say expanded or collapsed. On a Windows 11 PC with Mica, the Settings sheet and the bulk bar look right in light and dark.

Clipboard and lock (Steps 5 and 6)
- [ ] Copy a password: it is not in Win+V clipboard history and not synced to other devices, and it clears after the timeout.
- [ ] Lock the screen (Win+L): the vault locks. Sleep and wake: locked. Idle timeout: locked.

Passkey plugin (Step 7)
- [ ] Turn on the Windows passkey option. Keylet appears under Settings > Accounts > Passkeys > Advanced options and can be enabled.
- [ ] On a test site (for example webauthn.io) create a passkey in Edge and Chrome: the Windows dialog offers Keylet; with the vault locked, Pocket unlock appears first. Sign in with it. Cancel works.
- [ ] Credential list in Windows shows rp id and user name; deleting in Keylet removes it.

Sync
- [ ] Set up sync against a test server, change an item on another device, and see it arrive. Offline edits merge when back online.

## First-run checklist: Linux (Ubuntu 24.04 GNOME, plus KDE if possible)
Installers
- [ ] `sudo apt install ./keylet_*.deb` pulls the two dependencies. `/usr/share/polkit-1/actions/app.keylet.Keylet.policy` exists and `pkaction --action-id app.keylet.Keylet.unlock` lists it. Launcher entry and icon appear. `sudo apt remove keylet` cleans up.
- [ ] The AppImage runs (`chmod +x`), and does not show the polkit option.
- [ ] Flatpak (if built): starts, shows the tray (needs the AppIndicator extension on GNOME), and says the extension cannot pair.

Tray, Pocket, window
- [ ] Tray icon appears (GNOME needs the AppIndicator extension). Pocket opens from the tray and closes on focus loss. Window opens and closing hides to tray. Second launch focuses the first.
- [ ] Same vault operations as on Windows. Check Wayland and X11.

Extension pairing
- [ ] Chrome and Chromium (and Edge, Brave, Vivaldi if present): `~/.config/<browser>/NativeMessagingHosts/app.keylet.nm.json` exists and points at `keylet-nm`. Pair, fill, copy, TOTP, save, passkeys. The extension launches the app when closed.
- [ ] Socket `$XDG_RUNTIME_DIR/keylet/kx.sock` is 0600 in a 0700 directory. Unset `XDG_RUNTIME_DIR` and confirm the `~/.local/state/keylet/` fallback.

Quick unlock
- [ ] "Unlock with my login keyring" works with GNOME Keyring and KWallet; the item label is "Keylet quick unlock" (check in Seahorse).
- [ ] With the `.deb`: "Require my system password or fingerprint" appears, `pkcheck` prompts, and cancel keeps the vault locked. Not shown in AppImage or Flatpak.
- [ ] Password change or wrong password clears the wraps.

Clipboard and lock
- [ ] Copy a password: it clears after the timeout, and a clipboard manager (for example the GNOME or KDE history) does not keep it, where the platform supports the hint.
- [ ] Lock the screen: the vault locks (logind signal). Suspend and resume: locked.

Sync
- [ ] Same as Windows.

Passkey plugin: Windows only; not applicable on Linux.

## Test build for others

`pnpm exec tauri build --bundles nsis` (after copying a release `keylet-nm.exe` to `src-tauri/binaries/keylet-nm-x86_64-pc-windows-msvc.exe`), `pnpm run build` in `web/extension`, then `packaging/windows/package-test.ps1` writes `release/keylet-<version>-windows/` (installer, extension zip, `TESTERS.txt`, checksums). The installer is unsigned. `test/e2e/rel-smoke.mjs` checks an installed release build.
