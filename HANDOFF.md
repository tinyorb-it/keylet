# HANDOFF — Keylet (formerly Tuck; password manager)

**2026-12-06 — Round 8 waves 1–3 merged on Mac + Win (wave 3 Win running).** Decisions and status: `docs/plans/2026-12-round8.md` §3. ADRs 0008 (approved w/ changes), 0009 (v1 accepted), 0010 (accepted; B built), 0011 (accepted; core in progress), 0012 (being designed).

**2026-12-05 — Round 8 started** (`docs/plans/2026-12-round8.md`, 42 owner items in 5 waves). Rename Tuck→Keylet everywhere (`b6f0360`; old vaults don't open). Wave 1 merged: extension save/username/RTL fixes, Mac P0 polish, Windows shell fixes; see the plan's §3 Status for what needs a human. ADR 0008 (lock all / wipe) and 0009 (agent bridge) proposed.

**Status (2026-11-21, later):** work continues on `phase-3` (includes the `android` branch through round 5a). This session: `8600960` Mac menu commands (2.3a) + Swift shared-vector checks (1.1), `db5630d` Codes section + Password Generator in the Mac window (2.3b), `573685f` cargo-fuzz for `keylet-import` (1 h, no crashes → **1.5 done**). PLAN 1.3, 1.6, 3.1 ticked (Done checks already met). `main` = `17c8a5c` (not moved this session); `milestone-a` = `ff4bef2`. No remote; never push. Commits on `phase-3` are pre-authorized at each green round. No Apple developer account yet. The owner declined a real Bitwarden-exported test file (Node fixtures suffice).

**2026-11-28 (Phase 7: Windows + Linux, code only, never run):** `9f7350a..b7d1477`.
- **Layout:** one Tauri 2 app in `web/desktop` (spec `docs/adr/0007-windows-linux-desktop.md`, steps `web/desktop/PLAN.md`, all ticked).
  - Rust: `src-tauri/` (bin `keylet`, own workspace, builds into `core/target`).
  - Svelte UI: `src/`, with its contract in `API.md` and `api.ts`.
  - New core crates: `keylet-ext-host` (Rust port of the Swift extension bridge), `keylet-nm` (Rust native-messaging host) and `keylet-platform` (C-free). `keylet-platform` holds Windows Hello/DPAPI/Secret Service quick unlock, device keys, clipboard exclusion, session lock, browser manifests and the Windows 11 passkey plugin.
- **Checks on the Mac (green):**
  - `node web/desktop/scripts/stage-sidecar.mjs` must run first, or `tauri-build` fails.
  - `cd web/desktop && pnpm run typecheck && pnpm run build`.
  - `cd web/desktop/src-tauri && cargo clippy --all-targets -- -D warnings && cargo test` (46 tests).
  - `cd core && cargo test -p keylet-ext-host -p keylet-nm -p keylet-platform` and `cargo check -p keylet-platform --target x86_64-pc-windows-msvc|x86_64-unknown-linux-gnu`.
- **Not done:** nothing ran on Windows or Linux. `src-tauri` and `keylet-ext-host` were never compiled for Windows, because bundled SQLite needs a C toolchain. The next round runs on the owner's PC (T3 linked env `DESKTOP-9UEH4F5`, auto-accept-edits), following the first-run checklist in `web/desktop/README.md`.
- **Riskiest code:** every `// UNVERIFIED:` in `keylet-platform/src/win_passkey/sys.rs`. The plugin API is hand-declared and must be checked against the SDK's `webauthnplugin.h`. Also unverified: the Hello prompt window parenting at unlock, the LAN pairing UDP discovery (port 47831) through firewalls, and the Linux tray on GNOME.
- **Disk:** 7.5 GB free after this round. `core/target` is large; ask before cleaning.

**2026-12-04 (Windows round 5: flat Mac match from the owner's screenshot):** the owner wants the Mac window's layout without Liquid Glass.
- **Sidebar:** an inset rounded panel (opaque fill + hairline). Its toolbar is a capsule (New, Generator, Lock) and a round sidebar toggle (Ctrl+Alt+S hides it; Lock then moves to the right-hand capsule).
- **Sidebar contents:**
  - A pill search field.
  - A compact centred Logins · Codes · Trash segmented control with dividers.
  - 44px rows with an 8px-radius monogram and a rounded selection fill.
- **Detail toolbar:** a "Keylet" title, then capsules for login actions (Edit, favourite, Trash / Restore, Delete) and window actions (Devices, Settings).
- **Detail:**
  - A 56px monogram (radius 16) and a 28px rounded name.
  - One field card (radius 18) with hairline dividers and 34px square tinted copy/reveal buttons.
  - No "Updated" footer, except in the Trash.
- **Tests:** e2e 8 + 32 + 19 + 11.

**2026-12-04 (Windows round 4: title bar blended, full QA pass):**
- **Title bar:** the main window has no system title bar on Windows.
  - `shell.rs` `.decorations(!cfg!(windows))` keeps the resize frame and shadow.
  - The toolbars are the drag area (`dragRegion` in `Caption.svelte`), and `Caption.svelte` draws Windows-style minimize, maximize/restore and close buttons pinned top-right.
  - Onboarding and unlock get a 32px drag strip. Linux keeps the window manager's title bar.
  - A new capability, `capabilities/window-chrome.json`, gives only `main` these permissions: start-dragging, minimize, toggle-maximize, is-maximized, close.
- **Bug found and fixed:** a drag region that starts the move loop on mousedown (Tauri's `data-tauri-drag-region` behaviour) leaves Windows stuck after a double-click maximize and restore. The window could not be dragged again. Our drag now starts only after 4px of movement.
- **Other fixes:**
  - The toolbar star was wrong in Codes. It now comes from the detail's `onitem`.
  - Sheets hang below the toolbar, so they never sit under the caption buttons (checked at 760px).
  - New is disabled while the editor is open.
  - Themed thin scrollbars.
- **QA, all green on Windows 10:**
  - core: fmt, clippy `--workspace -D warnings`, 638 tests in 56 suites.
  - src-tauri: fmt, clippy, 50 tests.
  - desktop and extension typecheck; extension 52 tests.
  - e2e: 8 + 30 + 19 + 11, with `chrome-probe.mjs` + `winstate.ps1` (real mouse input).

**2026-12-04 (Windows round 3: the window redesigned after the Mac's):** e2e 57/57 on Windows 10.
- **Layout:** two panes like `VaultWindowView`'s NavigationSplitView.
  - Sidebar: a title and a toolbar (+, dice), search, a Logins · Codes · Trash segmented control, and the list.
  - Codes are live rows with code, ring and copy, like `CodeListRow`.
  - Detail pane: a toolbar (Edit, favourite, Trash, or Restore/Delete in the Trash) plus window actions (Devices, Settings, Lock), since Windows has no menu bar.
  - The detail itself follows `ItemDetailView`: a 56 px monogram, a rounded display title and the host, one field card, a 12-dot fixed mask, the revealed password with digit/symbol styling, copy buttons on websites and notes.
  - The editor, Settings and Devices open as top-anchored sheets (Esc closes them).
  - Empty states follow `ContentUnavailableView`.
  - Favourite and code icons are ink only (One Tint Rule).
- **Rounded face:** Nunito (OFL), bundled at `web/desktop/src/fonts` and copied to `dist/fonts`. It overrides `--keylet-font-display` in `app.css`, as DESIGN.md asks for desktop web.
- **Fixed:** the clipboard-clear menu was blank (default 90 s wasn't an option; now matches the Mac, and unknown stored values get an option).
- **Removed:** `Codes.svelte`, and the sidebar Settings/Devices sections.

**2026-11-29 (Windows round 2: UI driven on the real app):** `web/desktop/test/e2e`, 56 checks, all pass on Windows 10. Run it with `npm test` there; see the README.
- **Fixed:**
  - The Recovery Kit was never shown after Create vault. `vault-unlocked` swapped the screen; the new `onboarding` store flag keeps it up.
  - The generator had no Esc.
  - The generator, the Recovery Kit and Settings › Recovery Kit copied through `navigator.clipboard`, so the copies landed in Win+V history and cloud clipboard without auto-clear. New `copy_secret` command.
  - Dates: "Updated" and the browser "paired" time multiplied ms by 1000.
  - Pocket footer wrapping.
  - Edits from the extension didn't refresh an open window. New `items-changed` event.
- **Added:**
  - Favorites: DTO `favorite`, a star in detail and rows, Ctrl+D.
  - A printable Recovery Kit: `KitPrint`, `window.print`, which includes Print to PDF.
  - Core import skips exact duplicate logins (`ImportOutcome/ImportResult.duplicates_skipped`; the Swift UI only reads the result). Re-importing a file adds nothing.
- **Still manual:** tray menu, a real Hello prompt (Hello isn't set up on this PC), Win+L/sleep lock, native file dialogs, extension pairing in Chrome/Edge, the installer, the Windows 11 passkey plugin, Linux.

**2026-11-28 (Windows round 1, on the owner's PC `DESKTOP-9UEH4F5`):** `f64412e`, `5517e99`. The PC runs **Windows 10 Pro 19045**, not Windows 11, so the passkey plugin can't run here. It has Build Tools 2026 and SDK 10.0.26100.
- **Builds and passes on Windows:** `src-tauri` cargo build, test (50) and clippy `-D warnings`; keylet-platform (30), keylet-ext-host (52), keylet-nm, keylet-vault passkeys; UI typecheck and build. The app starts, renders onboarding, and creates `\\.\pipe\keylet-kx-<SID>` with a current-user-only DACL.
- **Passkey bindings checked against `webauthnplugin.h` + `pluginauthenticator.idl`.** Fixed three things:
  - The CLSID field is a pointer.
  - `OPERATION_REQUEST.requestType` was missing.
  - The plugin functions now load at run time with `GetProcAddress`, because `webauthn.lib` doesn't export them.
  - Also: `pbUserId` is required, so the new core `passkey_directory` supplies it.
  - Still unverified: the `com3` manifest markup (the docs page is 404 and the SDK has no schema) and the cancel/not-found HRESULTs.
- **Idle memory 370 → 20 MB.** Windows are created on demand; `pending_prompts` replays prompts to a late-loading window. COM registration moved to its own MTA thread; on the UI thread it broke WebView2 (`RPC_E_CHANGED_MODE`).
- **Build env:** set `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` (disk). Run cargo from PowerShell (Git Bash's `link.exe` shadows MSVC's). pnpm uses `--store-dir %LOCALAPPDATA%\pnpm\store-b` (or `npm_config_store_dir`), because the default store has an NTFS-corrupt folder.
- **Owner's PC health:** C: has had 24 NTFS corruption events (event 55) since 11/25. The disks report Healthy. The owner should run `chkdsk C: /scan` as admin. About 2 GB free; `core/target` ~3 GB.
- **Left on the PC:** HKCU `NativeMessagingHostspp.keylet.nm` for Chrome, Edge, Brave and Chromium. It points at `%LOCALAPPDATA%\Keyletpp.keylet.nm.json` → the **debug** `core	arget\debug\keylet-nm.exe`. The app writes it on every start. Keep it for extension tests; remove it (or reinstall from the installer) afterwards.
- **Next on this PC:**
  - Click-through of the checklist: create vault, items, Pocket, Hello (not set up on this PC), DPAPI, clipboard history, Win+L lock, extension pairing in Chrome/Edge. Computer use was not available to the agent.
  - The NSIS installer (`cargo tauri build`, needs `cargo install tauri-cli` and disk).
  - A Linux `cargo check` of src-tauri, after the shell.rs changes.

**2026-11-26:** `0e2b27b` renamed the product to **Keylet** (keylet.app). The rename was user-facing only at first; on 2026-12-05 every internal "Tuck" name (ids, crates, labels, formats) became Keylet too (ADR 0005 §6). **Mac quick unlock (ADR 0005)** adds Touch ID, a PIN, "Unlock when I unlock my Mac" and Open at login, under Settings › Unlock. It uses a Secure Enclave key and no keychain. `QuickUnlockStore` has 8 tests and `QuickUnlockModelTests` covers the model. Never run yet: Mac UI tests and the iOS UI suite (the renamed strings changed their expectations), a real Touch ID prompt, the screen-unlock auto-unlock, and Login Items approval. The owner should try these. The xcodeproj project and scheme are still named Keylet.
- **Machine (07:45):** load 100–280 because **CleanMyMac 5's Menu + HealthMonitor helpers crash-loop** (Swift fatal error, App Group container) and ReportCrash symbolicates each crash. Not ours; never touch other apps. Hold UI runs until load is normal (< ~20). 65 GB free; `core/target` ~22 GB, `core/fuzz/target` ~1 GB.
- **Simulators:** the owner's iPhone 17 (`EC865BE8…`) holds their locked vault, and an old agent-device session (`t3-28722d…`) holds it: never touch either. Tests and device tools use **"Keylet Tests (iPhone 17)" `0619A60F-599A-4F4F-8050-4A790BC5EFD3`**. Always launch with `--vault-path /private/tmp/keylet<x>.XXXX/...`.
- **Emulator "Keylet Tests"** = AVD `Keylet_Tests` (`emulator-5554`), API 35, test PIN 1357. Never touch AVD `mono`. Its adbd wedged after ~28 h (`adb shell` hung, then "offline"); fixed by `adb -s emulator-5554 emu kill` + `device_open`. After a boot it sits LOCKED: the owner types 1357 (it is locked now). SDK = Homebrew `android-commandlinetools`, read-only; use `perl -e 'alarm N; exec @ARGV'` as a timeout.
- **Owner's daily driver (2026-11-23):** `/Applications/Keylet.app`, a Release build from `apple/scripts/install-mac-app.sh [ref]`. It builds in a detached worktree under `~/Library/Caches/KeyletBuild` and never touches the main checkout. It is ad-hoc signed with no `get-task-allow` or DEBUG flags, and About shows the build number (commit count). It shares the `app.keylet.Keylet` container, which holds the owner's REAL vault, with Debug builds: never launch Debug Keylet without `--vault-path`. A Mac UI run quits the running daily-driver app (same bundle id), so warn first. Rebuild only when Keylet isn't running, after a green round the owner wants to try. The owner reports issues from daily use; triage them before new PLAN work.
- **Mac UI tests** need the owner to approve Automation Mode; unattended runs fail in ~60 s with "Timed out while enabling automation mode" (twice this session). Never change that setting.
- **Import/export (CRYPTO §11):** every export re-checks the master password in core; core writes the file `O_EXCL` 0600 in a 0700 temp folder; imports parse in Rust (`PendingImport`); an imported passkey never overwrites an existing `(rp_id, user handle)`; `.keylet` / protected Bitwarden ask for their password (`archiveWrongPassword`, never the unlock back-off).
- **Mac window/menus (2.3):** View › Logins ⌘1 / Codes ⌘2 / Trash ⌘3; Item › Edit ⌘E, Copy Username ⌥⌘C / Password ⇧⌘C / Code ⌃⌘C (core copy path), Move to Trash ⌘⌫ (off while search is focused), Restore, Delete Forever… ⌥⌘⌫; Vault › … Password Generator… ⌥⌘G, Import…, Export…, Change Master Password…, Recovery Kit…, Empty Trash…. Selection reaches commands via `focusedSceneValue`; `lock()` clears every request flag.
- **Tests:** 539 Rust, 166 Swift (95 KeyletUI + 71 KeyletKit, incl. `SharedVectorTests`), 38 iOS UI, 23 Mac UI (2 new never run), 52 contrast pairs, 22 server, 7 interop, 4 fuzz targets; Android 158 JVM + lint + 29 instrumented (last 29/29 after 1.5c).

**2026-11-28 — Browser extension (ADR 0006, `web/extension/PLAN.md` steps 1–7 done, 8 = owner's real-browser test):** `fd836e8..3c56496`. Extension → `keylet-nm` (sandboxed helper in `Keylet.app/Contents/Helpers`, same identifier `app.keylet.Keylet`, so it shares the container) → `kx.sock` → `ExtensionBridge` in the Mac app. Pairing uses a 6-digit code (Allow in the app); sessions use X25519 + HKDF + AES-GCM (`core/keylet-ext`, vectors `core/vectors/ext-channel.json`, checked in Rust, CryptoKit and Node). Popup, field icon + inline menu, ⇧⌘L, save/update bar, Settings › Browser. Extension ID `kojklinblcnnfeeilcikkkjpbepbgcpm` (fixed by the manifest `key`; the private PEM is in `~/.keylet/extension-key.pem`, not in git). Installed: `/Applications/Keylet.app` build 67 + host manifests (Yab, Chromium). **Never run in a browser yet**: the field icon, menu and save-bar frames, and the Yab native-messaging launch. Checks: `cd web/extension && pnpm run typecheck && pnpm test && pnpm run build`; E2E over the real path: `node web/extension/test/e2e-channel.mjs <keylet-nm>` (Debug app on a temp vault, `ext-paired.json` pre-seeded with `--print-pub`; clean up after). Disk: 27 GB free. A leftover empty `~/Library/Containers/spike.kx.shared` from the spike can't be deleted by the agent (system-protected).

**2026-11-28 (later) — passkeys in the browser + the site you're on in the menu bar (ADR 0006 §7–§8):** `c85abcc..HEAD`. MAIN-world shim and passkey prompt iframe, conditional UI in the inline menu; app ops `passkey_candidates/get/create`, `active_site`, the `ev:fill` push; the Pocket opens on a site section (exact, then "Similar" by main label, ranked by frecency from `ItemUsageStore`) with "Fill in {browser}". **Real-browser run passed** (`web/extension/test/e2e-browser.mjs`, Playwright Chromium + Debug app in the DEBUG `--ext-namespace e2e`): pairing, save bar, menu fill, webauthn.io passkey register + sign-in. **Not seen on screen:** the Pocket site section (screen capture is blank without Screen Recording permission). **Not installed:** `/Applications/Keylet.app` is still build 67; the owner quits Keylet, runs `apple/scripts/install-mac-app.sh`, then reloads the extension in Yab (a reused profile keeps the old service worker until reloaded). Known gap: `siteSections` reads every login (URLs + passkey flag) at each Pocket open; a lighter FFI call would be better.

**2026-11-28 (testing round) — extension UI + conditions:** `fa4698a`, `a9caaa0`. Real-browser suites (Playwright Chromium + Debug app in `--ext-namespace e2e`, with DEBUG `--seed-logins FILE`):
- `web/extension/test/e2e/sites.mjs`: 24 real login pages, never submitting. 21 pass; Reddit and GitLab show bot checks to automation; Apple ID's password "miss" is a hidden field on its username step.
- `web/extension/test/e2e/states.mjs [dark]`: 23/23 pass in light and in dark.
- `web/extension/test/e2e-browser.mjs`: webauthn.io passkeys.
- Run with `PLAYWRIGHT_CORE=<playwright-core/index.mjs>`.

Fixed by the testing round:
- iframe messages broke when the page used a dynamic URL.
- The extension kept a stale session after the app restarted (the new host `{"t":"closed"}` message).
- Same-site matching (core `host_match` 3/2/1 with the PSL; `registrable_domain` in the FFI).
- Same-site sign-in frames (Apple).
- Focus and `beforeinput` on fill.
- The icon on short wrapped fields (Yahoo).
- A backdrop behind the generator sheet.

Installed build 73 (`fe16330`) predates this round: quit Keylet, run `install-mac-app.sh`, and reload the extension in Yab. ADR 0006 still describes the frame rule as "same origin"; update §4/§5 for same-site frames.

**2026-11-28 (speed + memory):** a perf harness at `web/extension/test/e2e/perf.mjs` (2 000 logins; appends results to `../keylet-perf.jsonl`).
- **App memory 320 → 63 MB.** `keylet-ffi` has a global allocator that mmaps and munmaps blocks of 16 MiB or more. Without it, macOS malloc kept Argon2's freed 256 MiB cached forever, and `pressure_relief` doesn't release it.
- **Extension builds are minified, production Svelte with a shared runtime chunk.** The menu went 227 → 7 KB, the popup 286 → 36 KB, the content script 32 → 19 KB.
- **Popup search has no debounce:** typing to results went 171 → 28 ms.
- **Fill 21 ms, menu rows 19 ms.**
- **The content script runs at `document_end`, and its rescan delay is 60 ms.**
- **Pocket site sections: 34 → 0.6 ms.** They come from one core `site_candidates` call, which carries no passwords. The usage prune runs at most once a minute.
- **Search fix:** a typed host ranks its own logins (5) above the rest of the site (4).
- **Core bench at 10 000 items:** unlock 143 ms, search ≤ 2.8 ms.

Android has not been rebuilt with the new allocator and FFI.

**Next:** 1. When load is normal, warn the owner and run all `KeyletMacUITests` (23; ~8 min): never verified: `testMacMenuCommands`, `testMacCodesAndGenerator`, `testMacExportCSV`, `testChangePasswordSheetOnVaultWindow`, `testAuditSettings` (Settings window 680 pt). Then audit every window action against the menus and tick **2.3**. 2. Rerun the iOS UI suite (shared KeyletUI files changed in 2.3a/b). 3. Android instrumented rerun once the owner unlocks the emulator (post-1.5d run still missing). 4. **1.2**: on a quiet machine run `cd core && cargo test -p keylet-vault --release --test bench -- --ignored --nocapture`, compare with PLAN §8 (search < 5 ms at 10 000 items, unlock < 600 ms), record in PLAN 1.2. 5. **Android session:** the Kotlin half of 1.1 (check `core/vectors` independently, e.g. BouncyCastle/JCA, no new FFI); `android/keylet-core/uniffi.toml` on `phase-3` renames `KeyletError.ImportMalformed.message` → `detail`; merge `android` again when it reports green. 6. Waits on the team ID: keychain `DeviceKeyStore`, BLE/iroh/pairing (0.5a–d) + animation (3.5), Face ID, AutoFill (incl. passkeys), App Group, push pings. Hosted server deploy waits on the owner. After that: Phase 8 importers (§3.5) are pure core work.

**Verify:** `cd core && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` · `PROPTEST_CASES=1000 cargo test -p keylet-sync --test rotation` · `core/fuzz/run.sh 60` (smoke; `run.sh` = 1 h each; needs nightly + cargo-fuzz, installed) · `tools/passkey-conformance/run.sh` (when keylet-passkey changes) · `apple/scripts/build-core.sh` (never two at once) → `cd apple/KeyletKit && swift test` · `cd apple && xcodegen generate && xcodebuild -project Keylet.xcodeproj -scheme Keylet -destination 'platform=macOS' build-for-testing` (iOS: `-scheme KeyletiOS -destination 'platform=iOS Simulator,id=0619A60F-599A-4F4F-8050-4A790BC5EFD3' CODE_SIGNING_ALLOWED=NO`) · iOS UI: `test-without-building`, same destination (~25 min) · Mac UI (warn the owner): `… -scheme Keylet -destination 'platform=macOS' test-without-building -only-testing:KeyletMacUITests` · `node tools/gen-tokens.mjs && node tools/check-contrast.mjs` · `cd server && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` (+ `docker build -t keylet-sync:dev server`) · same cargo checks in `tools/mailbox-interop` · Android (env in `android/PLAN.md`; emulator unlocked): `android/scripts/build-core.sh` → `cd android && ./gradlew :keylet-core:testDebugUnitTest :app:testDebugUnitTest :app:lintDebug :app:connectedDebugAndroidTest`, then re-run `apple/scripts/build-core.sh`.

**DEBUG flags:** `--vault-path`, `--defaults-suite NAME`, `--seed-demo` (password `correct horse battery staple`; "Acme Mail" has a code, "WebAuthn.io" a passkey), `--seed-demo-devices`, `--import-path PATH`, `--export-path PATH` (must not exist), `--pocket-open`, `--pocket-sheet NAME`, `--appearance light|dark`, `--sync-server URL`, `--pair-dir … --pair-role sponsor|joiner`, `--add-login TITLE`. Mac: add `-ApplePersistenceIgnoreState YES`; screenshot only the PID's own windows. agent-device: `open app.keylet.Keylet --relaunch --launch-args --vault-path --launch-args <path>`.

**Gotchas:** on macOS never print `app.debugDescription` · the system file mover/picker stalls agent-device's runner: use `--export-path`/`--import-path` · XCUI trees list children VoiceOver ignores: assert on the combined element · flaky: iOS `testAuditDevices`, `testAuditRemoveDevice`; rerun alone · Mac UI tests never click Copy or take screenshots; use Return/Escape · fuzz: never pass `-O` (sealed modes need debug assertions); `run.sh 0` means no time limit · the xcframework is arm64 only · `insecure-test-kdf` is dev/fuzz-only · run proptests with `-p` · check `df` before long runs.
