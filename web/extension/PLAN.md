# Browser extension working plan (branch `phase-3`)

**Goal:** a Keylet Chromium extension the owner can load unpacked in Yab (and Chrome) to replace Bitwarden for logins. It fills from the running Mac app over the ADR 0006 channel. This is PLAN 5.1, 5.2 (without the 50-site list), and 5.4 in part (locked state and unlock through the app). Passkeys (5.3) and the store (5.5) are out of scope.

**Acceptance:**
- In Yab, with Keylet unlocked: the popup lists the logins for the current site. Clicking one fills username + password. Copy username/password/code go through the app. Search finds any login by title.
- A field icon opens an in-page menu that fills.
- ⇧⌘L fills the first match.
- After submitting a new or changed password, a "Save to Keylet?" bar saves or updates it.
- With Keylet locked, the popup says so and "Unlock" brings up the app. With Keylet closed, "Open Keylet" launches it.
- First connection pairs with a 6-digit code confirmed in the app.
- `docs/adr/0006` holds. Shared vectors pass in Rust and in Node (WebCrypto).

**Spec:** `docs/adr/0006-browser-extension-channel.md` (every step follows it exactly). The design follows DESIGN.md and `web/ui/src/tokens.css`.

## Steps
- [x] **1 Spike: socket across the sandbox (opus).** Prove a host signed sandboxed with identifier `app.keylet.Keylet` reaches a Unix socket the sandboxed app bound in the shared container, with no prompt, when launched by Yab. Record the result in ADR 0006 §1.
- [x] **2 Core `keylet-ext` crate (sonnet).**
  - New crate `core/keylet-ext`, sans-IO, built on x25519 and hkdf/sha2 from the workspace. Add `aes-gcm` (exact pin, RustCrypto version compatible with `aes =0.9.4`).
  - API: `StaticKey::{generate, from_bytes, public}`; `pair_sas(app_secret, ext_pub, n_e, n_a) -> u32`; `Responder::open(app_static, ext_pub, eph_pub, n) -> (Session, eph_pub, conf_bytes)`; `Session::{seal(&mut self, pt) -> Vec<u8>, open(&mut self, ct) -> Result<Vec<u8>>}` with the counters and AAD of §3. Every secret is zeroized.
  - An `Initiator` exists only in tests, to round-trip.
  - Vectors: `core/vectors/ext-channel.json` with fixed keys/nonces giving SAS, th, k_e2a, k_a2e, conf and two sealed frames each way.
  - FFI in `keylet-ffi`: object `ExtResponder`/`ExtSession` plus `ext_pair_sas`, with `KeyletError` variants.
  - Done: `cd core && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p keylet-ext -p keylet-ffi`.
- [x] **3 Native host + installer (sonnet).**
  - xcodegen tool target `KeyletNM` (Swift, product `keylet-nm`), embedded into the `Keylet` app at `Contents/Helpers`. Sandbox entitlement, signing identifier `app.keylet.Keylet`.
  - It relays per §1: framing, limits, `ping`/`launch`/`noapp`, and the `argv[1]` check.
  - `apple/scripts/install-native-host.sh` writes `app.keylet.nm.json` (path = the installed app's helper, `allowed_origins` = the ID from `web/extension/extension-id.txt`) into each existing browser NMH folder. `install-mac-app.sh` calls it.
  - Done: the app builds; a Python test script pipes `ping` through the built host and gets `pong`.
- [x] **4 App bridge (sonnet).**
  - `KeyletKit` / `KeyletUI`: `ExtensionBridge`, a Unix-socket server (BSD sockets + DispatchSource) on the macOS app, started at launch. It runs pairing (§2), sessions (§3) and the request table (§4) through `VaultService`, and is wired to lock/unlock events.
  - Pairing alert with the SAS. Settings › Browser lists paired browsers with Remove.
  - A request-handler unit test with a temp vault covers `matches`, the `fill` origin and frame rules, `force`, `save_check`/`save_commit`, `locked`, and `list` paging.
  - Done: `swift test` in KeyletKit, and the macOS build-for-testing.
- [x] **5 Extension core (sonnet).**
  - `web/extension`: esbuild + `esbuild-svelte` (Svelte 5) builds background, content, popup, inline-menu and save-bar into `dist/`. The manifest gets a `key` (generate an RSA key; keep the private PEM out of git in `~/.keylet/extension-key.pem`), and the derived ID goes in `extension-id.txt`.
  - Permissions: `nativeMessaging`, `storage`, `activeTab`, `scripting`, `tabs`, host `<all_urls>`. The command `fill` is `Ctrl+Shift+L` (⇧⌘L on macOS).
  - Background: native port, pairing, the §3 handshake in WebCrypto (X25519, HKDF, AES-GCM, with the static key non-extractable in IndexedDB), and a typed request API with reconnect.
  - Done: `node --test` checks `core/vectors/ext-channel.json` against the JS crypto, and `pnpm -r run build` passes.
- [x] **6 Popup (sonnet + impeccable).** Svelte 5, on the Keylet tokens.
  - States: no app (Open Keylet), unpaired (pairing + code), locked (Unlock), and unlocked: this site's matches with Fill and Copy ▾, search over all titles (paged), item view (username, code with countdown, copy buttons), and a generator with copy.
  - Keyboard-first, light and dark.
  - Done: the build passes, and screenshots of each state from a mock-port harness page in both themes.
- [x] **7 Page integration (sonnet).**
  - Content script: detect login forms (password inputs, username heuristics, `autocomplete`, one-time-code fields, shadow DOM, SPA mutations).
  - A field icon opens the inline-menu iframe; fill dispatches input/change events.
  - ⇧⌘L fills; the code goes into a one-time-code field when present.
  - Submit/navigation capture leads to `save_check`, then the save-bar iframe and `save_commit`.
  - Done: field-detection unit tests on HTML fixtures (happy-dom) for about 12 real-world login layouts, and the build passes.
- [ ] **8 Verify + install (opus/checker).**
  - The checker runs every check, then a security pass of the diff against ADR 0006.
  - The owner quits Keylet. Then: `install-mac-app.sh`, `install-native-host.sh`, and the owner loads `web/extension/dist` unpacked in Yab.
  - An end-to-end check in Yab on a demo vault (Debug app with `--vault-path`/`--seed-demo`), then on the owner's own.

## Decisions
- AES-256-GCM, not ChaCha20, because WebCrypto has no ChaCha20.
- The host is a dumb relay. All crypto runs between the extension and the app.
- Copy goes through the app, so secrets don't touch the browser clipboard path.
- Svelte 5 + esbuild, no Vite: content scripts need classic IIFE bundles.

## Risks
- A container prompt or sandbox denial for the host (step 1 decides).
- A Yab CEF quirk with native messaging: Bitwarden desktop integration in Yab has not been seen working.
- Debug and Release share the container and therefore one socket: never run both.
