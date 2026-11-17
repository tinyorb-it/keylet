# HANDOFF — Tuck (password manager)

**Status (2026-11-17):** Phase 0 done except the 0.5 spikes. CRYPTO.md draft 2 closed §14 (X-Wing in 0x01, CPace, iroh `Builder::empty()`, iPhone Argon2 32 MiB, Windows Hello hardened, Padmé). Tokens are synced. **Milestone A (the walking skeleton, see the PLAN Phase 1 note) is built:** Rust core slice → UniFFI XCFramework → TuckKit `VaultService` → shared `TuckUI` → macOS app (menu-bar Pocket + vault window) and iOS app (Vault/Codes/Generate tabs). Platform order: Mac and iPhone first. Committed on branch `milestone-a` (main = Phase 0 only): the Pocket panel (NSStatusItem + NSPanel, ⌥⇧Space, fits its content), the Recovery Key (X-Wing sealing passes the draft-11 + HPKE vectors) and its UI. **Uncommitted:** two-phase kit rotation + a master-password check before showing a kit; the design-review fixes (One Tint Rule, focus rings, sheet sizing, a visible unlock back-off, a ⌘, Settings window, toolbar actions; sheet open is 280 ms).

**Next:**
1. Commit, when the owner says so.
2. Run iOS: install a simulator runtime (~8 GB; ~16 GB free on disk) or use an iPhone + team.
3. The owner's Apple Developer team ID unlocks Touch ID/Face ID (CRYPTO §5.2), AutoFill (2.4/4.2), the App Group path and spikes 0.5a–d.
4. Recovery follow-up: iOS QR scan of the kit (camera).
5. ✅ The `apple-design` review of macOS (2.5): `docs/reviews/2026-11-17-apple-design-macos.md`. 0 Critical; all 6 High and 10 Medium fixed (M3 partly: no passkey yet); see its Fix log. Unseen on screen: the status-item right-click menu (Bartender hides the item), the Increase Contrast glass, and the kit password gate (covered by tests).
6. Sync/pairing (Phase 3): Ed25519 device keys, CPace, iroh.

**Verify:** `cd core && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` · `apple/scripts/build-core.sh` (run first on a fresh clone) → `cd apple/TuckKit && swift test` · `cd apple && xcodegen generate && xcodebuild -project Tuck.xcodeproj -scheme Tuck -destination 'platform=macOS' build` (iOS: `-scheme TuckiOS -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO`) · `node tools/gen-tokens.mjs && node tools/check-contrast.mjs`.

**Mac demo (DEBUG):** `open -n <DerivedData>/Tuck.app --args --vault-path /private/tmp/x/v.tuckdb --seed-demo --pocket-open --appearance dark -ApplePersistenceIgnoreState YES` (demo password `correct horse battery staple`).

**Gotchas:** Design skills live in `~/.claude/skills` (read by path) · Playwright: `/Users/glory/Developer/claude-motion/node_modules/playwright` · html_preview rejects `100vh` · `btleplug` supports only the BLE central role · The xcframework is arm64 only · `insecure-test-kdf` is dev-only and inert in release builds · Swift CI runs on `macos-26`.
