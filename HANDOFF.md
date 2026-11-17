# HANDOFF — Tuck (password manager)

**Status (2026-11-17):** Milestone A is done (Mac app, iOS app that builds but has never run, Recovery Kit). Branch `phase-3` has the Phase 3 core (`ff4bef2`) plus one commit with two more rounds, both green. It is not merged into `main` and nothing has been pushed (there is no remote).
- **The vault runs on the sync engine** (ADR 0003 §8, §10). Store schema v3 adds an `ops` table, an encrypted `sync_state` and the genesis in the header. Items are a per-row base in the §4 array form under fresh per-device IKs. Edits are field diffs, so only changed fields are written and history is kept. Milestone A vaults migrate at first unlock; `tuck-vault/tests/fixtures/milestone-a.tuckdb` is a real Milestone A vault. Device keys are passed in through the FFI and TuckKit, and mismatched keys open the vault read-only.
- **Export and Welcome** (ADR §11): a signed Envelope 0x04 export, the Welcome with `pw_verify`, `sponsor`/`join`, and vault sync hooks. A two-vault test pairs, syncs both ways, converges and compacts. 261 Rust and 36 Swift tests pass, and the independent checks found nothing above Low.

**Next:**
1. VK rotation (CRYPTO §6.6): plan it in Opus first. Old-epoch records, re-wrapping `wrap_pw` (keep LUK in memory while unlocked), `recovery_wrap`, Sealed 0x10 delivery, the `vk_rotate` op.
2. Keychain `DeviceKeyStore` once the team ID exists. Until then `FileDeviceKeyStore` (a 0600 file next to the vault) is a dev stopgap (ADR §1).
3. App: a read-only banner when `canEdit` is false, throttling of sponsor password attempts, and pairing UI/FFI once BLE is in.
4. Needs the owner's iPhone and team ID: BLE, iroh, on-device pairing (spikes 0.5a–d), Touch ID/Face ID, AutoFill, the App Group, and running iOS (a simulator runtime is ~8 GB; ~16 GB free).

**Verify:** `cd core && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` · `apple/scripts/build-core.sh` (first on a fresh clone, never two at once) → `cd apple/TuckKit && swift test` · `cd apple && xcodegen generate && xcodebuild -project Tuck.xcodeproj -scheme Tuck -destination 'platform=macOS' build` (iOS: `-scheme TuckiOS -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO`) · `node tools/gen-tokens.mjs && node tools/check-contrast.mjs`.

**Mac demo (DEBUG):** `open -n <DerivedData>/Tuck.app --args --vault-path /private/tmp/x/v.tuckdb --seed-demo --pocket-open --appearance dark -ApplePersistenceIgnoreState YES` (password `correct horse battery staple`; the keys file lands next to the vault).

**Gotchas:** Design skills live in `~/.claude/skills` · Playwright: `/Users/glory/Developer/claude-motion/node_modules/playwright` · `btleplug` only supports the BLE central role · the xcframework is arm64 only · `insecure-test-kdf` is dev-only, and the fixture needs it · Swift CI uses `macos-26` · run proptests with `-p` · a removed device stops converging after compaction (intended, ADR §6) · `genesis` unset in the header only ever means a Milestone A vault.
