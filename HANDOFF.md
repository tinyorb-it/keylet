# HANDOFF — Tuck (password manager)

**Status (2026-11-17):** Milestone A is done: the Mac app (Pocket + vault window + Settings), the iOS app (builds, never run), and the Recovery Kit with two-phase rotation. **Phase 3 has started:** the design is in `docs/adr/0003-sync-engine.md` (CRYPTO.md points to it). Everything is committed and merged into `main` (no remote, never pushed). Work continues on branch `phase-3`.
- `tuck-crypto` device keys (Ed25519 DSK/NSK, X-Wing DKSK); `tuck-cbor` is split out of `tuck-vault`.
- `tuck-sync` engine. Its property tests show 3 devices converging with no data loss under partitions, clock skew, compaction and removal.
- `tuck-pair`: CPace (all draft-21 ristretto255 vectors pass) and the §8.4 handshake. Both users confirm the emoji.
- An independent check found no Critical or High issues, and its findings are fixed or written into ADR §5. 193 Rust tests pass.

**Next:**
1. Wire `tuck-sync` into `tuck-vault`/`tuck-store` (ADR §8): schema v3, `ops` table, field-model items, Milestone A migration, device keys passed in from TuckKit (keychain).
2. Build the Export/snapshot wire form (Envelope 0x04), the Welcome, then VK rotation (CRYPTO §6.6).
3. Needs the owner's iPhone and team ID: BLE, iroh, on-device pairing (spikes 0.5a–d), Touch ID/Face ID, AutoFill, the App Group, and running iOS (a simulator runtime is ~8 GB; ~16 GB free).
4. Unseen on screen from the macOS review: the status-item right-click menu, the Increase Contrast glass, and the kit password gate.

**Verify:** `cd core && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` · `apple/scripts/build-core.sh` (first on a fresh clone) → `cd apple/TuckKit && swift test` · `cd apple && xcodegen generate && xcodebuild -project Tuck.xcodeproj -scheme Tuck -destination 'platform=macOS' build` (iOS: `-scheme TuckiOS -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO`) · `node tools/gen-tokens.mjs && node tools/check-contrast.mjs`.

**Mac demo (DEBUG):** `open -n <DerivedData>/Tuck.app --args --vault-path /private/tmp/x/v.tuckdb --seed-demo --pocket-open --appearance dark -ApplePersistenceIgnoreState YES` (password `correct horse battery staple`).

**Gotchas:** Design skills live in `~/.claude/skills` · Playwright: `/Users/glory/Developer/claude-motion/node_modules/playwright` · `btleplug` only supports the BLE central role · the xcframework is arm64 only · `insecure-test-kdf` is dev-only · Swift CI uses `macos-26` · run tuck-sync/pair proptests with `-p` while iterating · a removed device stops converging after compaction (intended, ADR §6).
