# HANDOFF — Tuck (password manager)

**Phase 0 status (2026-11-16):** 0.1 ✅ name (ADR 0001, Tuck provisional) · 0.2 ✅ PRODUCT.md + DESIGN.md + `.impeccable/design.json` · 0.3 ✅ `docs/CRYPTO.md` + `docs/THREAT_MODEL.md` (draft 1) · 0.4 ✅ Pocket = Focus + Liquid glass (reference: `design/prototypes/pocket/index.html`; finish review → ship) · 0.5 spikes not started · 0.6 ✅ monorepo + CI (local checks pass; first commit on main; no remote).

**Decided:** everyday switchers · English only at v0.1 · optional encrypted backup sealed to the Recovery Key · GPL-3.0 apps + AGPL-3.0 server + MIT tokens (ADR 0002) · sync = home network → iroh direct → Tuck Sync drop box · QR + Bluetooth pairing · extension holds no vault · Pocket = one Liquid Glass panel, one violet primary action, colour only from site monograms.

**Next (in order):**
1. **Token sync:** bring `design/tokens.json` up to DESIGN.md (its "Token sync needed" list: glass recipe, vibrant fills, in-glass ink-2/ok/warn/danger, the 8 monogram hues the build uses, radii, motion springs, type ramp). Re-run `node tools/gen-tokens.mjs && node tools/check-contrast.mjs` (add glass-backdrop pairs). Sonnet builder.
2. Contract nit: the hero monogram is 84px in the build vs 72pt in the contract. Pick one and update the brief or the build.
3. Close the CRYPTO §14 open questions (X-Wing crate, SPAKE2 vs CPace, iroh discovery, AutoFill memory, Windows Hello, padding). Opus.
4. Spikes 0.5a–d need the owner: Apple Developer team ID, an iPhone with a cable, Bluetooth on the Mac.
5. Add a remote (GitHub) when the owner wants CI to run.

**Verify:** `cd core && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` · `cd apple/TuckKit && swift test` · `node tools/gen-tokens.mjs && node tools/check-contrast.mjs` · `cd web && pnpm -r run build` · prototype: open `design/prototypes/pocket/index.html` (keys T/W/G/C/R, ⌥⇧Space).

**Gotchas:** design skills live in `~/.claude/skills` (read by path; impeccable's agents are `.toml` files there, so spawn a fresh child that reads them). Playwright: `/Users/glory/Developer/claude-motion/node_modules/playwright`. html_preview rejects `100vh`, so preview a scratch copy with a fixed height. `btleplug` only supports the BLE central role (the phone advertises). Swift CI runs on `macos-26`.
