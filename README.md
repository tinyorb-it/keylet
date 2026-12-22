# Keylet

Keylet is a free, local-first password manager: your vault lives encrypted on your own devices and syncs directly between them. When no direct path exists, an optional drop-box server carries only ciphertext. One Rust core (`core/`) powers native apps on Apple platforms, Android, Windows and Linux, plus a Chromium extension that holds no vault and no keys.

> Placeholder identifiers: the bundle/package prefix `app.keylet` is a placeholder until the name check (PLAN.md §0.1) and domain registration are done.

## Repository layout

| Path | What it is |
|---|---|
| `core/` | Rust workspace: crypto, vault, storage, sync, pairing, OTP, generator, import/export, passkeys, FFI, desktop BLE |
| `apple/` | `KeyletKit` Swift package (Xcode app + AutoFill extension targets arrive later) |
| `android/` | Kotlin + Compose apps (not started; generated tokens only) |
| `web/` | pnpm workspace: `ui` (shared components + tokens.css), `extension` (Chromium MV3), `desktop` (Tauri 2 shell) |
| `server/` | Keylet Sync drop box (Phase 3.4) |
| `design/` | `tokens.json` (single source of design tokens), product and design briefs, prototypes |
| `docs/` | Threat model, crypto spec, sync spec, `adr/` decision records |
| `tools/` | Token generator, contrast check, performance-budget stub |

## Build and test

```sh
# Rust core
cd core && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

# Apple package (macOS 26+, Xcode 26+)
cd apple/KeyletKit && swift test

# Design tokens: regenerate CSS / Swift / Kotlin from design/tokens.json, then check WCAG contrast
node tools/gen-tokens.mjs && node tools/check-contrast.mjs

# Web workspace (no dependencies installed yet)
cd web && pnpm -r run build

# Performance budgets (stub, nothing measured yet)
node tools/budgets.mjs
```

## Status

Phase 0 — foundations. This is an empty skeleton; see [PLAN.md](PLAN.md) for the roadmap.

## Licence

| Part | Licence |
|---|---|
| Apps, core, browser extension, desktop shell (everything unless listed below) | [GPL-3.0-only](LICENSE) |
| Keylet Sync server (`server/`) | [AGPL-3.0-only](server/LICENSE) |
| Design tokens (`design/`) | [MIT](design/LICENSE) |

Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Decision record: [docs/adr/0002-licence.md](docs/adr/0002-licence.md).
