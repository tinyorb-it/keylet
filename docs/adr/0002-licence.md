# ADR 0002 — Licences: GPL-3.0 apps, AGPL-3.0 server, MIT tokens

- **Status:** Accepted
- **Date:** 2026-11-16
- **Decided by:** project owner ("go with GPL apps + AGPL server")

## Decision
| Part | Licence | SPDX |
|---|---|---|
| Rust core, Apple/Android apps, browser extension, desktop shell, tools (everything not listed below) | GNU GPL v3 only | `GPL-3.0-only` |
| Keylet Sync server (`server/`) | GNU AGPL v3 only | `AGPL-3.0-only` |
| Design tokens (`design/`) | MIT | `MIT` |

Licence texts: `LICENSE` (from gnu.org, SHA-256 `3972dc97…6986`), `server/LICENSE` (from gnu.org, SHA-256 `0d96a4ff…abcb0`), `design/LICENSE`.

## Why
- **Free forever is enforced, not promised.** Anyone may use, study, change and share Keylet. Anyone who ships a modified app must publish their source under the same terms, so a security tool can't be turned into a closed product.
- **AGPL for the server** closes the "run it as a service" gap. Anyone who hosts a modified Keylet Sync for other people must publish their changes.
- **MIT for tokens** lets designers and other projects reuse the palette and motion values freely. Tokens aren't the protected part.
- **Proven split:** Bitwarden uses GPL clients + AGPL server and ships on the App Store, Play Store and browser stores.
- **"Only" rather than "or later":** future GPL versions only apply if the project chooses them.

## Consequences
- Every Rust crate and web package declares its SPDX licence. The Swift package and Gradle modules inherit the root `LICENSE`.
- **Dependencies must be GPL-3.0-compatible** (MIT, BSD, Apache-2.0, ISC, MPL-2.0, Zlib, LGPL). `cargo-deny` gets an allow-list in Phase 1, and anything GPL-2.0-only or proprietary is refused.
- **App stores:** the copyright holders can always publish their own builds. To keep that true once other people contribute, choose one before merging the first outside contribution:
  1. a **Contributor Licence Agreement** (for example via CLA Assistant, like Bitwarden), or
  2. an **additional permission under GPLv3 §7** allowing distribution through app stores whose terms add restrictions.

  Both need a short legal review. Until then, CONTRIBUTING.md says outside code contributions aren't accepted yet (issues and ideas are welcome).
- Users and self-hosters lose nothing: the AGPL only adds duties for people who *modify and host* the server for others.
