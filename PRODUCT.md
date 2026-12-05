# Product

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

## Stack
Recommended in PLAN.md §4.1 and accepted by the owner:
- Shared Rust core (`core/`): crypto, vault, sync, pairing, TOTP, generator, import/export, passkeys.
- Apple: SwiftUI (Swift 6, macOS/iOS 26+) with system Liquid Glass, `MenuBarExtra`, and the AutoFill credential provider.
- Android: Kotlin + Jetpack Compose, Credential Manager provider, AutofillService. Tonal surfaces, no imitation glass.
- Chromium extension and Windows/Linux: Svelte 5 web UI. Tauri 2 shell on desktop. The extension holds no vault and talks to the app via native messaging.

## Users
**Everyday switchers** (confirmed): people leaving Bitwarden, Apple Passwords or a browser's built-in password manager. They want everything Bitwarden offers, including a free authenticator, without paying, creating an account, or trusting someone else's cloud. Plain words and a gentle setup come first. Advanced controls (self-hosting, "Bluetooth only" pairing, sync modes) live in Settings, not in the way.

Typical moments: signing in on a laptop with the menu bar panel or the browser extension, approving a passkey on a phone, copying a 2FA code, adding a new phone or computer, and moving passwords in from another manager.

## Product Purpose
Keylet stores passwords, passkeys, 2FA codes, cards, notes and identities on the user's own devices and keeps them in sync. Success means the right secret gets into the right field in under two seconds, on any device, and the user never wonders where their data is.

## Positioning
- Every feature is free, including the authenticator.
- **No account and no vendor-held vault.** Data lives only on the user's devices.
- Sync goes over the home network first, then device to device over the internet, and only then through Keylet Sync, an end-to-end-encrypted drop box that deletes updates once delivered.
- New devices join only in person (QR code + Bluetooth).
- The same friendly panel (the "Pocket") appears in the Mac menu bar, the browser, on phones and on Windows/Linux.

## Operating Context
- Daily, high-frequency use: open → search → copy or fill → done, often by keyboard (⇧⌥Space, ⇧⌘L), dozens of times a day. Speed beats decoration.
- Occasional, high-stakes moments: first setup, saving the Recovery Kit, pairing a new device, importing from another manager, exporting, removing a lost device.
- System surfaces Keylet must honour: iOS/macOS AutoFill sheets, Android Credential Manager, the Windows passkey dialog, browser autofill, and the Mac menu bar.

## Capabilities and Constraints
- Item types (MVP): logins (multiple URLs, match rules, custom fields), passkeys, TOTP, secure notes, cards, identities. More types in v1 (PLAN.md §3.1).
- Password/passphrase/PIN generator with a strength meter. A free authenticator on every device.
- Import: Bitwarden, Chrome/Edge/Brave/Firefox CSV, Apple Passwords (MVP); more in v1. Export: `.keylet` encrypted, Bitwarden JSON, CSV.
- Sync modes: **Sync everywhere** (default) or **Sync only at home**. iPhone/iPad sync when the app or AutoFill opens.
- Recovery: a Recovery Kit (shown once at setup) and an **optional encrypted backup** on Keylet Sync, sealed to the Recovery Key. Off by default, offered once during setup.
- Security constraints: end-to-end encryption everywhere. The master password never leaves a device. Nothing on the server can be brute-forced. No web vault. No telemetry.
- Performance budgets are hard limits (PLAN.md §8).
- Languages: **English only at v0.1** (confirmed). All layouts are RTL-safe from day one. More languages in v1.0 via community translation.
- Licence: GPL-3.0 apps + core, AGPL-3.0 Keylet Sync server, MIT design tokens (ADR 0002).
- Undecided: final name (ADR 0001), app icon.

## Brand Commitments
- Name: **Keylet** (provisional, see `docs/adr/0001-name.md`).
- Feel: inspired by Blip, so friendly, rounded, one small window, devices as avatars, warm copy, quick playful motion. **Blip's own brand, artwork and trade dress must not be copied.**
- Apple platforms use the system Liquid Glass material on the functional layer only.
- Voice: warm and plain, never alarmist. "Copied. Clears in 30 seconds." · "Saved and keyleted away." · "Can't reach Work PC. It'll catch up next time it's online."

## Evidence on Hand
None yet: no users, testimonials, reviews, benchmarks, audits or press. Future work must not invent any of these. Performance and security claims may only cite measured results (PLAN.md §8) and a published audit (PLAN.md Phase 9).

## Product Principles
1. **Your data, your devices.** Nothing readable leaves a device, and nothing on a server can be cracked.
2. **Two seconds to the right secret.** Frequent actions are instant and keyboard-first, with no animation on keyboard-triggered UI.
3. **One Pocket everywhere.** The same structure and words on every platform, using each platform's native controls.
4. **Calm safety.** High-stakes moments (recovery, pairing, export, device removal) are explained plainly, once, at the moment they matter.
5. **Free means free.** No feature is held back to sell an upgrade.

## Accessibility & Inclusion
- WCAG 2.2 AA on web surfaces. Apple HIG accessibility on native: Dynamic Type up to the largest sizes, VoiceOver/TalkBack labels on every icon-only control, full keyboard use on desktop.
- Text contrast ≥ 4.5:1 in light and dark. Meaning is never carried by colour alone (secret characters also differ by weight or underline).
- Reduce Motion, Reduce Transparency and Increase Contrast each have a defined fallback.
- Secrets can be read aloud character by character on request.
