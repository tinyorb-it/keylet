# Keylet — Project Plan

> **Keylet** — passwords, passkeys and 2FA codes, locked away on *your* devices and synced to all of them, anywhere in the world. Free, end-to-end encrypted, no account, no cloud of ours.
>
> Status: planning · Plan date: 2026-11-16 · Owner: you · Execution workflow: `lean-run` (plan → build → check → hand off)

---

## 0. TL;DR

- **What:** a free, open-source password manager with everything Bitwarden has (logins, passkeys, authenticator, generator, import/export, sharing, autofill) and Blip's friendliness: one small panel that looks and works the same on every device.
- **How it stays free and private:** the vault lives only on your devices. They sync over your **home network first**, then **directly over the internet** ([iroh 1.0](https://docs.rs/crate/iroh/1.0.0)), and only then through **Keylet Sync**, our small server. Keylet Sync holds end-to-end encrypted updates just until each of your devices has collected them, then deletes them. New devices are paired in person with a **QR code + Bluetooth**.
- **How it stays fast:** one **Rust core** (crypto, vault, sync, TOTP, generator, import/export, passkeys) shared by every app. **Native SwiftUI** on Apple (real Liquid Glass, menu bar panel, system AutoFill), **Kotlin/Compose** on Android, and one **lightweight web UI** (Svelte 5) for the Chromium extension and the Windows/Linux app (Tauri 2). The extension holds no vault of its own; it asks the Keylet app on the same computer.
- **MVP (v0.1):** Mac (menu bar + window) + iPhone + Chrome extension, synced, with passwords, passkeys, TOTP, the generator, and imports from Bitwarden, Chrome and Apple Passwords. Then Android, then Windows/Linux, then sharing and power features.

---

## 1. Name and positioning

**Name: Keylet.** A small key you keep with you. It also gives the app its signature moment: when you save something, the card *slides* into the pocket (see §7.5).

Alternates if Keylet fails the trademark check: **Kept** (calm, elegant) · **Psst** (playful, fits autofill: "psst, here's your password"). The first search found no password manager with any of these names. Phase 0 still needs a real check (USPTO/EUIPO, App Store, Play, Chrome Web Store, domain, GitHub org).

**The gap we fill**

| | Free authenticator | Passkeys | All platforms | No account, vault only on your devices | Polished, playful UI |
|---|---|---|---|---|---|
| Bitwarden | ✗ Premium ($19.80/yr) | ✓ | ✓ | ✗ (or self-host Vaultwarden) | functional |
| Proton Pass | ✗ / limited on free | ✓ | ✓ | ✗ | good |
| Apple Passwords | ✓ | ✓ | Apple + Windows only | ✗ (iCloud) | good |
| KeePassXC | ✓ | partial | desktop only | ✓ | dated |
| **Keylet** | **✓ free** | **✓** | **✓** | **✓** | **Blip-grade** |

**Tagline candidates:** "Locked away. Everywhere." · "Your keys, in your pocket, on every device."

**About "Blip UI":** we copy Blip's *feel*, not its look. Blip's brand, artwork and trade dress belong to Blip. What we take from it: one small window, devices and people shown as friendly avatars, drag-and-drop, warm copy, rounded shapes, playful but quick motion, and a menu-bar dropdown that is the same UI as the app.

---

## 2. Non-negotiables

1. **Free forever, every feature.** No paywalled TOTP, no device limits, no premium tier.
2. **Local-first.** The vault lives on your devices. Everything works offline. No sign-up.
3. **E2EE everywhere.** Keylet Sync only ever sees ciphertext, and nothing it holds can be cracked by guessing a master password (§5.2). Only your own devices, unlocked with your master password, can read your data.
4. **One UI everywhere.** The "Pocket" panel looks and behaves the same in the Mac menu bar, the browser extension, on iPhone, on Android and in the Windows tray.
5. **Native where it counts.** Real Liquid Glass and system AutoFill on Apple, Credential Manager on Android, the passkey plugin on Windows. We don't fake platform features.
6. **Feather-light.** Hard performance budgets, enforced in CI (§8).
7. **Open source and auditable.** GPL-3.0 apps + AGPL-3.0 server (ADR 0002), reproducible builds, a public threat model, an external audit before 1.0.

---

## 3. Feature scope

Legend: **M** = MVP (v0.1) · **1** = v1.0 · **L** = later

### 3.1 Vault and item types
| Feature | When |
|---|---|
| Logins: multiple URLs, per-URL match rules (base domain, host, starts with, exact, regex, never), custom fields (text, hidden, boolean, linked), notes, password history | M |
| Passkeys (FIDO2/WebAuthn, ES256 + EdDSA), shown with their login or on their own | M |
| TOTP attached to a login, or standalone | M |
| Secure notes, cards, identities | M |
| SSH keys (built-in SSH agent), Wi-Fi (share as QR), bank accounts, documents (passport, licence), software licences, API keys | 1 |
| Encrypted file attachments (synced P2P, size cap per vault) | 1 |
| Folders + tags, favourites, multiple vaults (Personal, Work, Family…) | M (folders/favs) · 1 (multi-vault) |
| Trash with 30-day restore, full item version history, undo everywhere | M |
| Fast fuzzy search over everything, with keyboard-first navigation | M |

### 3.2 Generator
| Feature | When |
|---|---|
| Random password (length 4–128, character sets, avoid ambiguous, minimum digits/symbols) | M |
| Passphrase (EFF long wordlist, separator, capitalise, add number), PIN | M |
| Username generator (random word, plus-address, catch-all domain) | 1 |
| Strength meter (zxcvbn) with crack-time estimate, generator history | M |
| Colour-coded secret display (digits/symbols/letters), with the type also shown as a glyph so meaning isn't carried by colour alone | M |

### 3.3 Authenticator (free, on every device)
| Feature | When |
|---|---|
| TOTP (SHA-1/256/512, 6–8 digits, 30/60 s), HOTP, Steam Guard | M (TOTP) · 1 (rest) |
| Add a code by scanning a QR on screen (Mac/desktop), with the camera, from an image, or by pasting `otpauth://` | M |
| Import Google Authenticator (`otpauth-migration://`), Aegis, 2FAS, Raivo, Ente Auth, andOTP | 1 |
| Codes tab with a draining countdown ring and copy on tap | M |
| System AutoFill of one-time codes on iOS/macOS (`prepareOneTimeCodeCredentialList`), auto-copy TOTP after autofill in the extension | M |
| Apple Watch app, widgets/controls (behind unlock), Android Wear tile | L |

### 3.4 Autofill
| Platform | Mechanism | When |
|---|---|---|
| macOS + iOS | AutoFill Credential Provider extension: passwords, passkeys, one-time codes | M |
| Chromium (Chrome, Edge, Brave, Arc, Vivaldi, Opera) | MV3 extension that talks to the Keylet app on the same computer (native messaging) and holds no vault itself: inline menu on fields, popup, ⇧⌘L / Ctrl+Shift+L, save-new-login and update-password prompts, cards and identities, passkey interception | M |
| Android | Credential Manager provider (passkeys + passwords) + AutofillService | 1 |
| Windows 11 | Passkey plugin provider API (GA since the Nov 2025 update) + extension | 1 |
| Safari, Firefox | Safari Web Extension / Firefox MV3 port of the same extension | L |
| Phishing guard | Fill only on an exact origin match (Public Suffix List). Warn on look-alike domains. Never fill inside cross-origin iframes unless the user allows it | M |

### 3.5 Import and export
| Direction | Formats | When |
|---|---|---|
| Import | Bitwarden (JSON, encrypted JSON, CSV), Chrome/Edge/Brave/Firefox CSV, Apple Passwords CSV | M |
| Import | 1Password (1PUX/CSV), LastPass, Dashlane, Proton Pass, KeePass/KeePassXC (KDBX 4, encrypted), Enpass, NordPass, Keeper, RoboForm | 1 |
| Import/Export | **Credential Exchange (CXP/CXF)**: device-to-device passkey + password moves on iOS/Android, now supported by Apple, Google, Microsoft, Bitwarden and 1Password | 1 |
| Export | `.keylet` encrypted archive (password + Argon2id), Bitwarden-compatible JSON (encrypted or plain), CSV, KDBX, authenticator export (otpauth list / QR sheet / Aegis JSON) | M (`.keylet`, Bitwarden JSON, CSV) · 1 (rest) |
| Safety | Plain-text exports need re-authentication, a clear warning, and an auto-delete reminder | M |

### 3.6 Sync, devices, people
| Feature | When |
|---|---|
| Pair a device in person: scan a QR code, then the devices connect over Bluetooth (§6.1). Fallback for devices with no camera or Bluetooth: a typed 6-word code over the local network. Blip-style device list with live online status | M |
| Sync order: home network → direct over the internet (iroh) → Keylet Sync | M |
| Keylet Sync: our server as an encrypted drop box. It holds updates only until every device has them, then deletes them. No accounts: requests carry a mailbox token derived from the Vault Key, and every update is signed by the device that made it | M |
| Two modes, chosen at pairing: **Sync everywhere** (default) or **Sync only at home** (Keylet Sync is never contacted) | M |
| iPhone/iPad sync when the app or AutoFill opens, plus content-free push pings in "Sync everywhere" | M |
| Remove a device, which rotates keys | M |
| Share items or whole vaults with other Keylet users (a "People" list like Blip's) | 1 |
| **Keylet Send**: one-off secret links. The ciphertext sits in the URL fragment and a static page decrypts it, so there's no server (text only, up to ~2 KB) | 1 |
| **Recovery Circle**: split your recovery key among 2–5 trusted people (Shamir, k-of-n), as emergency access without a server | 1 |
| Self-hostable Keylet Sync (single Docker image); the server address can be changed in Settings | 1 |
| Optional encrypted backup on Keylet Sync, sealed to the Recovery Key (CRYPTO §7). Off by default, offered once during setup. Attachments stay on devices | M |

### 3.7 Security center and extras
| Feature | When |
|---|---|
| Vault Health: weak, reused, old, http-only, missing 2FA (bundled 2fa.directory list) | 1 |
| Breach check (opt-in, HIBP k-anonymity: only a 5-character hash prefix leaves the device) | 1 |
| Lock on timeout, sleep and screen lock. Unlock with Touch ID / Face ID / Windows Hello / Android biometrics, a PIN, or Apple Watch on Mac | M |
| Concealed clipboard + auto-clear (macOS `org.nspasteboard.ConcealedType`, Android `EXTRA_IS_SENSITIVE`, Windows clipboard-history exclusion) | M |
| Travel mode (hide chosen vaults from devices until you re-enable them) | L |
| `keylet` CLI: `keylet get`, `keylet run -- env-injection`, git/SSH signing | L |
| Spotlight / App Intents / Shortcuts, Raycast extension | L |
| Full localisation incl. RTL (Arabic, Hebrew), Dynamic Type everywhere | 1 (RTL-safe layout from M) |

---

## 4. Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                         keylet-core  (Rust, no UI)                         │
│  crypto · vault model · storage (SQLite, encrypted rows) · search index  │
│  sync engine (op-log + HLC) · pairing (PAKE) · iroh transport · Keylet Sync│
│  TOTP/HOTP · generator · zxcvbn · import/export · WebAuthn authenticator │
└──────┬───────────────────┬──────────────────────────────────────────┬────┘
       │ UniFFI (Swift)    │ UniFFI (Kotlin)                          │ native Rust
┌──────▼───────────┐ ┌─────▼──────────────┐                        ┌──▼─────────────────┐
│ Apple (SwiftUI)  │ │ Android (Compose)  │                        │ Windows/Linux      │
│ macOS app + menu │ │ app + Credential   │                        │ Tauri 2 + same     │
│ bar · iOS/iPadOS │ │ Manager provider + │                        │ Svelte UI · tray   │
│ AutoFill ext ·   │ │ Autofill service   │                        │ flyout · Windows   │
│ widgets · Watch  │ │                    │                        │ passkey plugin     │
└────────┬─────────┘ └────────────────────┘                        └─────────┬──────────┘
         │                                                                   │
         │                         ┌────────────────────┐                    │
         └── native messaging ────►│ Chromium extension │◄── native messaging┘
                                   │ MV3 · Svelte 5 UI  │
                                   │ no vault, no keys  │
                                   └────────────────────┘
   Pairing: QR code + Bluetooth LE (CoreBluetooth · Android BLE · btleplug on Windows/Linux)
   Design tokens (design/tokens.json) → generated Swift · Kotlin · CSS
```

### 4.1 Stack decisions (one line each)
| Decision | Choice | Why / rejected |
|---|---|---|
| Core language | **Rust** (2024 edition) | Memory-safe, fast, one implementation for 5 platforms. Rejected: per-platform cores (5× the crypto bugs) and Go (bigger binaries, awkward mobile FFI). |
| Apple UI | **SwiftUI, Swift 6, macOS/iOS 26+** | Real Liquid Glass (`glassEffect`, `GlassEffectContainer`), `MenuBarExtra(.window)`, AutoFill extension memory limits, Secure Enclave. Rejected: Flutter/RN/Tauri on Apple (fake glass, heavier, worse AutoFill). |
| Android UI | **Kotlin + Jetpack Compose** | Credential Manager provider and AutofillService need native code. Uses Keylet tokens with an opaque/tonal treatment, no imitation glass (glass doesn't belong on Android). |
| Extension + Win/Linux UI | **Svelte 5 + Vite, plain CSS from tokens** | Tiny runtime (~10 KB). One component library serves the extension popup, the in-page menu and the Tauri app. |
| Win/Linux shell | **Tauri 2** | Uses the system webview, ~10 MB binary, Rust backend is literally `keylet-core`. Rejected: Electron (~150 MB RAM idle). |
| Storage | **SQLite (WAL) via rusqlite**. Every value encrypted except opaque IDs and clocks | Crash-safe and fast. Domains, titles and usernames are never readable on disk. |
| Transport | **iroh 1.0** for the home network + direct internet (QUIC, hole punching, dial by public key) · **Keylet Sync** (HTTPS/WebSocket drop box) when there is no direct path · **Bluetooth LE** for pairing only | Servers only ever see ciphertext. BLE is slow (KB/s), so it carries keys, not the vault. |
| Extension | **No vault and no keys in the browser**; native messaging to the Keylet app | The browser is the most attacked surface, so keeping secrets in the app shrinks it. Trade-off: the extension needs the desktop app installed. |
| Sync model | **Encrypted, signed op-log + field-level last-writer-wins on hybrid logical clocks** | Vault records are small and structured, so a full CRDT (Automerge/Loro) adds size and complexity for little gain. Concurrent password edits go to history, so nothing is lost. |
| Crypto libs | RustCrypto (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `p256`), `ed25519-dalek`, `x25519-dalek`, `hpke` (X-Wing), `x-wing`, `ml-kem`, `curve25519-dalek` (CPace), `zeroize` | Pure Rust, audited where possible. |
| Licence | **GPL-3.0-only** apps + core + extension, **AGPL-3.0-only** Keylet Sync, **MIT** design tokens | Same split as Bitwarden. Nobody can ship or host a closed fork. ADR 0002 |

---

## 5. Security design (summary; full spec in `docs/CRYPTO.md` + `docs/THREAT_MODEL.md`)

### 5.1 Key hierarchy
```
Master password ──Argon2id(per device: 256 MiB desktop / 64 MiB mobile; params in local header)──► Master Key
Master Key ──HKDF──► Local Unlock Key ──wraps──► Vault Key (random 256-bit)
Biometric unlock: Vault Key also wrapped by a Secure Enclave / Keystore / TPM-bound key
Vault Key ──wraps──► Item Key (random, one per item) ──XChaCha20-Poly1305──► item fields
AAD = vault_id ‖ item_id ‖ schema_version   (stops ciphertexts being swapped between items)
Device identity = Ed25519 (also its iroh EndpointId) + X25519/ML-KEM-768 hybrid for HPKE
Recovery Key = random 128-bit, shown once as the printable "Recovery Kit" (Vault Key is also sealed to a key derived from it; it opens the optional backup)
```

### 5.2 What leaves the device
- **Your master password never leaves the device.** Each device checks it locally to unlock the Vault Key. If you change it on one device, the change reaches your other devices sealed to each device's own key (HPKE). The new password then works everywhere, and Keylet Sync never sees anything it could crack.
- **To a new device you own:** the Vault Key travels only during in-person pairing (QR code → Bluetooth LE → PAKE, §6.1), or by HPKE from a device that is already trusted.
- **To Keylet Sync:** only op-log entries encrypted under keys made from the 256-bit random Vault Key and signed by the device. **The password-wrapped Vault Key never leaves the device;** a password change sends each device its new wrap key sealed to that device alone, inside the encrypted op-log (ADR 0003 §13). Even a full breach of Keylet Sync gives an attacker nothing to brute-force, unlike the LastPass 2022 breach.
- **To third parties:** nothing by default. Breach checks (HIBP k-anonymity) and website icons are opt-in. The default icon is a colourful monogram generated on the device.

### 5.3 Rules
- Versioned envelopes everywhere (crypto agility). PQ hybrid is used for every key sent between devices or people.
- `zeroize` on all secrets, `mlock` where the platform allows, no secrets in logs or crash reports, no analytics.
- Removing a device rotates the Vault Key and re-wraps item keys only (cheap). The removed device's EndpointId is blocked.
- Lost all devices *and* the master password? Use the Recovery Kit or Recovery Circle. Otherwise the data is gone, by design. Onboarding says this plainly.
- Fuzz every parser (imports, otpauth, CXF, sync messages) with `cargo-fuzz`. Property tests for merge. Test vectors shared across all FFI targets.
- Before 1.0: external audit (seek NLnet / OTF / Sovereign Tech Fund grants), reproducible builds, `SECURITY.md` + disclosure policy.

---

## 6. Sync and pairing

```
 Edit on Mac
    │
    ├─► 1. Home network: devices on the same Wi-Fi find each other and sync directly. Nothing leaves the house.
    ├─► 2. Direct over the internet (iroh hole punching): both devices online → device to device. Nothing stored.
    └─► 3. Keylet Sync: only for the devices steps 1–2 couldn't reach within ~30 s.
           Encrypted updates wait there until each device collects them, then they are deleted.
```

### 6.1 Pairing: QR code + Bluetooth (in person only)
1. The device being added (usually the desktop) shows a QR code containing a one-time 128-bit secret, its temporary public key and a Bluetooth service ID. The code expires after 2 minutes.
2. The phone scans it and then **advertises** over Bluetooth LE. The desktop **scans** and connects. (The phone is the peripheral and the desktop the central, because `btleplug` on Windows/Linux only supports the central role.)
3. Over that link the two devices run a PAKE handshake keyed by the QR secret. **Bluetooth's own pairing is not trusted**: its "Just Works" mode has no man-in-the-middle protection. Bluetooth is only a pipe, and all the security comes from the QR secret.
4. Both screens show the same 4 emoji. When the user confirms on both, the trusted device sends the Vault Key and the device list, and the new device's avatar pops into the constellation.
5. The vault itself then syncs over Wi-Fi, the internet or Keylet Sync. It's already encrypted, and Bluetooth is too slow for it.
6. **Fallback** for devices with no camera (Mac mini, desktop PCs) or no Bluetooth: type a 6-word code instead, using the same PAKE, over the local network. A **"Bluetooth only"** setting turns the fallback off for people who want the strictest mode.
7. **Extension ↔ app:** the first connection shows a matching code in the extension and in the app. The native-messaging manifest allows only Keylet's own extension ID.

### 6.2 Sync rules
1. Devices exchange version vectors → send the ops the other is missing → apply field-level LWW by HLC → compact into snapshots. Event-driven: no polling, and no network while locked unless "sync while locked" is on.
2. **The server only carries what the home network couldn't deliver.** After an edit, Keylet waits ~30 s for direct acknowledgements. Only devices that didn't acknowledge get the update through Keylet Sync.
3. **Modes** (chosen at pairing, changeable later): **Sync everywhere** (default) or **Sync only at home** (Keylet Sync is never contacted). The UI always shows "Last synced with iPhone: 2 h ago".
4. **iPhone/iPad:** sync when the app opens and when AutoFill opens. In "Sync everywhere", Keylet Sync also sends content-free push pings (APNs/FCM) so devices can catch up in the background when the OS allows.

### 6.3 Keylet Sync server
- **A drop box, not storage.** Encrypted update segments are deleted once every device has acknowledged them, or after 90 days.
- **No accounts.** The mailbox address and its access token are derived from the Vault Key and change whenever the key rotates. The server stores only a hash of the token. Every update is signed by the device that made it and checked by your other devices, so the server never sees device keys (CRYPTO §9.3).
- **Backup slot (optional):** the latest 2 encrypted backups, sealed to the Recovery Key. Reading one needs a token only the Recovery Kit can produce (CRYPTO §7).
- **Abuse limits:** ~50 MB cap per vault, no files (attachments go device to device only), proof-of-work to create a mailbox, rate limits per device key.
- **Privacy:** no IP logs, padded message sizes, and push pings that carry no content.
- **No web vault.** The website is marketing, the Keylet Send decrypt page and the sync API. A web vault would let a compromised server send code that steals master passwords.
- **Self-host:** one open-source Docker image, and the server address can be changed in Settings. If Keylet Sync ever goes away, devices keep their full vaults and home sync keeps working.
- **Cost:** updates are a few KB each, so ~$20–50/month should cover up to ~100k users (rough estimate, to be measured during the beta).

---

## 7. Design system: Blip's feel, Apple's polish

Skills that govern this section: `apple-design` (HIG + Liquid Glass checklist), `emil-design-eng` (motion and interaction), `impeccable` (PRODUCT.md, DESIGN.md, critique/polish passes).

### 7.1 Thesis
**One job:** get the right secret into the right field in under two seconds.
**What it's remembered by:** *the Pocket*, a small, friendly panel that is the same everywhere, plus the keylet motion when you save something.
**Mode:** Operate (impeccable). Precision and restraint. Personality lives in a few moments, not in every surface.

### 7.2 The Pocket (the same panel on every platform)
Mac menu bar dropdown · browser extension popup · Windows tray flyout · iPhone/Android home screen. ~360×560 pt on desktop, full width on phones.

```
 Compact (menu bar / extension / phone)        Regular (Mac / iPad / desktop window)
┌──────────────────────────────────┐          ┌──────────┬──────────────────┬─────────────────────┐
│ ⌕  Search Keylet…            ⚙︎   │ ← glass  │ ⌕ Search │ github.com       │  ◉ GitHub           │
├──────────────────────────────────┤          │          │ ◉ GitHub  · me@… │  username   me@…  ⧉ │
│ FOR THIS SITE · github.com       │          │ ★ Favs   │ ◉ GitLab  · me@… │  password   ••••  ⧉ │
│ ◉ GitHub        me@mail  ⧉ 🔑    │ ← opaque │ ⓘ Logins │ ◉ Gmail   · me@… │  passkey    ✓ saved │
├──────────────────────────────────┤  content │ 🔑 Passk.│ …                │  code  482 913 ◔ ⧉  │
│ ◉ Gmail         me@gmail  ⧉      │          │ ◔ Codes  │                  │  websites  github…  │
│ ◉ Bank          ••• 4242  ⧉      │          │ ▤ Cards  │                  │  notes …            │
│ ◔ AWS root      482 913  (ring)  │          │ ✎ Notes  │                  │                     │
│ …                                │          │ ─────── │                  │  History · Share    │
├──────────────────────────────────┤          │ 📱 Devices│                  │                     │
│  Vault   Codes   Generate  Devices│ ← glass │ 👥 People │                  │                     │
└──────────────────────────────────┘          └──────────┴──────────────────┴─────────────────────┘
```
- **Devices tab = the Blip moment:** your devices as round avatars with live status dots ("MacBook · synced just now", "Pixel · offline 2h"). Tap ＋ to pair with a QR code + Bluetooth. Drag an item onto a person (v1) to share it.
- Search is focused on open on desktop. Type → ↑↓ → ⏎ copies the password, ⇧⏎ the username, ⌥⏎ the code, ⌘⏎ opens and fills.
- Mac menu bar: the HIG prefers a menu over a popover for a menu bar extra, unless the feature is too complex for a menu. Search + list + codes is too complex, so a window-style `MenuBarExtra` is justified. The user turns the icon on or off in Settings (offered during setup). A Dock menu and a global shortcut (⇧⌥Space, configurable) do the same job when the icon is hidden. *(HIG `the-menu-bar.md › Menu bar extras`)*

### 7.3 Liquid Glass rules (from `apple-design/references/hig/liquid-glass.md`)
- Glass **only on the functional layer**: search bar, tab bar, toolbars, sheets, the panel chrome. Item rows and cards stay opaque.
- Colour lives in the **content layer** (site monograms, item colours), so the glass picks it up. Labels on glass stay monochrome. At most one tinted primary action per view.
- Use system components first (they adopt glass automatically). Custom glass via `glassEffect(.regular)` grouped in a `GlassEffectContainer`.
- Reduce Transparency → opaque fallback. Increase Contrast → stronger fills and borders. Reduce Motion → no morphing.
- Web/Tauri: the native window material (`window-vibrancy`) where possible. Inside the webview, `backdrop-filter: blur(24px) saturate(1.4)` on the few chrome surfaces only, with `prefers-reduced-transparency` / `prefers-contrast` fallbacks.
- Android: tonal surfaces, no imitation glass.

### 7.4 Tokens (start point; contrast measured against WCAG)
> **Superseded by the design round.** The final values (in-glass inks and status colours, glass recipe, monogram hues, radii, motion, type ramp) live in `DESIGN.md` and `design/tokens.json`, generated by `tools/gen-tokens.mjs` and checked by `tools/check-contrast.mjs`. This table is the Phase 0 starting point.

| Role | Light | Dark | Contrast |
|---|---|---|---|
| `paper` (surface) | `#F7F7FA` | `#0F1014` | — |
| `ink` (primary text) | `#14161C` | `#ECEEF3` | 16.9:1 · 16.4:1 |
| `ink-2` (secondary) | `#5A6070` | `#A3A9B7` | 5.9:1 · 8.1:1 |
| `lining` (brand / primary action, the colour of a jacket's silk lining) | `#5B45E0` (white text 6.2:1) | `#9D8FFF` (ink text 7.1:1) | as text on paper: 5.8:1 · 7.1:1 |
| `ok` (copied / synced) | `#16794A` | `#4ADE96` | 5.1:1 · 11.0:1 |
| `warn` (code expiring, weak) | `#9A5B00` | `#FFB547` | 5.1:1 · 10.8:1 |
| `danger` (delete, breached) | `#C62E3A` (white text 5.5:1) | `#FF7A80` | 7.6:1 dark |

- **Monogram palette:** 8 saturated hues for site avatars, picked by hashing the domain. This is the playful, Blip-like colour, and it stays in the content layer.
- **Type:** SF Pro for UI. **SF Pro Rounded** for titles, empty states and TOTP digits (friendly, Blip-ish). SF Mono for secrets. Web: `system-ui` and `ui-monospace`, plus a ~20 KB subset of a rounded display face for titles only. Android: system font with a rounded display weight.
- **Shape:** continuous corners (squircles). Radius 10 for rows, 16 for cards, 24 for sheets and the panel. Hit targets: 44 pt mobile, 28 pt desktop minimum.
- **Icons:** SF Symbols on Apple, Material Symbols on Android, one Iconify set on web (`better-icons`), all at the same visual weight.
- `design/tokens.json` is the single source → `tools/gen-tokens.mjs` (a small script instead of Style Dictionary) generates `KeyletTokens.swift`, `KeyletTokens.kt` and `tokens.css`.

### 7.5 Motion (Emil's rules)
- **Things used 100+ times a day don't animate:** opening the panel with the shortcut, keyboard navigation, search filtering. They appear instantly, like Raycast.
- **Copy feedback:** the icon morphs into a checkmark (150 ms ease-out, `cubic-bezier(0.23,1,0.32,1)`) + light haptic on iOS. No toast.
- **Popovers and menus** scale from 0.96 + fade, starting from their trigger (never from `scale(0)`). Under 200 ms.
- **Sheets and drags:** springs (`duration 0.4, bounce 0.15`), interruptible, with momentum dismissal (`gestures` skill).
- **Signature, used once and on purpose:** **the Keylet**. When you save a new item, the card folds into the pocket and the list makes room (one orchestrated motion, ~350 ms spring; `choreograph` skill). Reduce Motion turns it into a crossfade.
- **Pairing:** the new device's avatar pops into the constellation (rare, first-time, so it can be a little delightful).
- **TOTP ring:** linear drain (constant motion). It turns to `warn` for the last 5 s. Runs only while visible.

### 7.6 Accessibility and copy
- Dynamic Type up to AX5. VoiceOver/TalkBack labels on every icon-only control. Full keyboard use on desktop. WCAG 2.2 AA on web (`accessibility` skill).
- Secrets are read out character by character on request ("capital A, digit 4, symbol hash").
- Copy is warm and plain: "Copied. Clears in 30 seconds." · "Saved and locked away." · "Can't reach your iPhone. It'll catch up next time it's online." No error codes in the UI.
- RTL-safe layouts from day one (leading/trailing, never left/right). v0.1 ships in English only; more languages come with v1.0.

---

## 8. Performance budgets (CI fails the build if one is exceeded)

| Target | Budget |
|---|---|
| macOS app, idle, locked | < 35 MB RSS, 0 % CPU, 0 timers/wakeups |
| Menu bar panel open (warm) | < 50 ms to first frame, search < 5 ms at 10 000 items |
| Unlock (Argon2id) | < 600 ms on 2020-era hardware (params tuned per device class, stored in the header) |
| iOS AutoFill extension | < 40 MB peak with Face ID unlock (a password unlock may peak near 75 MB, under the ~120 MB system cap), < 300 ms to list matches |
| Chromium extension | popup JS < 120 KB gz, no WASM (the vault stays in the app), content script < 25 KB with the inline menu lazy-loaded, service worker idle (no timers, no polling) |
| Android | APK < 15 MB, no idle wakeups |
| Windows/Linux (Tauri) | installer < 15 MB, idle < 60 MB RSS |
| Sync | 0 network while idle (event-driven), < 2 KB per edited item |

Measured with: Instruments + XCTest metrics, the Chrome extension size check and Lighthouse on the popup, Android Macrobenchmark, `tools/budgets.ts` in CI.

---

## 9. Repository layout (monorepo)

```
keylet/
├─ core/                    Rust workspace
│  ├─ keylet-crypto/  keylet-vault/  keylet-store/  keylet-sync/  keylet-pair/
│  ├─ keylet-otp/  keylet-gen/  keylet-import/  keylet-passkey/
│  ├─ keylet-ffi/ (UniFFI → Swift/Kotlin)   keylet-ble-desktop/ (btleplug)
│  └─ fuzz/  vectors/ (shared test vectors)
├─ apple/                   Xcode: KeyletKit (SPM wrapper), Keylet (iOS+iPadOS+macOS),
│                           KeyletAutoFill (credential provider), KeyletWidgets, KeyletWatch
├─ android/                 app/, credential-provider/, autofill/
├─ web/                     pnpm workspace
│  ├─ ui/                   shared Svelte components + tokens.css
│  ├─ extension/            Chromium MV3, talks to the app via native messaging
│  └─ desktop/              Tauri 2 shell (Windows, Linux)
├─ server/                  Keylet Sync (drop box + push pings + iroh relay), Dockerfile
├─ PRODUCT.md               product truth (repo root, impeccable convention)
├─ DESIGN.md                design system (repo root, impeccable convention)
├─ design/                  tokens.json, prototypes/pocket (visual reference), icons/, app-icon/
├─ docs/                    THREAT_MODEL.md, CRYPTO.md, SYNC.md, adr/0001-…md
└─ tools/                   budgets, release, reproducible-build scripts
```

---

## 10. Roadmap

> **Current build order (2026-12-22):** [docs/plans/2027-roadmap.md](docs/plans/2027-roadmap.md). The phases below stay as the full scope and history.

Each step lists its tier (per `lean-run`: **haiku** = scout/read, **sonnet** = build/check, **opus** = design/security calls) and a done-check. Rough estimates assume one developer working with AI help.

### Phase 0 — Foundations (≈ 2 weeks)
- [x] **0.1 Name check** — Keylet / Kept / Psst against stores, domains and GitHub. *haiku* · Done: `docs/adr/0001-name.md`. Keylet kept provisionally; a macOS menu bar manager is also called Keylet. **Trademark search + keep/rename call due before Phase 5.5.**
- [x] **0.2 Product + design brief** — `PRODUCT.md` + `DESIGN.md` (repo root) + `.impeccable/design.json`. DESIGN.md was written by impeccable's documenter from the reviewed build. *opus* · Done: the finish review (HIG glass, accessibility and touch rules) ended in **ship**. The full `apple-design` review runs on the native SwiftUI build in Phase 2.5.
- [x] **0.3 Threat model + crypto spec** — `docs/THREAT_MODEL.md`, `docs/CRYPTO.md` (draft 1). *opus* · Done: every key, envelope and message specified. The 6 open questions were closed on 2026-11-16 (CRYPTO §14, draft 2).
- [x] **0.4 Clickable prototype** — `prototype` skill: 3 genuinely different takes on the Pocket (compact) + Devices tab in HTML. Pick one. *sonnet* · Picked: **Focus + Liquid glass** (round 1: List / Tiles / Focus; round 2: Focus / Frosted / Liquid). Reference kept at `design/prototypes/pocket/index.html`. Direction contract in `.impeccable/surfaces/`. Done: finish review → fix (8 findings) → 2 verdict passes → **ship**. Legibility ≥ 4.62:1 on every wallpaper. DESIGN.md written.
- [ ] **0.5 Spikes (time-boxed, 1 day each)** — (a) iroh endpoint in Swift via UniFFI + QR → Bluetooth → PAKE pairing between an iPhone and a Mac (and a Windows PC via btleplug), plus the iroh checks in CRYPTO §14 Q3 (a dial with no address lookup; whether the EndpointId shows in a packet capture); (b) `MenuBarExtra(.window)` with glass chrome + global shortcut; (c) a Chrome MV3 page passkey create/get through a MAIN-world shim; (d) a passkey in the macOS credential provider, with its memory limit measured (iPhone: confirm 32 MiB Argon2id fits; macOS: find the limit) (CRYPTO §14 Q4). Needs: your Apple Developer team ID (AutoFill entitlement), an iPhone with a cable, and Bluetooth on the Mac. *sonnet* · Done: each spike has a README with go/no-go.
- [x] **0.6 Monorepo + CI** — layout from §9, GitHub Actions (Rust fmt/clippy/test, Swift test, tokens + contrast, pnpm build), budget checks stubbed. *sonnet* · Done: every check passes locally (11 crates, 4 Swift tests, 24 contrast pairs, web build). The first GitHub run happens on the first push (no remote yet).

### Phase 1 — Core (≈ 4–5 weeks)
> **Milestone A, a walking skeleton (started 2026-11-16).** A thin slice through every layer before thickening any of them:
> - **Core:** `keylet-crypto` (symmetric parts), `keylet-vault`, `keylet-store`, `keylet-otp` and `keylet-gen`.
> - **Bridge:** UniFFI → XCFramework → `KeyletKit`.
> - **Apps:** a macOS menu-bar app and an iOS app, built from `apple/project.yml` with XcodeGen.
>
> Out of scope:
> - X-Wing/HPKE, CPace, sync, Recovery Kit, Touch ID/Face ID and AutoFill. The last two need the Apple Developer team ID.
> - Vaults made in Milestone A are for development only.
>
> **Progress (2026-11-17):**
> - ✅ Core slice: crypto, store, vault, otp and gen (70 Rust tests).
> - ✅ UniFFI bridge + KeyletKit `VaultService`.
> - ✅ macOS app: menu-bar Pocket + vault window, built and smoke-tested with demo data.
> - ✅ iOS app: builds for simulator and device; not yet run (no simulator runtime or device).
> - ✅ 2.2 Pocket as NSStatusItem + NSPanel, with ⌥⇧Space; it fits its content.
> - ✅ Recovery Key: X-Wing/HPKE sealing (draft-11 + HPKE vectors pass) + kit UI.
- [ ] **1.1 `keylet-crypto`** — key hierarchy, envelopes, HPKE hybrid, zeroize. *opus designs / sonnet builds* · Done: test vectors pass in Rust, Swift and Kotlin.
  - *Progress 2026-11-21:* Swift checks the shared vectors with CryptoKit and test-only helpers, not through the core (`SharedVectorTests`: HKDF labels, envelopes with HChaCha20, wrap-pw, padme, X-Wing draft-11, HPKE X-Wing 0x647A, Recovery Key); Argon2id and CPace stay Rust-only (no platform primitive). Still open: the Kotlin half (Android session).
- [ ] **1.2 `keylet-vault` + `keylet-store`** — item model (all §3.1 M types), encrypted SQLite, trash, history, in-memory search index. *sonnet* · Done: 10 000-item benchmark meets §8.
- [x] **1.3 `keylet-otp` + `keylet-gen`** — TOTP/HOTP (RFC 6238/4226 vectors), generator, passphrase, zxcvbn. *sonnet* · Done: RFC vectors pass. Generator output passes statistical sanity checks. *(2026-11-21: met — `keylet-otp` RFC 4226 App. D + RFC 6238 App. B tests; `keylet-gen` chi-square + range tests.)*
- [ ] **1.4 `keylet-passkey`** — software WebAuthn authenticator (ES256, EdDSA), attestation "none", sign counter policy, `user.id` handling. *opus reviews / sonnet builds* · Done: passes the webauthn.io + passkeys.dev conformance flows in a test harness.
  - *Progress 2026-11-20 (1.4a):* `core/keylet-passkey`: ES256/EdDSA authenticator, attestation "none", counter 0, BE/BS set, RP-ID check against the origin with the full PSL, cross-origin only with consent, PKCS#8 record format (CRYPTO §12). `tools/passkey-conformance/run.sh`: registration + sign-in accepted by @simplewebauthn/server and py_webauthn (webauthn.io's library). *1.4b:* passkeys are stored as login field 22 (ADR 0003 §4); the vault, FFI and KeyletKit have candidates / register / assert / remove; Swift test verifies with CryptoKit. *1.4c:* a read-only passkey row on the login (site + account) on iOS and the Mac. Still open: the platform providers (Apple waits on the team ID; Android 5b).
- [x] **1.5 `keylet-import` (M set) + export** — Bitwarden JSON/CSV, Chrome CSV, Apple CSV; `.keylet`, Bitwarden JSON, CSV. *sonnet* · Done: round-trip tests with fixture files, plus fuzzing for 1 h with no crashes.
  - *Progress 2026-11-20 (1.5a):* `core/keylet-import` reads Bitwarden JSON/CSV (incl. passkeys), Chrome/Edge/Brave, Firefox and Apple Passwords CSV; exports Bitwarden JSON and CSV; fixture + round-trip tests and proptest no-panic tests. *1.5b:* the `.keylet` encrypted archive (CRYPTO §11; export password policy enforced in core; import KDF cap). *1.5c (2026-11-20):* FFI (`read_import_file`, `import_commit`, `export_to_file`) and Import/Export screens on iOS and the Mac (CRYPTO §11: every export re-checks the master password in core; core writes the file 0600; imports never overwrite a passkey). *1.5d:* password-protected Bitwarden JSON (CRYPTO §11), in the apps like a `.keylet` file. *2026-11-21:* `core/fuzz` (cargo-fuzz, outside the workspace): `detect`, `import`, `import_with_password`, `import_keylet`; the password targets also seal fuzzed plaintext into valid protected-Bitwarden / `.keylet` files (cheap fixed password; the `.keylet` side uses the insecure test KDF, fuzz-only) and assert a right password never reads as wrong. 1 h each in parallel (`core/fuzz/run.sh`): 8.6 M / 6.2 M / 2.2 M / 7.3 M runs, no crashes. The owner chose the Node fixtures (`tools/bitwarden-fixtures`) over a file exported by Bitwarden itself.
- [x] **1.6 FFI** — UniFFI bindings + `KeyletKit` Swift package + Kotlin library. *sonnet* · Done: a Swift test and a Kotlin test unlock a vault and read an item. *(2026-11-21: met — Swift `VaultServiceTests.createLockUnlockReadBack`, Kotlin `CoreSmokeTest.createUnlockAndRead` (+ instrumented twin).)*

### Phase 2 — macOS app + menu bar (≈ 5 weeks)
- [ ] **2.1 App shell** — SwiftUI multiplatform target, onboarding (create vault, Recovery Kit, menu bar opt-in), lock/unlock with Touch ID through a Secure Enclave–wrapped key. *sonnet + `write-swift`* · Done: cold launch to unlocked < 1 s.
- [ ] **2.2 The Pocket in the menu bar** — `MenuBarExtra(.window)`, glass chrome, search-first, keyboard navigation, copy with concealed clipboard + auto-clear. *sonnet* · Done: §8 menu bar budgets met in Instruments.
- [ ] **2.3 Full window** — `NavigationSplitView` (sidebar · list · detail), item editor, generator, Codes, trash, settings window. *sonnet* · Done: every command is reachable from the menu bar menus (HIG).
  - *Progress 2026-11-21 (2.3a):* Mac menu bar commands for the window actions: Item menu (Edit ⌘E, Copy Username ⌥⌘C / Password ⇧⌘C / One-Time Code ⌃⌘C through the core copy path, Move to Trash ⌘⌫ (off while the search field is focused), Restore, Delete Forever… ⌥⌘⌫); Vault menu adds Import…, Export…, Change Master Password…, Recovery Kit…, Empty Trash… (new, with confirmation; also a Trash toolbar button). Selection reaches the commands through `focusedSceneValue`. *2.3b:* a Codes section in the window (live codes, core copy path), a Password Generator sheet (toolbar + Vault › Password Generator… ⌥⌘G, reusing the Pocket's generator), and View › Logins ⌘1 / Codes ⌘2 / Trash ⌘3. Still open: `testMacMenuCommands` and `testMacCodesAndGenerator` are written but not yet run (Mac UI runs need the owner); then a final menu audit against the Done check.
- [ ] **2.4 AutoFill extension (macOS)** — passwords, passkeys, one-time codes. App Group + keychain sharing. *sonnet* · Done: autofill works in Safari + Chrome + a native app login.
- [ ] **2.5 Design passes** — `apple-design` review → `emil-design-eng` / `review-animations` → `impeccable polish` → `break-ui` worst-case data. *opus reviews / sonnet fixes* · Done: no Critical/High findings remain.

### Phase 3 — Sync + pairing (≈ 5 weeks) → *internal alpha*
> **Progress (2026-11-17):** design pass in `docs/adr/0003-sync-engine.md` (device keys, the op-log and its validity rules, the field-model CRDT, compaction, the migration plan, pairing message bytes).
> - ✅ `keylet-crypto` device keys: Ed25519 DSK/NSK and X-Wing DKSK.
> - ✅ `keylet-cbor`, split out of `keylet-vault`.
> - ✅ `keylet-sync` engine; the 3.1 property tests pass.
> - ✅ `keylet-pair` core: CPace passes the draft-21 vectors, plus the §8.4 state machine over an in-memory pipe.
>
> Still to do:
> - Wire `keylet-sync` into the vault and store (ADR §8 migration).
> - VK rotation.
> - BLE, iroh and on-device pairing, which need an iPhone and the team ID.
- [x] **3.1 `keylet-sync`** — op-log, HLC, version vectors, LWW merge, compaction. *opus designs / sonnet builds* · Done: property tests show 3 devices with random edits and partitions converge with no data loss. *(2026-11-21: met — `core/keylet-sync/tests/convergence.rs`: 3 writers, random edits, partitions and compaction; asserts byte-identical convergence, agreement with a reference fold, and no lost write except LWW-superseded ones.)*
- [ ] **3.2 `keylet-pair`** — QR code + Bluetooth LE + PAKE pairing, emoji confirmation, 6-word fallback, device list, removal + key rotation. *opus* · Done: Mac ↔ iPhone pairing works with Wi-Fi off. A man-in-the-middle test on the Bluetooth link fails.
- [ ] **3.3 Transport** — iroh endpoints, home-network discovery (broadcasts random IDs, never device names), direct internet, only syncs when there's something to send. *sonnet* · Done: an edit reaches a device on the same Wi-Fi in < 1 s with zero server traffic. 0 traffic while idle.
- [ ] **3.4 Keylet Sync server** — drop box (delete after every device acknowledges, or after 90 days), device-key signatures, the 30 s "home network first" grace period, content-free APNs/FCM pings, rate limits, proof-of-work. *opus designs / sonnet builds* · Done: a Mac and an iPhone that are never online together still converge, and the server holds 0 bytes once both have acknowledged.
- [ ] **3.5 Devices tab** — the Blip-like constellation, status, pair flow animation. *sonnet + `choreograph`* · Done: passes the `apple-design` review.
  - *Progress 2026-11-19:* device list (this device first, others with Up to date / Waiting to sync and warnings, a Removed group) on the iOS Devices tab and the Mac Pocket; remove = master password, then removal + key rotation, then a prompt sync (ADR 0003 §13). Names are sealed in the core. UI tests + audits on both. *2026-11-19 (later):* the constellation (`DeviceConstellation`): this device in the centre, the others on an orbit, state by connector pattern (solid / even dash / long-short dash) and badge shape (check / hollow ring / exclamation), one VoiceOver element ("Device map"), capped Dynamic Type scaling, no motion under Reduce Motion, no materials; device hues come from six of the eight monogram hues, distinct per screen; overflow keeps warnings visible. `apple-design` review: ship after fixes, fixes applied. A lock closes the remove step (UI tests on both). Still open: pair flow and its animation ("Add a device" is disabled until pairing ships).
- [ ] **3.6 Server deploy** — 1 region, monitoring, self-host Dockerfile + guide. *sonnet* · Done: health check is public. Self-hosting tested with a changed server address.
  - *Progress 2026-11-18:* self-host half done: `server/Dockerfile` (distroless, non-root, 54 MB) + `docs/SELF_HOSTING.md`; tested on a changed address (127.0.0.1:18787). Hosted region + monitoring wait on the owner.

### Phase 4 — iPhone + iPad (≈ 4 weeks)
- [ ] **4.1 iOS app** — shared SwiftUI, tab bar (Vault · Codes · Generate · Devices), camera QR, Face ID, sync when the app or AutoFill opens. *sonnet* · Done: the same flows as macOS pass UI tests.
  - *Progress 2026-11-18:* `KeyletiOSUITests` (XCUITest, Simulator, no team ID) covers onboarding + Recovery Kit, hero + code, copy, add + search, detail, Codes/Generate tabs, lock/unlock, change password (8 tests). Still open: camera QR, Face ID, AutoFill-triggered sync. *2026-11-19:* Devices tab added (list + remove; see 3.5).
- [ ] **4.2 iOS AutoFill extension** — passwords, passkeys, one-time codes. *sonnet* · Done: §8 extension budget met. Works in Safari + apps.
- [ ] **4.3 Credential Exchange (CXP)** import/export on iOS. *sonnet* · Done: passkeys move from Apple Passwords into Keylet and back.
- [ ] **4.4 Accessibility pass** — Dynamic Type AX5, VoiceOver, Reduce Motion/Transparency. *sonnet* · Done: Accessibility Inspector audit is clean.
  - *Progress 2026-11-18:* iOS: 12 `performAccessibilityAudit` screens (incl. AX5) clean with narrow, reasoned filters; VoiceOver pass done (one element per field, spoken codes, headers; `VoiceOverTests`); Reduce Motion/Transparency gated in code (no Simulator setting changes). Mac: `KeyletMacUITests` 7 flows + 7 audits all pass (isolated defaults via `--defaults-suite`); one element-less parent/child audit issue still UNVERIFIED.

### Phase 5 — Chromium extension (≈ 5 weeks) → **v0.1 public beta (MVP)**
- [ ] **5.1 Extension shell** — MV3, Svelte 5 Pocket popup from `web/ui`, native messaging to the Keylet app (no vault in the browser), matching code on first connection. *sonnet + `design-taste-frontend`* · Done: popup budgets met. With the app closed, the extension shows "Open Keylet to unlock".
- [ ] **5.2 Autofill** — field detection, inline menu (lazy), ⇧⌘L, save/update prompts, cards/identities, phishing guard. *sonnet* · Done: passes a 50-site fill test list (logins, multi-step, iframes, SPAs).
- [ ] **5.3 Passkeys in the browser** — MAIN-world `navigator.credentials` shim, with a fall-through to the browser/OS if the user prefers. *opus reviews / sonnet builds* · Done: create + sign-in on webauthn.io, github.com, google.com.
- [ ] **5.4 Unlock flow** — unlocking the app unlocks the extension and locking either one locks both. Touch ID / Windows Hello prompts come from the app. *sonnet* · Done: unlocking the Mac unlocks the extension.
- [ ] **5.5 Store release** — Chrome Web Store + Edge Add-ons, privacy policy ("we collect nothing"). *haiku* · Done: listing is live.
- [ ] **5.6 MVP gate** — `security-review` + `code-review high` on core and crypto, threat model re-check, TestFlight + notarised Mac build. *opus* · Done: no open High findings.

### Phase 6 — Android (≈ 6 weeks)
- [ ] **6.1** Compose app on the Keylet tokens (tonal, not glass), biometric unlock (Keystore). *sonnet*
- [ ] **6.2** Credential Manager provider (passkeys + passwords) + AutofillService. *sonnet*
- [ ] **6.3** Sync via iroh + Keylet Sync, FCM pings, WorkManager. QR + Bluetooth pairing. CXP import/export. *sonnet*
- Done: a passkey created on iPhone signs in on Android Chrome. Play internal testing is live.

### Phase 7 — Windows + Linux (≈ 5 weeks)
- [ ] **7.1** Tauri 2 shell with the Pocket as a tray flyout + full window, `window-vibrancy` (Mica/Acrylic on Windows). *sonnet*
- [ ] **7.2** Windows Hello unlock, Windows 11 passkey plugin provider, clipboard-history exclusion. *sonnet; opus reviews*
- [ ] **7.3** Linux: Secret Service / polkit unlock, AppImage + Flatpak, tray via StatusNotifier. *sonnet*
- Done: §8 desktop budgets met. The extension unlocks through the desktop app on both OSes.

### Phase 8 — v1.0 features (≈ 8 weeks)
- [ ] Sharing + People (shared vaults, HPKE to member identities, drag-to-share like Blip).
- [ ] Keylet Send (fragment-only links + a static decrypt page on GitHub Pages).
- [ ] Recovery Circle (Shamir k-of-n of the Recovery Key).
- [ ] Remaining importers (§3.5), KDBX export, authenticator migrations.
- [ ] Vault Health + opt-in breach checks.
- [ ] SSH agent, multi-vault, attachments (synced device to device), optional encrypted backup (if approved, §13).
- [ ] RTL + localisation (EN, AR, ES, FR, DE, PT, JA… community-driven).
- Done: feature parity table (§3) is fully ✓ for every **1** item.

### Phase 9 — Hardening + launch (≈ 4 weeks + audit lead time)
- [ ] External security audit, fix everything, publish the report.
- [ ] Reproducible builds, signed releases, `SECURITY.md`, bug-bounty page.
- [ ] Website + docs, launch video (`ultrademo`), App Store / Play / Web Store listings.
- Done: v1.0 released, audit public.

**Later:** Safari + Firefox extensions, Apple Watch / Wear OS codes, widgets/controls, CLI + `keylet run`, Raycast extension, travel mode, App Intents.

---

## 11. Skills map: which skill, when

| Skill | Used for | Phase |
|---|---|---|
| `lean-run` | Execution loop: scout → plan → builder → checker → HANDOFF.md | all |
| `apple-design` | HIG review of every Apple screen, the Liquid Glass checklist, menu bar extra, app icon review | 0, 2, 3, 4, 7 |
| `emil-design-eng` | Interaction/motion decisions, Before/After review tables | 2–7 |
| `impeccable` | `init` (PRODUCT.md), `shape` (Pocket), `critique`, `audit`, `polish`, `harden`, `onboard`, `clarify` | 0, 2, 4, 5, 9 |
| `prototype` | 3 variants of the Pocket and the Devices tab to choose from | 0 |
| `design-taste-frontend` | Taste pass on the Svelte UI (extension, Tauri) | 5, 7 |
| `write-swift` | Swift 6 concurrency, Swift Testing, API design in KeyletKit and the apps | 2, 4 |
| `animate`, `choreograph`, `gestures`, `transitions-polish` | The keylet motion, pairing pop, sheets and swipe actions | 2, 3, 4 |
| `review-animations`, `improve-animations`, `find-animation-opportunities` | Motion audits before each release | 2, 5, 9 |
| `accessibility` | WCAG 2.2 audit of the extension + desktop web UI | 5, 7 |
| `break-ui` | Worst-case data: 300-char titles, emoji, RTL, 10 000 items, empty vault | 2, 5 |
| `better-icons`, `pick-ui-library` | Web icon set, virtualised list + command menu libraries | 5 |
| `security-review`, `code-review` | Every PR touching core, crypto, sync, autofill | all |
| `graphify` | Knowledge graph of the codebase once it's big | 3+ |
| `ultrademo` / `slideshow` | Launch video and pitch deck for grants | 9 |

---

## 12. Costs and sustainability (free for users)

| Item | Cost |
|---|---|
| Apple Developer Program | $99 / year |
| Google Play | $25 once |
| Chrome Web Store | $5 once · Edge free |
| Keylet Sync server + relay (2–3 small VPS) | ~$20–50 / month up to ~100k users (estimate) |
| Domain | ~$15 / year |
| External audit | $15k–40k → apply to **NLnet**, **Open Technology Fund**, **Sovereign Tech Fund** and GitHub Sponsors |

No paid tier. Optional donations. Keylet Sync deletes updates once they are delivered and never holds files, so costs grow slowly with users.

---

## 13. Risks and open questions

| Risk | Mitigation |
|---|---|
| Crypto/sync bug = data loss or leak | Small audited libraries, a spec before code, shared test vectors, fuzzing, property tests, an external audit before 1.0, version history on every item |
| Devices that are never online together, or "home only" devices that rarely meet | Keylet Sync drop box in "Sync everywhere". "Last synced" is shown per device in "home only" |
| User forgets the master password | Recovery Kit (shown once in onboarding) unlocks any of their devices. Recovery Circle in v1 |
| Every device is lost | Optional encrypted backup sealed to the Recovery Key (off by default, offered at setup). With backup off, the data is gone by design, and setup says so |
| Recovery Kit stolen (Kit + Keylet Sync = vault, if backup is on) | "Store it like a passport" at setup, rotate any time, Recovery Circle in v1 (THREAT_MODEL §5.5) |
| Name clash with the "Keylet" macOS menu bar manager | ADR 0001: trademark check and keep/rename call before Phase 5.5; store name "Keylet Passwords" |
| iOS background limits slow sync | Sync when the app or AutoFill opens, plus content-free push pings from Keylet Sync |
| Devices with no camera or no Bluetooth can't pair the strict way | 6-word code over the local network (same PAKE). A "Bluetooth only" setting for strict users |
| The extension needs the desktop app, so no Chromebook or extension-only users | Accepted trade-off for keeping secrets out of the browser |
| Extension passkey shim conflicts with the browser/OS passkey UI | Always offer "Use device/browser instead"; per-site setting; spike in Phase 0 |
| Scope creep (Bitwarden took years) | Strict phases with done-checks. The MVP is Mac + iPhone + Chrome only |
| Store review (AutoFill entitlement, extension permissions) | Request minimal permissions, have a clear privacy policy, use standard entitlements |
| Copying Blip too closely | Take the principles, not the assets. Own palette, icon and motion signature |
| Keylet Sync abuse, cost, outage, or the project ending | No accounts, size caps, proof-of-work, rate limits. Devices keep full vaults. Self-host image + changeable server address |

**Answered (2026-11-16):** name Keylet kept provisionally (ADR 0001) · optional encrypted backup: yes, off by default · launch audience: everyday switchers · v0.1 language: English only.

Also answered: licence = GPL-3.0 apps + core, AGPL-3.0 Keylet Sync, MIT design tokens (ADR 0002).

**Still open**
1. **Platform order** (decided 2026-11-16): Mac and iPhone first, then Chrome → Android → Windows/Linux.
2. **Pocket direction**: pick one of the three prototypes (Phase 0.4).
3. **Contributor terms**: CLA vs. GPLv3 §7 app-store permission, decided before the first outside contribution (ADR 0002).

---

## 14. Decisions log (becomes `docs/adr/`)
1. Rust core shared via UniFFI. 2. Native SwiftUI on Apple, Compose on Android, Svelte 5 + Tauri 2 elsewhere. 3. The vault lives only on devices. Sync order: home network → direct internet (iroh) → Keylet Sync drop box (deleted after delivery). No iCloud/Drive mailboxes. 4. Field-level LWW on HLC over a signed op-log instead of a full CRDT. 5. Password-wrapped keys never leave the device. 6. Per-item keys (cheap rotation and sharing). 7. PQ-hybrid HPKE for every key exchange between devices or people. 8. Glass only on chrome, colour in content. 9. Keyboard-triggered UI never animates. 10. GPL-3.0 apps + AGPL-3.0 server + MIT tokens, free forever, no telemetry. 11. Pairing happens in person: QR code + Bluetooth LE + PAKE, and Bluetooth's own pairing is not trusted. 12. The extension holds no vault; it talks to the app via native messaging. 13. No web vault. 14. Optional encrypted backup on Keylet Sync, sealed to the Recovery Key, off by default. 15. Launch audience: everyday switchers. 16. v0.1 ships in English only, with RTL-safe layouts. 17. Keylet Sync authenticates with a mailbox token derived from the Vault Key, so the server never sees device keys.
