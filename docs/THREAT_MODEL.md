# Keylet — Threat Model

- **Version:** draft 1 (Phase 0.3), 2026-11-16
- **Status:** Design-time model. Revisit at the MVP gate (Phase 5.6) and before the external audit (Phase 9).
- **Companion:** `docs/CRYPTO.md` (the mechanisms named here, with § references)

## 1. What we protect

| Asset | Why it matters |
|---|---|
| **Vault contents**: passwords, passkey private keys, TOTP secrets, cards, notes, identities | The whole point |
| **Vault Key (VK)** and item keys | Unlock everything |
| **Master password** | Often reused elsewhere by users, and unlocks the local vault |
| **Recovery Key (RK)** | Reads the backup, recovers the vault |
| **Device keys** (signing, KEM, transport) | Impersonate a device, receive sealed keys |
| **Metadata**: which sites you have accounts on, item counts, edit times, device count, IP addresses, push tokens | Reveals your life even without passwords |
| **Integrity**: the right password for the right site; no silent changes, rollbacks or deletions | A swapped password or a phishing fill is as bad as a leak |

## 2. System and trust boundaries

```
┌──────────────────────── User's device ────────────────────────┐
│  Keylet app (unlocked: VK in memory)                            │
│   ├─ AutoFill / Credential Manager / Windows passkey plugin   │  ← OS-mediated, same trust
│   ├─ local DB (envelopes only) + OS keystore (device keys)    │
│   └─ native-messaging socket  ◄── Browser extension (no vault)│  ← boundary B1
└─────────┬───────────────┬───────────────────────┬─────────────┘
          │ BLE (pairing) │ home network / internet (iroh QUIC)
          │  boundary B2  │  boundary B3
          ▼               ▼
     other devices   ┌──────────────────────────┐   ┌──────────────┐
                     │ Keylet Sync (drop box,     │──►│ APNs / FCM   │  boundary B5
                     │ backups, relay) B4       │   └──────────────┘
                     └──────────────────────────┘
Distribution: GitHub → CI → App Store / Play / Web Store / direct downloads   boundary B6
Web pages the user visits (autofill + passkeys)                               boundary B7
```

**Trusted:** the OS kernel and keystore/Secure Enclave on an uncompromised device, the platform CSPRNG, the audited crypto crates, and the user (within reason).
**Not trusted:** every network, Keylet Sync and its operators (us), relays, push services, web pages, other extensions, nearby Bluetooth devices, and files being imported.

## 3. Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | Network attacker | Passive or active on Wi-Fi/LAN/internet: sniff, inject, MITM, replay |
| A2 | **Malicious or compromised Keylet Sync** (including us, a hacker, or a legal order) | Read, change, drop, replay or reorder anything on the server; serve bad responses; log metadata |
| A3 | Device thief (device locked) | Full disk image of a locked device, unlimited offline time |
| A4 | Recovery Kit thief | Has the printed Kit (RK) and can reach Keylet Sync |
| A5 | Malicious website | Phishing look-alikes, hidden fields, cross-origin iframes, clickjacking the inline menu, fake WebAuthn calls |
| A6 | Local malware (user-level) | Runs as the user, reads user files, talks to sockets, injects into the browser profile |
| A7 | Nearby attacker during pairing | Within Bluetooth range: sniff/MITM BLE, shoulder-surf the QR, race the joiner |
| A8 | Supply chain | Malicious dependency, compromised CI, or a store account pushing a bad update |
| A9 | Removed / lost device holder | Has an old copy of the vault and keys up to removal |
| A10 | Rogue share member (v1) | Legitimately holds a shared vault key |
| A11 | Coercion (border, abuser) | Forces the user to unlock *(mostly out of scope, §6)* |

## 4. Security goals

- **G1 Confidentiality from servers.** A2 learns no vault contents, ever, even with full database access and unlimited time.
- **G2 No offline guessing off-device.** Nothing outside a device can be attacked by guessing the master password (CRYPTO §1.1).
- **G3 Integrity and freshness.** A2/A1 can't forge, alter, reorder or replay updates undetected. Dropped updates are detected through per-device sequence gaps.
- **G4 Device-local protection at rest.** A3 needs the master password (Argon2id-hardened) or the user's biometrics to read a stolen device's vault.
- **G5 Proximity-bound enrollment.** A new device can join only after someone physically scans a short-lived code and confirms matching emoji.
- **G6 Revocation.** After removal, A9 can't read *new* data or reach the mailbox. If marked lost, old item keys stop protecting future data too.
- **G7 Phishing resistance.** Autofill and passkeys only act for the exact origin, following Public Suffix List rules.
- **G8 Least exposure in the browser.** A compromised extension or page can't take the whole vault.
- **G9 Minimal metadata.** No accounts, no IP logs, rotating identifiers, padded sizes.
- **G10 Recoverability without a backdoor.** Recovery needs the Recovery Kit. Keylet can never recover anyone's data.

## 5. Threats and mitigations

### 5.1 Storage at rest (A3)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Offline guessing of the master password from a stolen disk | Argon2id 256 MiB (desktop) / 64 MiB (mobile); 10-char + zxcvbn ≥ 3 policy; per-device salts (CRYPTO §5.1) | A weak password chosen despite the policy still falls eventually |
| Reading titles/URLs without unlocking | Every user-data column is an envelope; sizes padded (CRYPTO §5.5) | Item count and rough sizes are visible |
| Extracting the biometric wrap | Secure Enclave / StrongBox keys can't be exported, and are invalidated on biometric re-enrollment | Linux has no hardware-backed equivalent; documented |
| Swap files / crash dumps | `zeroize`, `mlock` where allowed, no secrets in logs, crash reporting off and scrubbed | The OS may still page memory; hibernation files are outside our control |

### 5.2 Unlocked device (A6)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Malware reads the clipboard | Concealed pasteboard type, auto-clear after 30 s (configurable), clipboard-history exclusion on Windows, autofill preferred over copy | Malware running at the moment of copy wins |
| Malware talks to the native-messaging socket | Owner-only socket, extension pairing with a SAS, per-session keys, only the chosen credential crosses (CRYPTO §10) | Malware as the same user can watch the screen and type into the extension. **Same-user malware is out of scope** (§6) |
| Malware scrapes app memory | Hardened runtime (macOS), no debug entitlements in release builds, VK dropped on lock | Out of scope against root/admin |
| Thief with an unlocked device adds or removes devices | Both need the master password: the admin key is never held while merely unlocked (ADR 0003 §5) | It can still edit and rotate until removed |

### 5.3 Pairing (A7, A1)
| Threat | Mitigation | Residual risk |
|---|---|---|
| BLE MITM / sniffing | BLE pairing not used. CPace keyed by the 128-bit QR secret (or the ≈ 62-bit 6-word code, which is safe only because CPace allows one online guess per session), key confirmation, AEAD channel, emoji SAS (CRYPTO §8) | None known while the secret stays secret |
| Shoulder-surfing or photographing the QR | 120 s lifetime, one use, emoji on the sponsor's screen above the password it asks for, with the joiner's name; nothing is sent before that | An attacker who photographs it *and* races within 120 s *and* fools the user at the emoji step |
| Guessing the 6-word code online | ≈ 62 bits, one guess per PAKE session, which ends the attempt; the words last 5 minutes at most | Negligible |
| Rogue joiner added silently | Every `device_add` is a signed op shown on all devices ("New device: iPhone 17, added from MacBook Air") with one-tap removal | The user ignores the notice |

### 5.4 Sync transport and Keylet Sync (A1, A2)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Server reads data | Ops and snapshots under OLK (from the 256-bit VK); backups sealed to RPK (from the 128-bit RK) | None (G1, G2) |
| Server forges or modifies updates | AEAD under OLK + per-op Ed25519 signature inside the ciphertext + device-list root of trust (CRYPTO §6.3–6.4) | None |
| Server replays, reorders or drops updates | Per-device seq with gap detection, version vectors, peers fill gaps directly | A server can delay delivery to a device that never meets its siblings directly (availability, not integrity) |
| Server or relay tracks users | No accounts; mailbox ID and token rotate per epoch; device cursors are HMACs; blobs padded; no IP logs (policy + open-source server); push pings carry no content | IPs are visible to whoever runs the server and to Apple/Google push. Self-hosting or a VPN reduces this |
| LAN observers fingerprint devices | Rotating HMAC discovery tags, no names broadcast (CRYPTO §9.1) | Traffic timing on the LAN. While a pairing code is on screen, the LAN can see that a Keylet pairing is open and at which address; while a code is being used on another device, it can see that this device is looking for one (ADR 0003 §9) |
| Rogue peer connects | Mutual vault-membership proof bound to the TLS exporter (CRYPTO §9.2) | None |
| Mailbox flooding / DoS by a token holder | Rate limits, size caps, proof-of-work at creation | A removed device can't flood; a current device can (it's yours) |

### 5.5 Backup and recovery (A4, A2)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Server breach exposes backups | Sealed to RPK; reading also needs BRT from RK (CRYPTO §7) | None without the Kit |
| **Recovery Kit stolen** | The Kit + Keylet Sync = vault access (if backup is on) or unlock of a stolen device. Onboarding says "Store it like a passport". Rotate any time; rotation deletes the old backup | **Real risk, by design.** Stricter users can leave backup off. Recovery Circle (v1) splits RK k-of-n |
| User loses every device with backup off | Clear warning at setup; "last synced" badges; export reminders | Data loss, by design (G10) |

### 5.6 Browser and web (A5, A6)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Phishing domain | Exact-origin matching (PSL), look-alike warnings (confusable/IDN check), no auto-fill on page load, explicit user action per fill | A user who copies a password by hand into a phishing site |
| Hidden fields / clickjacking the inline menu | Fill only visible, focused fields; inline menu in a closed shadow root / extension iframe with a frame-busting check; ignore clicks within 300 ms of the menu appearing | Novel DOM tricks; covered by a test corpus that keeps growing |
| Cross-origin iframe fill | Refused unless the user allows that frame origin for that site | |
| Fake WebAuthn calls / RP ID spoofing | RP ID checked in core against the tab origin from `chrome.tabs` (not page-supplied) (CRYPTO §12) | |
| Compromised extension update | No vault or keys in the extension, so the blast radius is credentials the user fills while it's compromised (G8) | Real but bounded. Store review + reproducible extension builds |

### 5.7 Device removal (A9)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Removed device keeps syncing | VK rotation → new mailbox ID/token; peers refuse its keys (CRYPTO §6.6) | |
| Removed device decrypts future data | New epoch keys (OLK/KWK); "lost" also re-keys every item | It keeps everything it had before removal (unavoidable). The UI suggests changing the most important passwords |
| Removed device undoes its removal or removes yours (back-dating its ops) | Device adds and removals need the admin key, which only the master password or the Recovery Kit opens; removal rules don't depend on any order; its ops past its cutoff are void (ADR 0003 §5) | If the holder also knows the master password: it can keep removing devices (denial of service) and, once every device that removed it is removed too, its edits count again. It can never become active, add a trusted device or read a new epoch. Recovery is a new vault |

### 5.8 Supply chain (A8)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Malicious dependency | Minimal deps, `cargo-deny`/`cargo-vet`, lockfiles, pinned versions ≥ 2 weeks old, review of new crates | |
| Compromised CI / signing keys | Reproducible builds (Phase 9), signing keys in hardware tokens, 2FA on every store account | A store-side compromise outside our control |
| Bad update rolled out | Staged rollouts; core version checks refuse to read newer schemas | |

### 5.9 Imports, exports and parsing (A5, A6)
| Threat | Mitigation | Residual risk |
|---|---|---|
| Malicious import file (parser bugs) | Rust parsers, fuzzed (`cargo-fuzz`), no network during import, size limits | |
| Plain export left on disk | Re-auth, warning, 0600 permissions, delete reminder; `.keylet` encrypted export as the default | The user keeps the file anyway |

### 5.10 Passkeys and TOTP
| Threat | Mitigation | Residual risk |
|---|---|---|
| Passkey private keys exposed by sync | Same envelopes as any secret field; BE/BS flags signal "synced" to RPs | RPs that require device-bound passkeys will refuse them (correctly) |
| TOTP secret + password in the same vault ("eggs in one basket") | Explained in settings; users can keep 2FA for critical accounts elsewhere | A user choice |

## 6. Out of scope (stated plainly)
- Malware running as the user or as root/admin on an **unlocked** device. It can read the screen and keystrokes; no password manager can stop that.
- Physical coercion (A11). Travel mode (later) helps a little.
- Hardware attacks on secure elements; side channels against well-reviewed crypto crates beyond constant-time hygiene.
- Availability against a determined network or server blocker. Home sync and self-hosting keep working.
- Hiding the fact that someone uses Keylet from Apple, Google, an ISP or a LAN admin.

## 7. Assumptions to verify
1. The OS keystores behave as documented: "after first unlock, this device only" items are not in backups or migrations.
2. The iOS AutoFill extension's ~120 MB limit allows Argon2id at 32 MiB (the iPhone class); the macOS figure is measured in spike 0.5d (CRYPTO §14 Q4).
3. iroh 1.x built with `Builder::empty()` never broadcasts or publishes the EndpointId, and a QUIC Initial does not expose it in clear (spike 0.5a; CRYPTO §14 Q3).
4. Chrome's `chrome.tabs` origin can't be spoofed by page script (true for MV3 with the `tabs`/`activeTab` permission; re-check per Chrome release).
5. The X-Wing combiner is implemented correctly (draft-11 vectors in Phase 1.1); its X25519 half protects sealed boxes even if the ML-KEM half is flawed (CRYPTO §14 Q1).
6. Windows Hello RSA signatures stay stable for the life of an enrolment; if not, unlock falls back to the password (CRYPTO §14 Q5).

## 8. Review checklist (run at Phase 5.6 and before the audit)
- [ ] Every byte that leaves a device is listed in CRYPTO §4 or §9 and is ciphertext.
- [ ] No log line, crash report or analytics event can contain user data (grep + tests).
- [ ] Fuzzers have run ≥ 24 h on every parser with no findings.
- [ ] Pairing MITM test (a relay on the BLE link with a wrong secret) fails closed.
- [ ] Server-side tamper tests (drop, replay, reorder, bit-flip) are all detected.
- [ ] Device-removal test: the removed device can't read new ops or reach the mailbox.
- [ ] Phishing corpus (look-alikes, iframes, hidden fields) passes in the extension.
- [ ] Recovery tests: forgot password (with device), all devices lost (with backup), Kit rotation.
