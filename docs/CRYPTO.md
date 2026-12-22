# Keylet — Cryptography Specification

- **Version:** draft 2 (Phase 0.3; the §14 questions are closed), 2026-11-16, with the Sealed box and Recovery Key details added on 2026-11-17
- **Status:** Design spec. Not implemented, not reviewed. External review is required before v1.0 (PLAN.md Phase 9).
- **Companion:** `docs/THREAT_MODEL.md` (what this protects against and why)

Notation: `‖` concatenation · `u8/u16/u32/u64` big-endian unsigned integers · `[n]` n bytes · `rand(n)` n bytes from the OS CSPRNG (`getrandom`) · `"label"` ASCII bytes, no terminator · `H()` SHA-256 · `HKDF(ikm, salt, info, L)` HKDF-SHA-256 (RFC 5869) · `AEAD` XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, 24-byte nonce, 16-byte tag).

---

## 1. Design rules

1. **Nothing that leaves a device can be brute-forced.** Everything a server, relay, network or backup sees is encrypted under 256-bit random keys, or sealed to a public key whose secret comes from 128+ bits of randomness. Password-derived material never leaves the device it was created on. There are two named exceptions: the pairing verifier in §8.6, which goes only to a newly paired device inside the pairing channel; and the clean-cutover invite (§6.7, ADR 0013 review fix V8), whose password-derived wrap of the new admin and vault keys travels only inside a Sealed box (kind 0x18) to the invitee's X-Wing key, with its AEAD bound to chain, device and key and its Argon2 memory capped at 256 MiB when decoded.
2. **Every ciphertext names its context.** AAD always binds the envelope header, `vault_id` and the object ID, so a ciphertext can't be replayed into another slot.
3. **One suite per version, no negotiation.** The algorithms are fixed by the envelope's `suite` byte. A new suite means a new byte, and old suites stay decrypt-only.
4. **Sign inside, encrypt outside.** Device signatures sit inside the ciphertext, so servers can't link updates to devices.
5. **Small, boring primitives.** RustCrypto, dalek and audited crates only. No hand-rolled primitives.

## 2. Suite 0x01 (the only suite in v1)

| Purpose | Algorithm | Crate (candidate) |
|---|---|---|
| Password KDF | Argon2id v1.3 (RFC 9106) | `argon2` |
| Key derivation | HKDF-SHA-256 | `hkdf`, `sha2` |
| Symmetric AEAD | XChaCha20-Poly1305 | `chacha20poly1305` |
| Signatures | Ed25519 (RFC 8032), `verify_strict`. On a clean-cutover chain (§6.7) only the hybrids: 0x02 Ed25519 + ML-DSA-65 (FIPS 204) for device keys, 0x03 Ed25519 + SLH-DSA-SHA2-128s (FIPS 205) for the admin key, both halves must verify | `ed25519-dalek`; `ml-dsa =0.1.2`, `slh-dsa =0.2.0` (RustCrypto, unaudited, pass the NIST ACVP vectors) |
| Public-key sealing | HPKE (RFC 9180) base mode: KEM **X-Wing** (X25519 + ML-KEM-768 hybrid), KDF HKDF-SHA256, AEAD ChaCha20Poly1305 | `hpke` 0.15 (KEM ID 0x647A, draft-connolly-cfrg-xwing-kem-11) over RustCrypto `x-wing`/`ml-kem` + `x25519-dalek`, exact versions pinned (§14 Q1) |
| Recovery seals, sealed suite 0x02 (ADR 0013 Phase 4) | X-Wing as above in HPKE **PSK mode**, the PSK from **FrodoKEM-976-SHAKE** (salted FrodoKEM, ISO/IEC 18033-2 Amd 2; not eFrodoKEM) | `frodo-kem =0.1.0` (RustCrypto, unaudited, feature `frodo976shake` only; passes the reference KATs, `keylet-crypto/tests/frodo_kat.rs`) |
| PAKE | CPace, CPACE-RISTR255-SHA512 (draft-irtf-cfrg-cpace-21) | own implementation in `keylet-pair` on `curve25519-dalek` (ristretto255) + `sha2` (§14 Q2) |
| Passkeys | ECDSA P-256 / SHA-256 (ES256); Ed25519 (EdDSA) when the RP allows | `p256`, `ed25519-dalek` |
| TOTP/HOTP | HMAC-SHA1/256/512 (RFC 4226/6238) | `hmac`, `sha1`, `sha2` |
| Constant-time compare | — | `subtle` |
| Secret hygiene | zero on drop | `zeroize`, `secrecy` |
| Serialization | Deterministic CBOR (RFC 8949 §4.2.1) | `ciborium` + canonical check |

## 3. Keys

| Key | Size | Origin | Where it lives | Leaves the device? |
|---|---|---|---|---|
| `VK` Vault Key | 32 | `rand(32)` at vault creation, re-generated on rotation | memory while unlocked; at rest only wrapped (§5) | Only to a paired device: inside the pairing channel or HPKE-sealed to its KEM key |
| `vault_id` | 16 | `rand(16)` at creation; never changes | everywhere (not secret) | yes |
| `epoch` | u32 | 0 at creation, +1 per VK rotation | header, envelopes | yes |
| `IK` Item Key | 32 | `rand(32)` per item | wrapped under `KWK` | wrapped only |
| `RK` Recovery Key | 16 (128-bit) | `rand(16)`, shown once as the Recovery Kit | **never stored by Keylet**; paper or the user's own storage | only as the printed Kit |
| `RSK/RPK` Recovery KEM pair | X-Wing | derived from RK (§7.1) | `RPK` in the synced vault state; `RSK` only in memory during recovery | `RPK` yes (inside encrypted state) |
| `DSK/DPK` Device signing pair | Ed25519 | `rand` at device setup | OS keystore (§5.4) | `DPK` yes |
| `DKSK/DKPK` Device KEM pair | X-Wing | `rand` at device setup | OS keystore | `DKPK` yes |
| `NSK/NPK` Transport (iroh) key | Ed25519 | `rand` at device setup, separate from DSK | OS keystore | `NPK` yes (it is the EndpointId) |
| `ASK/APK` Admin key | Ed25519 | `rand` at vault creation; signs every device add and removal (ADR 0003 §5) | only wrapped: under a password-derived key and to RPK, per device (§5.1, §7.1); never held while merely unlocked | `ASK` only inside the pairing Welcome; `APK` yes (trust anchor) |
| `device_id` | 16 | `rand(16)` | header | yes |

**Derived from VK** (all `HKDF(VK, salt = vault_id, info = label ‖ u32(epoch), 32)`):

| Label | Name | Use |
|---|---|---|
| `"keylet/v1/kwk"` | KWK | wraps item keys |
| `"keylet/v1/olk"` | OLK | encrypts op-log entries and snapshots |
| `"keylet/v1/mailbox-id"` | MBID | Keylet Sync mailbox address (first 16 bytes) |
| `"keylet/v1/mailbox-token"` | MBT | bearer token for that mailbox. The server stores `H(MBT)` only |
| `"keylet/v1/backup-write"` | BWT | write token for the backup slot. The server stores `H(BWT)` |
| `"keylet/v1/discovery"` | DK | home-network discovery tags (§9.1) |
| `"keylet/v1/meta"` | MK | encrypts device-list metadata (names, platforms) |

Including `epoch` in `info` means every rotation changes all derived keys and the mailbox address at once.

## 4. Envelope format (all symmetric ciphertexts)

```
Envelope :=
  magic    [2]  = "TK"
  version  u8   = 0x01
  kind     u8   (table below)
  suite    u8   = 0x01
  epoch    u32
  nonce    [24] = rand(24)
  ct       [n+16]  AEAD(key, nonce, plaintext, aad = header ‖ ctx_aad)
where header = magic ‖ version ‖ kind ‖ suite ‖ epoch   (9 bytes)
```

| kind | Object | Key | `ctx_aad` |
|---|---|---|---|
| 0x01 | item payload | IK | `"keylet/v1/item" ‖ vault_id ‖ item_id[16]` |
| 0x02 | wrapped item key | KWK | `"keylet/v1/ik" ‖ vault_id ‖ item_id` |
| 0x03 | op-log entry | OLK | `"keylet/v1/op" ‖ vault_id ‖ device_id ‖ u64(seq)` |
| 0x04 | snapshot | OLK | `"keylet/v1/snap" ‖ vault_id ‖ device_id ‖ snapshot_id[16]` |
| 0x05 | local password wrap of VK | LUK (§5.1) | `"keylet/v1/lw-pw" ‖ vault_id ‖ device_id` |
| 0x06 | device metadata | MK | `"keylet/v1/meta" ‖ vault_id ‖ device_id` |
| 0x07 | `.keylet` export | EK (§11) | `"keylet/v1/export" ‖ export_id[16]` |
| 0x08 | attachment chunk | per-attachment key, wrapped like IK | `"keylet/v1/att" ‖ vault_id ‖ item_id ‖ att_id[16] ‖ u32(chunk)` |
| 0x0A | admin wrap | AWK (§5.1) | `"keylet/v1/admin-wrap" ‖ vault_id ‖ device_id`; for the cutover admin key ASKq (§6.7) key AWKq and `"keylet/v3/admin-wrap-q" ‖ vault_id ‖ chain_id ‖ device_id` |
| 0x0B | local-only record (§5.7) | LRK (§5.7) | `"keylet/v1/local" ‖ vault_id ‖ name` |
| 0x0C | cutover invite wrap of `ASKq ‖ VKq` (§6.7) | IWK (§6.7) | `"keylet/v1/q-invite" ‖ chain_id[32] ‖ invitee device_id ‖ DKPK[1216]` |

Decryption rejects unknown `version`/`suite`/`kind`, and any `epoch` this device doesn't hold a key for.

**Sealed box (public-key):** `Sealed := magic "TS" ‖ version 0x01 ‖ kind u8 ‖ suite 0x01 ‖ enc[1120] ‖ ct`. Here `enc` is the HPKE encapsulated key (X-Wing ciphertext, 1120 bytes) and `ct` is the HPKE `Seal(info = "keylet/v1/sealed/" ‖ kind, aad = header ‖ ctx_aad)`. Sealed kinds: 0x10 VK delivery to a device, 0x11 password-wrap delivery (§5.3), 0x12 backup (§7.3), 0x13 VK to the recovery key, 0x14 share to a person (v1), 0x15 admin key to the recovery key (§7.1), 0x16 pairing Welcome to the joiner's device key (§8.5), 0x17 pairing joiner record to the sponsor's device key (§8.5), 0x18 clean-cutover invite to the invitee's device key (§6.7).

Sealed details (implemented in `keylet-crypto::sealed`):
- HPKE base mode (RFC 9180 §5.1.1, `mode = 0x00`) with KEM 0x647A (X-Wing), KDF 0x0001 (HKDF-SHA256), AEAD 0x0003 (ChaCha20Poly1305). `header` for the AAD is the 5 bytes `magic ‖ version ‖ kind ‖ suite`.
- An X-Wing private key is the 32-byte seed of draft-connolly-cfrg-xwing-kem-11 (derandomized key generation; the draft's `sk`). The public key is 1216 bytes and `enc` is 1120 bytes. A key pair is made from a seed directly (`XWingKeyPair::from_seed`), not through HPKE `DeriveKeyPair`.
- **Suite 0x02** (ADR 0013 §4.6, Phase 4; seals to the Recovery Kit only: kinds 0x12, 0x13, 0x15). A triple hybrid: the box opens only for someone who breaks X25519, ML-KEM-768 **and** FrodoKEM's plain LWE.
  ```
  (ct_f, ss_f) = FrodoKEM-976-SHAKE.Encaps(FPK)       salted: fresh mu[24], salt[48]; ct_f = c1 ‖ c2 ‖ salt, 15 792 bytes; ss_f 24 bytes
  psk     = HKDF-SHA256(ikm = ss_f, salt = "keylet/v2/frodo-psk", info = SHA-256(ct_f) ‖ SHA-256(FPK), 32)
  psk_id  = SHA-256(ct_f)
  Sealed2 := "TS" ‖ 0x01 ‖ kind ‖ 0x02 ‖ ct_f[15792] ‖ enc[1120] ‖ ct
  ct      = HPKE PSK mode (mode 0x01, same KEM/KDF/AEAD) Seal(to RPK, psk, psk_id, info = "keylet/v1/sealed/" ‖ kind, aad = header ‖ ctx_aad)
  ```
  `info` and `ctx_aad` are those of suite 0x01; the suite byte in the AAD header separates the two. Opening rejects input shorter than 5 + 15 792 + 1120 + 16 bytes, then magic, version, kind and suite as for 0x01; FrodoKEM decapsulation never fails on a ciphertext of the right length (implicit rejection), so a swapped, truncated or tampered `ct_f` gives another PSK and the AEAD fails. A suite-0x01 opener refuses 0x02 with "unsupported suite", and the other way round. Vectors: `core/vectors/recovery-suite2.json`.
- Opening rejects, in this order and without panicking: input shorter than 5 + 1120 + 16 bytes, wrong magic, unknown version, unknown kind, unknown suite, a kind other than the one the caller expects, then AEAD failure (wrong key, wrong `ctx_aad`, tampering).
- `ctx_aad` of the sealed kinds in use:

| kind | Object | `ctx_aad` |
|---|---|---|
| 0x13 | VK to the recovery key, stored in a device's local header (§5.2, §7.1) | `"keylet/v1/rk-wrap" ‖ vault_id ‖ device_id` |
| 0x12 | backup (§7.3) | `backup_id ‖ u64(seq)` |
| 0x10 | VK delivery inside a `vk_rotate`/`vk_grant` op (ADR 0003 §12) | `"keylet/v1/vk-delivery" ‖ vault_id ‖ recipient_id ‖ author_id ‖ u64(seq)` |
| 0x16 | pairing Welcome, to the joiner's `DKPK` from its Hello (§8.5, ADR 0013 §4.1) | `"keylet/v2/welcome" ‖ sponsor device_id ‖ joiner device_id ‖ T_final` |
| 0x17 | pairing joiner record, to the sponsor's `DKPK` from its Hello (§8.5) | `"keylet/v2/joiner-record" ‖ joiner device_id ‖ sponsor device_id ‖ T_final` |
| 0x18 | clean-cutover invite, to the `DKPK` the genesis invitee table lists (§6.7) | `"keylet/v1/q-invite" ‖ chain_id[32] ‖ invitee device_id ‖ DKPK[1216]` |

The plaintext of 0x13 is `VK ‖ u32(epoch)` (36 bytes). The plaintext of 0x10 is `n × (u32(epoch) ‖ VK)` (n ≥ 1; note the order), and each key is checked against `commit = HMAC-SHA256(VK, "keylet/v1/vk-commit" ‖ vault_id ‖ u32(epoch))` listed in the op. The wrap is stored per device, so its `ctx_aad` includes `device_id` (a wrap copied from another device or vault will not open). `ctx_aad` for 0x11 and 0x14 are fixed with their protocols (§5.3, §8, v1).

## 5. Local storage and unlock (per device)

### 5.1 Master password → Local Unlock Key
```
salt_pw   = rand(16)                       (per device, stored in the header)
params    = {m_KiB, t, p}                  (per device class, stored in the header)
pw_norm   = NFKC(password) as UTF-8        (no trimming, no case folding)
MKey      = Argon2id(pw_norm, salt_pw, m, t, p, out = 32)
LUK       = HKDF(MKey, salt = vault_id, info = "keylet/v1/luk" ‖ device_id, 32)
wrap_pw   = Envelope(kind 0x05, key = LUK, plaintext = VK ‖ u32(epoch))
AWK       = HKDF(MKey, salt = vault_id, info = "keylet/v1/admin-wrap" ‖ device_id, 32)
admin_wrap = Envelope(kind 0x0A, key = AWK, plaintext = ASK)      (ADR 0003 §5)
```
Default params by device class. Each device picks its own, because nothing password-derived leaves the device:

| Class | m | t | p | Target |
|---|---|---|---|---|
| Desktop (Mac, Windows, Linux) | 256 MiB | 3 | 4 | ≈ 0.5 s |
| Android phone/tablet | 64 MiB | 3 | 2 | ≈ 0.5 s |
| Constrained: iPhone/iPad, whose AutoFill extension must be able to run it (§14 Q4) | 32 MiB | 6 | 1 | ≈ 0.6 s |

The app benchmarks at setup and may raise `t` (never lower it below the table). Wrong password = AEAD failure on `wrap_pw`, with no separate verifier stored. The UI applies exponential back-off after 5 failures.

**Password policy at setup:** at least 10 characters and a zxcvbn score ≥ 3, with a passphrase suggested. The password protects only against someone holding this device's storage, so the policy is firm but not hostile.

### 5.2 Other local wraps of VK
| Wrap | How | Notes |
|---|---|---|
| Biometric (Apple) | Secure Enclave P-256 key with `kSecAccessControlBiometryCurrentSet` + `.privateKeyUsage`. Seal with `SecKeyCreateEncryptedData(.eciesEncryptionCofactorX963SHA256AESGCM, VK ‖ epoch)` | Re-enrolling biometrics invalidates it, so the password is needed once |
| Biometric (Android) | Keystore AES-256-GCM key, `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, StrongBox when available, used through `BiometricPrompt.CryptoObject` | Wraps this device's LUK rather than VK ‖ epoch, so a password change needs the password once (ADR 0004 §1) |
| Windows Hello | `KeyCredentialManager` key (RSA, PKCS#1 v1.5, so signatures are deterministic) signs a fixed challenge `H("keylet/v1/hello" ‖ vault_id ‖ device_id)`. `HKDF(H(sig), salt = vault_id, info = "keylet/v1/hello" ‖ device_id, 32)` wraps VK as an Envelope, plus a DPAPI layer | Same pattern as KeePassXC. If the signature ever changes, the AEAD fails, and Keylet asks for the password once and re-enrols. Never stored in Windows Credential Manager (§14 Q5) |
| Linux | Secret Service item + polkit prompt | Weakest platform; documented in the threat model |
| Recovery | `Sealed(kind 0x13)` of `VK ‖ epoch` to `RPK` (§7) | Lets any device rotate VK without knowing RK |

### 5.3 Changing the master password
On device A (unlocked, after the old password is re-checked): a fresh `salt_pw`, a new MKey, a new `wrap_pw` and `admin_wrap` for A. Then, for every other active device B in the device list:
1. A runs Argon2id on the new password with a fresh `salt_pw_B'` and **B's** parameters, published in B's device record (§6.3), and derives `LUK_B'` and `AWK_B'` (§5.1, bound to B's device id). `admin_wrap_B' = Envelope(0x0A, AWK_B', ASK)`.
2. A authors one admin-signed `password_change` op (0x13) carrying, per device, `Sealed(kind 0x11, to DKPK_B, salt_pw_B' ‖ params ‖ LUK_B' ‖ admin_wrap_B')`.
3. B applies the newest change that counts and lists it, once it processes the op while unlocked: it wraps its own current VK under `LUK_B'` and replaces `salt_pw`, `wrap_pw` and `admin_wrap`. From then on only the new password unlocks B.

Neither VK, ASK nor any item key changes. B's biometric wrap stays valid, and so does the Recovery Kit. The server only ever sees a sealed blob it can't open. A locked B can't open op records (they need VK), so it switches at its next unlock, made with the old password. Full rules (who may change it, concurrent changes, removal, rotation, recovery): ADR 0003 §13.

### 5.4 Device keys at rest
DSK, DKSK and NSK are stored with "available after first unlock, this device only" protection (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` on Apple, Android Keystore-wrapped, DPAPI/TPM on Windows, Secret Service on Linux). They must be usable while the vault is locked, to receive sync data, password changes and pairing. They can't decrypt vault content: that needs VK.

**Until the Apple team ID exists**, KeyletKit keeps the device-key blob in a `0600` file next to the vault, a development stopgap (ADR 0003 §1). The core never persists device keys; it takes them from the platform at create, unlock, recover and join (ADR 0003 §10).

### 5.5 Local database
SQLite (WAL). Every column holding user data is an Envelope. In plaintext: `item_id`, `epoch`, `hlc`, row sizes padded with Padmé, with a 256 B floor (§14 Q6), `device_id`, `seq`. No titles, URLs or usernames are ever stored in plaintext. The search index is built in memory after unlock and dropped on lock.

Padding is applied inside the AEAD plaintext, not around the envelope: the plaintext is `data ‖ 0x80 ‖ 0x00…` (ISO/IEC 7816-4) up to `padded(len(data) + 1, floor)` bytes (§14 Q6), and unpadding rejects a missing `0x80`, non-zero bytes after it, or a length that isn't the canonical `padded()` value. Item payloads use the 256 B floor. The `wrap_pw` envelope (§5.1) carries `epoch` both in its header and inside its plaintext, and the two must match on unwrap. `keylet-crypto` accepts stored Argon2id parameters only if they meet the floor of at least one device class; the `insecure-test-kdf` cargo feature (tiny parameters, tests only) is inert in release builds.

### 5.6 Website icon cache (Apple, round 8 #28)
Not part of the vault and not synced: a per-device cache of each login's site icon, kept so lists show icons without asking the site every time. Which sites are in the vault is private, so the cache is encrypted and its file names don't list them.
- **Keys.** From the 32-byte unlock secret `unlock_secret()` (the device's LUK; ADR 0004 §1) with HKDF-SHA256, `salt = vault_id`, `info = "keylet/v1/mac/site-icons/content"` and `"…/name"`, 32 bytes each. They exist only while the vault is unlocked; a lock drops them. A password change makes a new secret, so old entries stop opening and are deleted, and icons are fetched again.
- **File name.** `hex(HMAC-SHA256(name key, host)[..16]).icon` under `<vault folder>/site-icons/` (`0700`, files `0600`, excluded from backups).
- **File.** `0x01 ‖ AES-256-GCM(nonce ‖ ciphertext ‖ tag)`, associated data `"keylet/v1/mac/site-icon|" ‖ vault_id ‖ "|" ‖ file name`, plaintext a JSON record (fetched-at, checked-at, full-bleed flag, a PNG the app re-encoded from the download, at most 128 px). A host with no icon is stored as a record without a PNG.
- **Fetching** (same rule as the Windows app, `icons.rs`): the site's own home page and `/favicon.ico` over HTTPS, public host names only, no cookies, 4 redirects, 512 KB page, 300 KB icon. No favicon service. Refetched after 30 days (the old icon shows meanwhile and is kept if the refresh fails) or when the login's address changes; a miss is retried after 3 days. Turning Settings › Show website icons off deletes the folder.
- **Not specified in §3/§4.** This derivation and file format are not an Envelope kind and are not in the test vectors; they have had no external review. Same asset class as the ADR 0003 §1 device-key stopgap: a cache of non-secret public images whose only secret is membership.

### 5.7 Local-only records (round 8 #26)
Data that belongs to this device only: never an item, never an op, never in a snapshot, an export or a backup, so no other device ever receives it. The first user is the generator history (the last 50 generated passwords and passphrases).
- **Storage.** SQLite table `local_records(name TEXT PRIMARY KEY, record BLOB)` (store schema v5). `name` is a fixed identifier chosen by the code (`generator_history`), not user data. `record` is an Envelope of kind 0x0B.
- **Key.** `LRK = HKDF(VK, salt = vault_id, info = "keylet/v1/local" ‖ u32(epoch))`, derived like KWK and OLK (§3), one per epoch. The envelope header carries the epoch it was sealed under; opening uses the matching key from the key ring (ADR 0003 §12), so a rotation needs no re-encryption and old records stay readable. A write always seals under the current write key.
- **Plaintext.** CBOR `[1, [[at_ms, value, kind], …]]` newest first (`kind` 0 password, 1 passphrase), padded with ISO/IEC 7816-4 to a 4 KiB floor (§5.5), so the size does not show how many values there are.
- **Failure.** A record that does not open or parse reads as empty and the next write replaces it. It is a convenience, not data anyone depends on.
- **Clearing** deletes the row (`secure_delete` is on, §5.5). Locking drops the keys; nothing is cached in memory.
- **Not in the test vectors.** Same primitives as every other kind; the context binding is covered by unit tests.
- **Agent Bridge records (ADR 0009).** Two more names, same envelope and key:
  - `agents`: CBOR `[1, [[id, label, client, created_ms, may_list_all, paused], …]]`, padded to a 4 KiB floor. `id` is the random 32-hex agent id written into the MCP config, a label rather than a credential.
  - `agent_audit`: CBOR `[1, [[at_ms, agent_id, agent_label, action, item_id, item_title, origin, detail], …]]`, newest first, padded to a 32 KiB floor. It is kept for at least 90 days (entries older than 400 days or beyond 5 000 go). It never holds a secret or a username. Origins of fills are what the extension read from the tab, not what the agent said.
  - **Grants are never stored.** They live in the app's memory, bound to one `keylet-agent` connection, and end on lock.
  - **Failure.** A record that doesn't open reads as empty, as above. For `agents` that means agents must be connected again.
### 5.8 Website icon cache (Windows, round 8 #28)
The Windows app keeps the same kind of per-device cache as §5.6 under `<vault folder>/cache/site-icons/`. Same design, different cipher (the Windows app already links XChaCha20-Poly1305; no new primitive is introduced):
- **Keys.** HKDF-SHA256 over `KeyletVault::unlock_secret()` (32 bytes), `salt = vault_id`, `info = "keylet/v1/desktop/site-icons/content"` and `"…/name"`. Held only while unlocked: the `vault-locked` event drops them and everything decrypted.
- **File name.** `hex(HMAC-SHA256(name key, host)[..16]).icon`.
- **File.** `0x01 ‖ nonce[24] ‖ XChaCha20-Poly1305(record) ‖ tag`, associated data `"keylet/v1/desktop/site-icon|" ‖ vault_id ‖ "|" ‖ file name`. The record is fetched-at, checked-at, a full-bleed flag, the MIME type and the image bytes (PNG, JPEG, GIF, WebP, ICO or SVG, re-checked by signature when read).
- **Key change.** `keys.check` is a sealed empty record under the content key. If it does not open at unlock (another vault, or a password change made a new unlock secret), every `.icon` file is deleted and the check is written again. Unencrypted files from the first release are deleted on the first unlock.
- **Fetching and freshness.** Unchanged from the first release (site's own origin over HTTPS, public names only). A hit is fresh for 30 days; a miss, or a failed refresh (the old icon is kept), waits 3 days. Turning Settings › Show website icons off deletes the folder.
- **Status.** Not an Envelope kind, not in the test vectors, no external review (as §5.6).

## 6. Vault state, op-log and sync messages

### 6.1 Items
```
ItemPayload (CBOR map) := { 0: type u8, 1: fields [ Field ], 2: created hlc, 3: modified hlc, 4: tags [tstr] }   (key 5 `folder_id` retired by ADR 0011: collections are items, membership is a field)
Field := { 0: field_id u16, 1: kind u8 (text|secret|url|totp|passkey|card_number|…), 2: value bstr|tstr, 3: hlc u64 }
StoredItem := item_id[16] ‖ Envelope(0x02, wrapped IK) ‖ Envelope(0x01, ItemPayload under IK)
```
**Milestone A payload (flat `Login`, implemented in `keylet-vault`).** Until the field model above is needed for sync, a login is one CBOR map with these integer keys. Keys 1-5 stay reserved for the field model, so the two never collide. Decoding rejects anything not in deterministic form (RFC 8949 §4.2.1), and decoders **must preserve unknown integer keys** and write them back unchanged, so newer clients' fields survive edits by older ones.

| Key | Field | CBOR type | Notes |
|---|---|---|---|
| 0 | type | uint | 0 = Login |
| 16 | title | tstr | |
| 17 | username | tstr | |
| 18 | password | tstr | |
| 19 | urls | array of tstr | first is the primary URL |
| 20 | notes | tstr | |
| 21 | totp | tstr | optional; `otpauth://` URI or bare base32 secret, as entered |
| 22 | favorite | bool | |
| 23 | created_ms | int | Unix milliseconds |
| 24 | modified_ms | int | Unix milliseconds |
| 25 | trashed_ms | int | optional; present = in trash |

Every key except 21 and 25 is always written. Floats and CBOR tags are not supported yet. Items are stored as `item_id` ‖ `Envelope(0x02, KWK, IK)` ‖ `Envelope(0x01, IK, pad(CBOR, floor 256))`, with a fresh `IK` per item that stays the same across edits.

Field-level last-writer-wins: per field, the higher `hlc` wins. Ties break on the greater `device_id`. Every replaced `secret`-kind value is appended to the item's password history (also encrypted), so concurrent edits never lose a password.

**Refined by ADR 0003 §4 (2026-11-17):** the field model is a state-based CRDT. Each field keeps its winner plus the 32 newest replaced writes as history (all fields with id ≥ 16, not only secrets); purge is a remove-wins tombstone; field ids and the at-rest array encoding are in ADR 0003 §4, and the Milestone A migration in §8.

### 6.2 Hybrid logical clock
`hlc = u48(unix_ms) << 16 | u16(counter)`. Standard HLC update rules. Merges always use the op's signed HLC, never a clamped one, because devices clamping differently would diverge. The local clock absorbs remote HLCs only up to local time + 24 h. A remote HLC beyond that flags the sending device in the UI ("Your iPad's clock looks wrong") (ADR 0003 §3).

### 6.3 Device records
```
DeviceRecord := { 0: device_id, 1: DPK[32], 2: DKPK[1216] (X-Wing pk), 3: NPK[32],
                  4: added_by device_id, 5: added_hlc, 6: status (active|removed|lost),
                  7: kdf { 0: m_kib, 1: t, 2: p } (ADR 0003 §13; no salt),  8: Envelope(0x06, {name, platform, model}) }
```
**Extension (ADR 0013 Phase 2, built 2026-12-07).** After keys 0–5 (and `device_add`'s key 6 `admin_sig`), a record may carry key 7 = `[alg ‖ key]`, algorithm-tagged public keys, one per `alg`, ascending by `alg`, 1 to 8 entries; and integer keys ≥ 8, which a newer build wrote and every Phase 2 build keeps and writes back unchanged (at most 16). Both are covered by the admin signature like the rest of the body. Key algorithms: 0x01 Ed25519 (32 B), 0x02 ML-DSA-65 (1952 B), 0x03 SLH-DSA-SHA2-128s (32 B), 0x10 X-Wing (1216 B, validated), 0x11 FrodoKEM-976 (15 632 B); a known `alg` must have exactly its length; an unknown `alg` is kept as opaque bytes (at most 15 633 bytes with the tag). Keys 1–3 stay untagged (Ed25519, X-Wing, Ed25519) for old readers. **A build from before Phase 2 decodes `device_add` only as an exact 6- or 7-key map**, so it drops an add that carries key 7 or higher (the device never becomes known there): a writer adds these keys only once every active device has published protocol ≥ 2 (`device_caps`, §6.4).

The device list is part of vault state and changes only through signed ops (`device_add`, `device_remove`, `device_lost`). **Root of trust:** the creating device is self-signed at `epoch 0`. Every later `device_add` must be signed by a device that was active at the time. `remove`/`lost` beats `add` for the same `device_id`.

### 6.4 Op-log entry
```
Op (CBOR) := { 0: v=1, 1: vault_id, 2: epoch, 3: device_id, 4: seq u64 (per device, from 1, no gaps),
               5: hlc, 6: kind u8, 7: body bstr }
kinds: 0x01 item_put (body = StoredItem, or a field-level delta)  0x02 item_trash  0x03 item_restore
       0x04 item_purge  0x10 device_add  0x11 device_remove  0x12 device_lost  0x13 password_change (ADR 0003 §13)
       0x14 vk_rotate (§6.6)  0x15 recovery_rotate  0x16 vk_grant (ADR 0003 §12)  0x17 history_purge (ADR 0010 C/D)
       0x18 device_wipe (ADR 0008 §3)  0x19-0x1B retired, never to be assigned (the superseded gradual Phase 3:
       device_pq_bind, admin_rotate, pq_required)  0x1C device_caps (ADR 0013 §4.7, B3)
       0x1D q_enrol, 0x1E kit_set, 0x1F q_taint, 0x20 q_carry (q-chains only, §6.7)
       0x20 settings_put
SignedOp := Op_bytes ‖ sig[64]   where sig = Ed25519(DSK, "keylet/v1/op-sig" ‖ H(Op_bytes))
Wire/stored form := Envelope(kind 0x03, key = OLK, plaintext = SignedOp)
```
On receipt: decrypt with OLK → parse → check that `device_id` is in the device list and was active at `hlc` → `verify_strict` the signature → check that `seq` = last_seen(device_id)+1, buffering it if ahead → apply.

**Refined by ADR 0003 §2, §5–6:** the stored/sent form is an OpRecord (`device_id ‖ u64(seq) ‖` the envelope), op bodies carry plaintext field writes (no IK layer), item_trash/restore are `item_put` writes, device validity uses seq cutoffs, and compaction waits for causal stability.

**`history_purge` (0x17, ADR 0010 C/D, added 2026-12-07).** Admin-signed like `device_remove`, so it needs the master password. Body (exact CBOR map, keys in order): all `{0: 0, 1: floor_hlc, 2: admin_sig}`; items `{0: 1, 1: floor_hlc, 2: admin_sig, 3: [item_id, …]}` (1 to 1 024 ids, sorted, unique, never the settings item); one field `{0: 2, 1: [hlc, device_id], 2: admin_sig, 3: [item_id, field_id]}` (field 16 or higher, never the settings item). `admin_sig` is the §5 admin signature (`"keylet/v1/admin-sig"` context, author, seq, epoch, HLC, kind 0x17 and the body without key 2 bound). A body that does not decode, or whose floor is above the op's own HLC (or `(hlc, device)` for the field form), has no effect. It counts only if the signature verifies under the admin public key and its author's seq is within the author's cutoff (the item-op rule), and is re-checked on every registry change. Its effect is a monotone floor per register: the greatest write at or below the floor that history keeps stays as history, every older non-winner is dropped (field form: the named write and every older one); winners and fields below 16 are never touched. The op is never compacted. The base and rows at rest take floors only from purges every trusted device has acknowledged; the store then runs `wal_checkpoint(TRUNCATE)` (§5.5 already sets `secure_delete`). A build from before 0x17 stores and forwards it as an unknown kind; an upgraded build applies it when it next restores its state.

**`device_caps` (0x1C, ADR 0013 §4.7 rule 3 and review fix B3, added 2026-12-07).** A device's published protocol version and capabilities, authored by the device about itself (there is no device id in the body: the author is the op's `device_id`). Body (exact CBOR map) `{0: protocol u16 (≥ 1), 1: [suite u8], 2: [alg u8]}`, both lists 1 to 32 entries, strictly ascending; integer keys ≥ 3 are a newer build's and are kept. `suite` is the Envelope/Sealed suite byte the device can open; `alg` the signature algorithms (§6.4 op v2) it can verify. Per device, counting ops are taken in seq order and the latest wins, except that a lower `protocol` than one already taken is ignored (monotone). An op counts under the key-op rule: its author is trusted with the DPK it was verified against and its seq ≤ `cut_all(author)`, so a removed device's caps past its cutoff are void. A device with no counting `device_caps` is protocol 1, suite 0x01, `alg` 0x01. The op is never compacted. Each device publishes at vault creation, at join, and at the first save after an upgrade or a capability change. Protocol numbers: 1 = every build before Phase 2; **2 = Phase 2** (reads `device_caps`, op v2 with an Ed25519 block, record keys 7+); 3 = the first build that verifies the hybrid blocks (Phase 3). A build from before 0x1C stores and forwards it as an unknown kind. This table is the only source of "which devices support X": what a writer uses (op version, suite, signature `alg`) comes from it, never from a message an attacker could edit.

**Op v2 (ADR 0013 §4.7, added 2026-12-07).** `SignedOp v2 := Op_bytes(v = 2) ‖ alg u8 ‖ sig`, where `sig` covers `"keylet/v2/op-sig" ‖ alg ‖ SHA-256(Op_bytes)`. `alg` 0x01 = Ed25519 (64 B); 0x02 Ed25519 + ML-DSA-65 (64 + 3309 B) and 0x03 Ed25519 + SLH-DSA-SHA2-128s (64 + 7856 B) parse at those exact lengths but verify only from Phase 3. A reader splits a `SignedOp` by the length of the canonical CBOR `Op_bytes`: it is v2 only if `Op_bytes` is a map whose first key (0) is 2 and the rest is a well-formed block; anything else is split as v1 (last 64 bytes), as before, so a signed op that doesn't decode still counts without effect. The body formats are the same in both versions; the version must match the signature form. **The verifier policy is a table** (object type × policy state → accepted `alg`), never read from the signature: before `pq_required` (Phase 3) device objects accept 0x01 or 0x02 and admin objects 0x01 or 0x03; afterwards only 0x02, resp. 0x03. **Gate:** op v2 is written only when every active device has published protocol ≥ 3. A build from before Phase 2 takes the last 64 bytes of a v2 record as an Ed25519 signature, fails, drops the record without counting it and stalls that author for good, which is why the gate exists. Phase 2 builds publish protocol 2, so in practice they still write only v1. Every other signature (export, Hello, membership, control messages, mailbox segments, admin signatures) keeps its v1 form until Phase 3.

**Version vector:** `{device_id → highest contiguous seq}`. If a seq is missing for longer than a sync round, ask another peer for it. A server that drops ops is detected; it can't forge, change or reorder them.

### 6.5 Snapshots and compaction
Every 1 000 ops or 7 days, a device writes a `Snapshot := { vault_id, epoch, version_vector, items [StoredItem], device_list, settings, created_hlc }`, signed like an op and wrapped as Envelope 0x04. Peers that acknowledge a snapshot can drop ops it covers. Item history is kept inside items, not in the op-log.

**Refined by ADR 0003 §6, §10 and §11 (2026-11-17):** compaction folds causally stable item ops into a per-row base (the `items` table); the Envelope 0x04 wire form signed by its author is the export a sponsor hands a joiner (§11), built on demand. Snapshot id `0¹⁶` is reserved for the local sync-state row.

### 6.6 VK rotation (device removed or marked lost)
1. A device builds `VK' = rand(32)`, `epoch' = epoch + 1`, re-wraps every IK under `KWK'`, and writes a snapshot at `epoch'`.
2. For each remaining active device: `Sealed(kind 0x10, to DKPK, VK' ‖ epoch')`. For the recovery key: `Sealed(0x13, to RPK, VK' ‖ epoch')`.
3. A `vk_rotate` op is signed by the rotating device and published under **both** the old mailbox (as a pointer) and the new one.
4. **Marked "lost"** (not just removed): also generate fresh IKs and re-encrypt every item, because the lost device may hold old IKs. This takes about a second for 10 000 items. *(Moot under ADR 0003 §2: IKs are now per-device at-rest keys, so a lost device's IKs protect only its own disk. Rotation of VK/OLK still applies.)*
5. The removed device loses access to the new mailbox (MBID/MBT changed) and is refused by peers (its DPK/NPK are marked removed). It keeps whatever it already had; no system can prevent that.

**Refined by ADR 0003 §12 (Accepted 2026-11-17):** keys are named `(epoch, commit)`; the `vk_rotate` op is sealed under the genesis (creation-epoch) key, which every member holds, with one 0x10 delivery per remaining device; a `vk_grant` op (0x16) gives existing keys to a device that lacks them (a joiner, or one added concurrently); every device keeps a key ring of all epochs in its encrypted sync state, so old records stay readable; concurrent rotations are resolved by a taint rule that re-rotates until no removed device holds a live key. Step 1's snapshot is not written: item rows are re-sealed locally at the epoch switch, and the export carries the ring.

### 6.7 Clean-cutover chain (ADR 0013 Phase 3, steps 3a–3d, 2026-12-09; VK rotation 2026-12-10)
A clean cutover starts a **new chain** ("q-chain") that is post-quantum from its first record (ADR 0013 "Phase 3 alternative: clean cutover", review V1–V10). Step 3a builds the formats and their checks (`keylet-crypto::{agility, pq, invite}`, `keylet-sync::qchain`, `keylet-sync::mailbox` segment v3); nothing writes them outside tests until the app flow (step 3e). Vectors: `core/vectors/qchain.json`.

**Hybrid signature block `HSig`** (§6.4's block, now verifying): `alg u8 ‖ sig_ed25519[64] ‖ sig_pq`; 0x02 = Ed25519 + ML-DSA-65 (3 374 B, device keys), 0x03 = Ed25519 + SLH-DSA-SHA2-128s (7 921 B, admin key). Both halves sign `M = label ‖ alg ‖ SHA-256(content)`; the PQ half is pure FIPS 204/205 with `label` as its context string and hedged randomness. Verification: the policy table first (on a q-chain the state is always `PqRequired`: devices 0x02 only, admin 0x03 only), then **both** halves, combined with a non-short-circuit AND. Labels (closed, prefix-free, disjoint from every v1 label and from `keylet/v2/pair/hello`): `keylet/v2/op-sig`, `keylet/v2/admin-sig`, `keylet/v2/export-sig`, `keylet/v3/pair/hello-sig`, `keylet/v2/membership-sig`, `keylet/v2/ctl-sig`, `keylet/v2/mb-seg-sig`, `keylet/v2/pq-bind` (reserved), and `keylet/v3/q-genesis-sig` (new in 3a). A build still publishes `alg` 0x01 only in `device_caps` until step 3e.

**Keys.**
- Device ML-DSA-65 key: `ξ = rand(32)`, FIPS 204 `KeyGen_internal(ξ)`; `DPK_pq` 1 952 B. Only ξ is stored, beside DSK under the same protection; the device-key blob becomes `DSK ‖ DKSK ‖ NSK ‖ ξ` (128 B). ξ is created only in a real keystore (never the `0600` stopgap file), written and read back before first use, and never regenerated (ADR 0013 C10; `keylet-crypto::pq::{PqSeedStore, ensure_pq_seed}`; platform stores are step 3e).
- Admin key `ASKq = rand(32)`: `ed = HKDF(ASKq, salt = vault_id, info = "keylet/v2/admin-ed25519", 32)`, `HKDF(ASKq, salt = vault_id, info = "keylet/v2/admin-slh128s", 48) = SK.seed ‖ SK.prf ‖ PK.seed` for FIPS 205 `slh_keygen_internal`; `APKq = ed_pk ‖ slh_pk` (64 B). Never in a keystore: only password-wrapped (invite, `admin_wrap_q`) and, later, sealed to RPK.

**`q_genesis`.** `body := {0: 1, 1: vault_id, 2: hlc, 3: author, 4: APKq[64], 5: [alg ‖ key] (author's DPK_pq 0x02 and fresh DKPK 0x10, ascending), 6: invitee table [{0: device_id, 1: DPK[32], 2: DKPK[1216]}] (1–255 rows, strictly ascending, author included), 7: {0: snapshot length, 1: SHA-256(snapshot)}, 8: [old-chain removal record] (≤ 1 024)}`. `Genesis := {0: body bytes, 1: HSig 0x03 by ASKq, 2: HSig 0x02 by the author}`, both over the body bytes under `keylet/v3/q-genesis-sig`; the author's Ed25519 half is checked under its DPK **in the table**. `chain_id = SHA-256(body bytes)` (V3): signatures are hedged, so re-signing one body gives the same chain.

**Op v3** (every q-chain record). `Op_bytes := {0: 3, 1: chain_id[32], 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind, 7: body}` (the chain id replaces the vault id); `SignedOp v3 := Op_bytes ‖ HSig 0x02` under `keylet/v2/op-sig`, split by the fixed block length; any other `alg` is refused. Admin-signed q-ops carry an 0x03 block in their body; it signs `admin_content` = the op v3 bytes with the body re-encoded without the admin key, under `keylet/v2/admin-sig` (so it binds chain, epoch, author, seq, HLC, kind and body).
- `q_enrol` (0x1D): `{0: device_id (= author), 1: [alg ‖ key] (fresh DPK_pq 0x02 and fresh DKPK 0x10), 2: HSig 0x03}`. It verifies only if the author is in the genesis invitee table, the op block verifies under the **table** DPK and the enrolled `DPK_pq` (proof of possession), and the admin block under the genesis APKq.
- `kit_set` (0x1E): `{0: RPK[1216], 1: FPK[15632], 2: HSig 0x03}`, op block by the setter (V6; FPK since ADR 0013 Phase 4, review fix B8: it reaches other devices only under the admin signature, which covers it). The pre-Phase-4 form `{0: RPK, 1: HSig 0x03}` still decodes and, while the chain holds no `kit_set` with FPK, counts and makes the app ask for a new Kit. **FPK ratchet (ADR 0013 Phase 4b, review S5):** once the chain holds a `kit_set` with FPK under a claimed key (any cutoff), no `kit_set` without FPK counts on it, earlier or later; removing the FPK Kit's setter leaves the chain with no Kit (the app asks for a new one), never back on one without FPK. No product build authors the pre-Phase-4 form (only a test-only cargo feature does); a mover may still carry its own earlier one across (V6), where the same rule applies. A malformed FPK (not 15 632 bytes) makes the record malformed. It counts only while its setter (the op author) holds a key on the chain and is not removed at any cutoff; the latest by `(hlc, author, seq)` wins; a re-cut never inherits it (not even the re-cut author's own, step 3d) and a mover re-issues only a `kit_set` it wrote (V6).

**Q-chain bodies (step 3b).** Exact CBOR maps; `HSig 0x03` (last key) is the admin block by ASKq over `admin_content`:
- `item_put` (0x01), `item_purge` (0x04): as op v1, no admin block.
- `device_add` (0x10): `{0: device_id, 1: DPK[32], 2: [alg ‖ key] (DPK_pq 0x02, DKPK 0x10), 3: HSig 0x03}` (a device paired onto the chain, V10).
- `device_remove` (0x11) / `device_lost` (0x12): `{0: target, 1: cutoff, 2: origin, 3: HSig 0x03}`, `origin` = `0` (the author's own old-chain removal re-issued at enrolment, CU4) or the 32-byte `chain_id` the removal was first made on (native, or relayed, CU8). A device may relay its own removal.
- `history_purge` (0x17): `{0: unsigned op v1 body (no key 2), 1: HSig 0x03}`; floor above the op's HLC is malformed.
- `device_wipe` (0x18): `{0: target, 1: HSig 0x03}`.
- `q_taint` (0x1F, CU6b): `{0: target, 1: HSig 0x03}`. Removes no one; lowers chains the target authored to fallback rank.
- `q_carry` (0x20, CU5): `{0: [carry write]}`, 1 to 65 536 writes, no admin block; `carry write := [item_id, field, hlc, device, value, src]` with the **original** write id `(hlc, device)` and `src` 0 = written on the old chain, 1 = on a q-chain (CU9).
- `q_vk_rotate` (0x21) and `q_vk_grant` (0x22): see "VK rotation" below. Only `item_put` and `q_carry` may carry an op `epoch` other than 0.

**Snapshot object** (the genesis key 7 reference): `{0: 1, 1: nonce[32] (random), 2: [carry write], 3: [purged item_id] (ascending, unique)}`; key 7 holds its byte length and SHA-256. The nonce keeps the hash from confirming a guess of the content. It travels encrypted on the new mailbox (3c).

**Q-registry** (ADR 0003 §5 on a q-chain, ADR 0013 CU3; `keylet-sync::qreg`). Order-free over the genesis and every verified record. A device *claims* a key by its enrolment (the author: the genesis `author_keys`) or by a `device_add` of it by a claiming device; an invitee with two different enrolled ML-DSA keys has no key (C8); an added device's key is its first add's by `(hlc, author, seq)`. **Removals count** from any claiming author, whatever its own cutoff; `cut(d)` is their minimum cutoff. Everything else counts under the strict rule (author trusted, signed under its one key, `seq ≤ cut(author)`): trust through adds, content, purges and wipes. Content = the snapshot's writes and tombstones, plus counting `item_put` writes (id `(op hlc, author)`, src 1), `q_carry` writes, `item_purge` tombstones and `history_purge` floors; a src-1 write whose author has `cut = 0` is void (CU9). An `item_purge` tombstones the item whatever record brought it in (V7).

**Chain choice** (`keylet-sync::cutover`, ADR 0013 CU4–CU9). Every rule reads the old view frozen at the device's first crossing (V2). A genesis whose HLC is more than 24 h ahead of local time is refused when opened (B-T7). Level of an opened chain: 0 if the list check fails (every device in the frozen old view or an opened chain's invitee table, minus devices removed in an opened chain, is invited or named by an embedded removal that checks: an old-chain `device_remove`/`device_lost` that opens under the reader's OLK, verifies under its author's DPK in the reader's old view and is admin-signed under the old APK), if its author is removed outside it or natively with cutoff 0, or, before crossing, if its author is removed in the device's old view; 1 if its author is only tainted; else 2. The device sits on the greatest eligible chain by `(level, hlc, author, chain_id)`. Invite keys (V1): an enrolled or added device's from that record (DPK from the table); else the frozen old view's; else the invitee table of an opened chain.

**Invite** (stand-alone, content-addressed in the old mailbox, never an old-chain op: K1). `QInvite := {0: 1, 1: vault_id, 2: chain_id, 3: invitee device_id, 4: Sealed 0x18}`, address `SHA-256(QInvite)`. With `ctx = "keylet/v1/q-invite" ‖ chain_id ‖ device_id ‖ DKPK` (DKPK from the genesis table):
```
MKey_q = Argon2id(NFKC(pw), salt_q = rand(16), params_q)        params_q: class floors, m ≤ 256 MiB
IWK    = HKDF(MKey_q, salt = vault_id, info = "keylet/v1/q-iwk" ‖ chain_id ‖ device_id, 32)
inner  = Envelope(0x0C, IWK, epoch 0, ASKq ‖ VKq, ctx_aad = ctx)
invite = Sealed(0x18, to DKPK, salt_q ‖ u32 m ‖ u32 t ‖ u32 p ‖ inner, ctx_aad = ctx)
```
Opening: the Sealed box (another chain, device or key fails), then the parameters (memory above 256 MiB is refused before any Argon2 runs), then Argon2 and the inner envelope (a wrong password fails). The opener checks that ASKq gives the genesis APKq and that the genesis verifies, then re-wraps under its **own** fresh `salt_pw` and class parameters: `wrap_pw = Envelope(0x05, LUK, VKq ‖ u32(0))` and `admin_wrap_q = Envelope(0x0A, AWKq, ASKq)` with `AWKq = HKDF(MKey, salt = vault_id, info = "keylet/v3/admin-wrap-q" ‖ chain_id ‖ device_id, 32)`, and deletes the invite.

**Segment v3** (q-chain mailboxes): `{0: 3, 1: vault_id, 2: epoch, 3: commit, 4: writer, 5: VV, 6: [record], 7: [control], 8: chain_id} ‖ HSig 0x02` under `keylet/v2/mb-seg-sig`, padded and sealed as Envelope 0x09 like v1. A pre-3a reader splits off 64 bytes, fails to decode and drops it.

**Mailboxes (step 3c, `keylet-sync::qsync`).**
- *New mailbox*, one per chain key (one per chain until a rotation): `K(label) = HKDF-SHA256(ikm = VK, salt = vault_id, info = label ‖ chain_id ‖ u32_be(epoch), 32)` (the genesis key: VKq, epoch 0) with `OLKq = K("keylet/v3/q-olk")`, `MBIDq = K("keylet/v3/q-mailbox-id")[0..16]`, `MBTq = K("keylet/v3/q-mailbox-token")` (`keylet_crypto::q_mailbox_keys`); reader ids as §9.3 under `MBTq`. Its segments are v3 with the key's `epoch` and `commit` (genesis key: `epoch = 0`, `commit = chain_id`, key id `(0, chain_id)`), signed by the writer's q-chain keys; a reader takes a writer's VV as an ack only if the block verifies under a key that writer holds on the chain.
- *Old mailbox*: invites, geneses and enrolment notices travel in v3 segments sealed under the old OLK of the mailbox the recipient reads, `chain_id` = the chain they concern, one segment per recipient group. Each object is self-authenticating, so the segment's writer is not checked. The old engine skips these segments; the cutover takes them from the same downloads.
- *Objects* in a v3 segment's key 7 list: `{0: 1, 1: genesis}`, `{0: 2, 1: invite}`, `{0: 3, 1: signed q_enrol}` (old mailbox: tells devices that can't open the chain where a device went, B-T12; verified against the genesis), `{0: 4, 1: index, 2: count, 3: part}` (new mailbox only: the snapshot object in parts of at most 3 MiB, at most 1 024 parts, accepted only when the reassembled bytes match the genesis length and SHA-256). Unknown types are skipped. The author sends the genesis once to every old peer and invitee (one segment per mailbox), each invite in a segment of its own to its invitee, and the snapshot to every invitee on the new mailbox (one segment set for every invitee with the same needs); a joiner sends the genesis and its `q_enrol` to every old peer.
- *What goes where*: each device sends, on each chain it holds VKq for, every verified record (any author) a member hasn't acknowledged or had from it, members being the invitees and added devices not removed there. Since the VK rotation, a record goes only in segments under the key it was written or received under, and only to a member that holds that key by a counting key op. Nothing is resent once the server stored it (a segment leaves the server only when read or at its 90-day expiry, and an invitee unread for 90 days is removed by V9).

**Retirement and the archive (step 3c).** Decided from new-chain records only (V5). An invitee of the current chain is *settled* at its first enrolment on any chain the device opened (the author: the genesis HLC), its first counting removal, or, still pending, at genesis + 90 days once that has passed. Once every invitee is settled the old mailbox is *retired*: only ADR 0008 wipe-pending deliveries go there. The device is read-only on the old chain from its crossing (no item writes; device removals and wipes for devices left behind are still written there). The archive is deleted 90 days after the last invitee settled: every old item becomes a tombstone and every old item-op record is dropped; device ops stay; old-mailbox records are no longer taken (control messages still are). **V9:** at a password entry 90 days after the genesis, every invitee of the current chain that enrolled on no chain the device opened and isn't removed is removed there (`device_remove`, cutoff 0, native).

**Old-chain control after crossing (step 3d, V4).** Until a device crosses (enrols anywhere) its old engine still obeys an old-chain wipe order and old-mailbox `LockAll`, invite or not: a lost device that never joins stays wipeable. From the crossing on, both are ignored (`Engine::honours_old_control`, set from the archive state on every load). Old-mailbox `wiped` reports from devices left behind are still taken: the old mailbox's wipe-pending delivery runs until one arrives (V5).

**Control messages on a q-chain (step 3d).** A v3 segment's key 7 list also carries `{0: 5, 1: signed control}` on a chain's own mailbox. `signed control := content ‖ HSig 0x02` under the existing label `keylet/v2/ctl-sig` (no new label: the type is inside the signed content), split by the fixed block length; `content` is canonical CBOR:
- `LockAll := {0: 1, 1: vault_id, 2: chain_id, 3: sender, 4: hlc, 5: nonce[16]}`;
- `Wiped := {0: 2, 1: vault_id, 2: chain_id, 3: device_id, 4: hlc, 5: [wipe_author, wipe_seq]}`.

Checks (ADR 0008 §2–§3 as on the old chain): only from a segment whose writer's block verifies; same vault; `chain_id` = the chain whose mailbox carried it. `LockAll` counts only on the chain the receiver sits on, from a member active there, under the sender's one key (the strict rule's), with `hlc` above the persisted per-sender high-water mark and at least 30 s past it, not more than 10 min before the receiver's unlock, not more than 24 h ahead. The sender is rate-limited to one per 30 s; a queued one is dropped after 10 min. `Wiped` counts once, from the target of a counting q `device_wipe` naming that `(author, seq)`, under any key it claimed on the chain.

**Wipes on a q-chain (step 3d).** Remove and wipe writes, per device, a q `device_remove` (cutoff = what the remover holds of it) and a q `device_wipe`, both under ASKq. A wipe counts under the strict rule (its author trusted, within its cutoff), so a late remover wipes no one. *Delivery:* a member removed by a counting wipe that joined the chain (it still holds VKq, the genesis key; content written after its removal is under a rotated key it doesn't hold) and hasn't reported `wiped` is sent, on the chain's mailbox and as its only reader, every `q_enrol`, `device_add`, `device_remove`/`device_lost`, `device_wipe` and `q_taint` record it hasn't had from this device (never content, Kit or purge records), for 90 days from the order; what was sent is persisted, so nothing is resent. A device that never joined the chain can't read it: it is also removed and wiped on the old chain (old ASK, ADR 0008), which it obeys until it crosses and which reaches it through the old mailbox even once that is retired (V5).

**Recovery Kit on a q-chain (step 3d, V6, owner answer 6).** Two phases as §7.1: the device makes RK and shows the kit; on commit it writes `kit_set(RPK, FPK)`, then seals (suite 0x02 since ADR 0013 Phase 4, §7.1's suite rule) `recovery_wrap_q = Sealed(0x13, to RPK, VKq ‖ u32(0), ctx_aad = "keylet/v3/rk-wrap-q" ‖ vault_id ‖ chain_id ‖ device_id)` and `admin_rk_wrap_q = Sealed(0x15, to RPK, ASKq, ctx_aad = "keylet/v3/rk-admin-q" ‖ vault_id ‖ chain_id ‖ device_id)` into the schema-v7 `q_recovery` table (`chain_id`, `rpk`, both wraps), and re-seals the header's `recovery_wrap` (this database's VK, §7.1) and `admin_rk_wrap` (the old admin key, if this device holds it) to the new RPK, setting the header's `rpk` to it (the old Kit is void; since build note 3e-4, re-sealed rather than dropped, so the new Kit can reopen the database). Opening checks that the chain's counting `kit_set` has this RPK (a Kit whose setter was removed, or of another chain, opens nothing), that the epoch is 0 and that ASKq gives the genesis APKq. Since the VK rotation the plaintext is `VKq ‖ u32(0)` followed by `u32 epoch ‖ VK` for every chain key above epoch 0 the device holds; while the Kit counts, saving the cutover state re-seals it whenever the ring changed. A recovered device checks each key against its rotation's commit. **Every member, not only the setter (ADR 0013 3f fix):** on seeing the counting `kit_set` a member re-seals its header's `recovery_wrap` to that RPK and sets `rpk` (its `admin_rk_wrap` is dropped and re-sealed at the next password unlock), and writes its own `q_recovery` row once it holds ASKq; seals to any other RPK are deleted. When no Kit counts on its chain (the setter removed, or a re-cut, V6), a header sealed to a chain `kit_set` RPK loses its Recovery wraps and every `q_recovery` row is deleted, so a void Kit opens nothing on any member (N6: the app asks for a new Kit). **Suite 0x02 on the chain (ADR 0013 Phase 4).** Members take FPK from the counting `kit_set` and keep it in the header's `fpk`. A seal of the member's in the wrong suite for that Kit (any header or `q_recovery` seal in suite 0x01 while the Kit has FPK, or the header's `fpk` not the Kit's) is redone at the next save of the cutover state, the `q_recovery` rows once the member holds ASKq; so once a Kit with FPK counts, no suite-0x01 Recovery seal is left on any member that has saved since. A counting Kit without FPK (made before Phase 4) sets the "new Recovery Kit" flag of the cutover status (owner answer 6c: upgrade by making a new Kit); the new Kit's commit replaces every seal, and the old Kit opens nothing.

**Password change on a q-chain (ADR 0013 build note 3e-4).** ADR 0003 §13 as on the old chain. `password_change` (0x13) on a q-chain is `{0: [[device_id, delivery]] (ascending, unique, 1–1 024, never the author), 1: HSig 0x03}`, admin block under ASKq, written under the genesis key; it counts under the strict rule. Its HLC is above every password change the author holds on the chain; per chain, the counting change with the highest `(hlc, author, seq)` that lists the device and is above its marker is applied, and the marker (a local record) never goes down. *Delivery:* `Sealed(0x11, to the recipient's q DKPK, payload, ctx_aad = "keylet/v3/q-pw-delivery" ‖ chain_id ‖ recipient ‖ author ‖ u64 seq)`, at most 8 KiB. *Payload:* a canonical CBOR array of 1–4 entries `{0: salt[16], 1: {0: m, 1: t, 2: p}, 2: LUK[32], 3: admin_wrap_q, ?4: admin_wrap}`, each derived from the new password with that entry's salt and parameters for the recipient (`LUK`, `admin_wrap_q` of ASKq under AWKq, and, if the author holds it, `admin_wrap` of the old admin key under AWK). One entry with the parameters of the recipient's old-chain record; a device paired onto the chain has none there and gets one entry per distinct class row (§5.1) plus the author's own. The recipient takes only an entry whose parameters equal its own, then sets its header's salt and `wrap_pw` (its database VK under `LUK`), the chain's `q_keys` row (`wrap_pw` = VKq under `LUK`, `admin_wrap_q`) and, on a vault with an old chain, `admin_wrap`. The author also re-issues an invite (§6.7 invite, same format) under the new password to each pending invitee of its chain; a device keeps up to 4 invites per chain and tries the newest first. Once crossed, a device ignores old-chain `password_change` ops (V4).

**VK rotation on a q-chain (2026-12-10, ADR 0013 "New-chain VK rotation on removal", QK1–QK9).** As §6.6 refined by ADR 0003 §12, on a q-chain:
- *Key names.* `(epoch, commit)`, `commit = HMAC-SHA256(key = VK, "keylet/v3/q-vk-commit" ‖ vault_id ‖ chain_id ‖ u32 epoch)` (`keylet_crypto::q_vk_commit`); the genesis key is VKq, named `(0, chain_id)`.
- *`q_vk_rotate` (0x21):* `{0: epoch (≥ 1), 1: commit[32], 2: [excluded device_id] (ascending, ≤ 1 024), 3: [[device_id, delivery]] (ascending ids, ≤ 1 024)}`, op block only, written under the genesis key (op epoch 0). Excluded = every device removed in the writer's view; deliveries = every other device active there.
- *`q_vk_grant` (0x22):* `{0: device_id, 1: [[epoch, commit]] (ascending, 1–4 096, epoch ≥ 1), 2: delivery}`, op block only, under the genesis key.
- *Delivery:* `Sealed(0x10, to the recipient's q DKPK, n × (u32 epoch ‖ VK), ctx_aad = "keylet/v3/q-vk-delivery" ‖ chain_id ‖ recipient ‖ author ‖ u64 seq)`, the q DKPK being the one bound to the recipient's one ML-DSA key by its `q_enrol`, its `device_add` or the genesis `author_keys`. A key is taken only if its epoch and commit match the op's list and a verified rotation names it.
- *Validity:* a rotation counts under the strict rule; epochs are dense (1, or a valid key at the epoch below).
- *Write key:* item content (`item_put`, `q_carry`) only. It is the best held, valid key by `(epoch, hlc, author, commit)` that no device removed in the writer's view may hold. A removed device may hold a key if a counting key op names it, if it wrote the key, or if it may have been keyed on the chain and a counting rotation of the key doesn't list it as excluded. The genesis key is exposed by any such removal. A device that holds no clean key and is active rotates first.
- *Grants:* a device grants its held keys above epoch 0 to active devices lacking them. It does so only once every device that any verified rotation naming the key excludes is removed in its own view.
- *Ring:* never pruned; kept in the cutover state (below), carried by the pairing export and sealed to the Kit.

**Pairing onto a q-chain (step 3d, V10).** A device that has crossed pairs only onto its chain; one that holds an invite (or opened a chain) without crossing doesn't pair. The sponsor writes a q `device_add` (the joiner's DPK and `[alg ‖ key]`: its ML-DSA-65 key from its record's key 7, required, and its X-Wing key from key 7 or else the record's DKPK) and sends a **version 2 Welcome** (§8.5, ADR 0003 §11) pinning the **q-chain export** `{0: 1, 1: export_id[16], 2: genesis, 3: [signed record], 4: [snapshot object]}` (canonical CBOR, at most 256 MiB, every verified record the sponsor holds); since the VK rotation two more entries follow, `5: [[author, seq, epoch, commit]]` (the key each record above epoch 0 travels under) and `6: [[epoch, commit, VK]]` (the sponsor's ring, each checked against its commit and a rotation naming it), and the sponsor grants the joiner its keys after the add; a 5-entry export still joins. The joiner checks the export's length and SHA-256, that the genesis hashes to the Welcome's `chain_id` and is for this vault, that ASKq gives its APKq, verifies every record and the snapshot, and requires a counting add that makes it active under its own ML-DSA key. It then sits on that chain with an empty frozen old view (it never had an old chain).

**Local state (step 3c).** The cutover state (opened chains with their genesis, snapshot, verified and pending records, mailbox cursors and acks; seen geneses; stored invites; enrolment notices; queued old-mailbox objects; the frozen view; the archive flag) is one CBOR value sealed as a local record (Envelope 0x0B, LRK of the write key, ctx `"keylet/v1/local" ‖ vault_id ‖ "q_cutover"`, pad floor 4 KiB) in the schema-v6 `cutover` table. It never holds VKq or ASKq: those are the opened invite's local re-wraps (`wrap_pw`, `admin_wrap_q`, own salt and parameters) in the `q_keys` table. On load every genesis, record and snapshot is verified again. Since step 3d the state (version 2) also holds the per-sender q `LockAll` high-water marks, the accepted q `wiped` reports and what was sent to each wipe-pending member; a version 1 state still loads. Since the VK rotation (version 3) each chain entry also holds the ring (`[epoch, commit, VK]` for keys above epoch 0, each checked against its commit on load), the key of each record above epoch 0, and the per-key mailbox cursors and sends; VKq itself is still never in it. Versions 1 and 2 still load.

## 7. Recovery Key and encrypted backup

### 7.1 Recovery Key
```
RK        = rand(16)
Kit text  = Crockford-Base32(RK ‖ crc16(RK)) = 29 characters shown in groups of 4, e.g. "7KQ2-9WXM-…", plus a QR of the same
RSK, RPK  = X-Wing.DeriveKeyPair(seed = HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v1/recovery-kem", 32))
FSK, FPK  = FrodoKEM-976-SHAKE.KeyGen with randombytes = HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v2/recovery-frodo", 88)
            (s[24] ‖ seedSE[48] ‖ z[16], the reference keygen's one randombytes call; FPK 15 632 bytes; ADR 0013 Phase 4)
backup_id = H("keylet/v1/backup-id" ‖ RPK)[0..16]
BRT       = HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v1/backup-read", 32)   (backup read token)
```
`RPK` lives in synced vault state, so every device can seal to it. `RSK` and `BRT` exist only in memory while someone types or scans the Kit.

**Suite rule (ADR 0013 Phase 4).** Every seal to the Kit (kinds 0x12, 0x13, 0x15) is suite 0x02 (§4) when the sealer knows the Kit's `FPK`, and suite 0x01 only for a Kit made before Phase 4. Every Kit made since has FPK: a new vault's Kit, a §7.1 rotation, and a chain Kit (§6.7, where FPK is published in the admin-signed `kit_set`). The header keeps `fpk` (schema v8, NULL until a Kit with FPK) beside `rpk`, so every re-seal (password change, VK rotation, the admin key after an unlock) keeps the suite. Opening reads the suite byte and derives what it needs from RK (RSK, and FSK for 0x02), so a Kit opens both suites. A pre-Phase-4 Kit keeps working until a new Kit replaces it; on an upgraded vault the app asks for one (§6.7).

Encoding details (implemented in `keylet-crypto::recovery`; vectors in `core/vectors/recovery.json`):
- **Alphabet** (Crockford): `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. The 18 bytes `RK ‖ crc16` are 144 bits, read most significant bit first in 5-bit groups: 28 full symbols, and a 29th symbol holding the last 4 bits plus one zero padding bit. A non-zero padding bit is rejected.
- **crc16** is CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no xorout; check value `"123456789"` → 0x29B1) over the 16 bytes of RK, appended big-endian. It catches typos only; it is not a MAC.
- **Display:** groups of 4 separated by `-`; the 29 symbols make 7 groups of 4 and a last group of 1, e.g. `000G-40R4-0M30-E209-185G-R38E-1WXK-E`.
- **Parsing** ignores case, spaces, other whitespace and `-`. `I` and `L` read as `1`, `O` as `0`; `U` and everything else outside the alphabet is invalid. Results, in this order: `BadCharacter { position }` (first invalid symbol within the first 29; `position` counts symbols only, from 0), `TooLong` (more than 29 symbols), `Incomplete` (fewer than 29), `BadChecksum`.
- **Local header (schema v2):** a device stores `rpk` (the 1216-byte `RPK`) and `recovery_wrap = Sealed(kind 0x13, to RPK, plaintext = VK ‖ u32(epoch), ctx_aad = "keylet/v1/rk-wrap" ‖ vault_id ‖ device_id)` next to `wrap_pw`. Both are NULL on vaults created before v2. RK itself is never stored.
- **Recovery (forgot the master password):** parse the Kit → derive `RSK` → open `recovery_wrap` → `VK` and `epoch` (the epoch must equal the header's) → pick a new master password: new `salt_pw`, same KDF parameters, new `wrap_pw` (kind 0x05). VK and every item key are unchanged, and the Kit keeps working. A Kit that parses but does not open the wrap is `WrongRecoveryKey`, distinct from a wrong password.
- **Rotation / first-time creation** on an unlocked device, in two phases. *Begin:* generate `RK2` and derive `RPK2`, hold them in memory only (zeroized on cancel, on a second begin, and on lock) and show the new Kit; nothing is written, so the old Kit still works. *Commit* (after the person has confirmed they saved the new Kit): seal VK to `RPK2` and replace `rpk` and `recovery_wrap` in one SQLite statement; only now does the old Kit stop opening the vault. Starting a new Kit requires the master password, because commit also re-seals the admin key to `RPK2` (`admin_rk_wrap = Sealed(kind 0x15, to RPK, ASK, ctx_aad = "keylet/v1/rk-admin" ‖ vault_id ‖ device_id)`); only the offer right after a recovery skips it, using the admin key that recovery opened. Recovery opens `admin_rk_wrap` and re-wraps ASK under the new password. The same path adds a Recovery Key to a vault that has none.

Uses:
- **Forgot the master password but still have a device:** enter RK → derive RSK → open `Sealed(0x13)` (stored in the local header) → VK → choose a new master password; it reaches every other active device as a §5.3 change, signed with the ASK the Kit opened (ADR 0003 §13).
- **Lost every device:** restore from the backup (§7.3).

Rotation ("I lost my Recovery Kit"): any unlocked device makes `RK2`, shows it once, publishes `RPK2` (op `recovery_rotate`), re-seals VK to it, deletes the old backup slot, and creates a new one.

### 7.2 Backup slot on Keylet Sync
Created once, by the device that generated RK (it holds RK in memory at that moment): `PUT /backup/{backup_id}` with `H(BWT)` and `H(BRT)`. Writing needs `BWT`, which any device can derive from VK. Reading needs `BRT`, which only the Recovery Kit gives. After a VK rotation, the rotating device presents the old `BWT` to set `H(BWT')`.

### 7.3 Backup contents
```
BackupPlain := CBOR { 0: v=1, 1: vault_id, 2: epoch, 3: VK, 4: Snapshot (Envelope 0x04 bytes), 5: created_hlc, 6: seq u64 }
Stored      := Sealed(kind 0x12, to RPK, BackupPlain, ctx_aad = backup_id ‖ u64(seq))
```
Written ≥10 min after the last change and at most once an hour. The server keeps the latest 2 versions. Size cap 50 MB. Attachments are excluded (they stay on devices) and the UI says so.

**Restore on a fresh device:** scan the Kit → RK → derive RSK, `backup_id`, BRT → `GET /backup/{backup_id}` with BRT → open the sealed box → VK + snapshot → set a new master password → this device becomes the root of a new device list (the old devices are marked lost, so §6.6 step 4 runs).

**Strength:** an attacker with the full server database needs RK (128 bits) to read a backup. The master password plays no part in it, so there's nothing to guess.

## 8. Pairing protocol (QR code + Bluetooth LE)

### 8.1 Roles
- **Displayer** shows the code (usually the desktop). **Scanner** reads it (usually the phone).
- Separately, the **sponsor** is the device already in the vault and the **joiner** is the new device. Either can be the displayer. The QR flags which.

### 8.2 QR content
```
"KEYLET1:" ‖ Base32(secret[16] ‖ flags u8 ‖ crc16)
flags: bit0 = displayer is sponsor, bit1 = displayer accepts the LAN fallback,
       bit2 = displayer speaks pairing v2 (always set; a QR without it is refused: "Update Keylet on the other device first")
Valid for 120 s. One use. Regenerated on dismiss, and replaced on screen every 60 s (the one before it stays valid until its 120 s are up).
```
6-word fallback: `code` = 6 words from the EFF short wordlist (1 296 words, ≈ 62 bits), one use, valid while the sponsor waits (5 minutes at most).

### 8.3 Bluetooth LE transport
- `svc_uuid = UUIDv8(HKDF(secret, salt = "keylet/v1/ble", info = "svc", 16))`, so observers see a random UUID with no link to Keylet.
- **The scanner (phone) advertises** `svc_uuid` as a GATT peripheral. **The displayer (desktop) scans** and connects as central. This works with `btleplug` on Windows/Linux, which supports only the central role.
- GATT: one write characteristic (central → peripheral) and one notify characteristic (peripheral → central). Frames: `u16 len ‖ bytes`, chunked to the negotiated MTU.
- BLE link-layer pairing/bonding is **not used and not trusted**. All security comes from the steps below.

### 8.4 Handshake
```
1. CPace (draft-irtf-cfrg-cpace-21, CPACE-RISTR255-SHA512), initiator A = scanner, responder B = displayer
     PRS = secret (QR) | UTF-8 of the normalized 6 words (fallback)
     CI  = "keylet/v1/pair/scanner" ‖ "keylet/v1/pair/displayer";  ADa = ADb = empty
     sid = rand(16), chosen by A and sent in clear with A's first message
     → ISK (64);  K = HKDF(ISK, salt = sid, info = "keylet/v1/pair/k", 32)
2. Key confirmation: A sends HMAC(HKDF(K,…,"cA"), T), B sends HMAC(HKDF(K,…,"cB"), T)
     T = transcript hash of all messages so far. Abort on mismatch (wrong code or attacker).
3. Channel keys: k_ab = HKDF(K, "keylet/v1/pair/ab"), k_ba = HKDF(K, "keylet/v1/pair/ba")
     messages = AEAD(k, nonce = u64 counter (zero-padded to 24 bytes), msg, aad = "keylet/v1/pair" ‖ T)
4. Hello exchange, commit first (pairing v2, ADR 0013 §4.1):
     Hello := { device_id, DPK, DKPK, NPK, platform, role, version = 2, nonce = rand(32),
                sig = Ed25519(DSK, "keylet/v2/pair/hello" ‖ T ‖ H(fields)) }
     B → A  commit = SHA-256("keylet/v2/pair/hello-commit" ‖ helloB)   (B has not seen helloA)
     A → B  helloA
     B → A  helloB   (A aborts unless it matches commit)
5. SAS: 4 emoji = 4 × 6 bits of HKDF(K ‖ T_final, "keylet/v2/pair/sas") over a fixed 64-emoji table.
     Both screens show them, and the user must tap "They match" on both devices: the sponsor's tap sends
     the Welcome, and the joiner's releases it (ADR 0003 §9). The apps may put the tap and the master password
     on one screen, as long as the emoji are on that screen and nothing is sent before the tap.
```
Because the side that speaks last is bound by its commitment before it sees the other Hello, and the side that speaks first can't predict the reply, someone who saw the code and sits in the middle matches the emoji with probability 2^-24 per attempt, and each attempt burns a code. A device refuses a peer Hello without version 2 or without the nonce ("Update Keylet on the other device first"); there is no v1 mode.

Exact message bytes, key-confirmation order, the channel nonce, Hello encoding and the SAS emoji table: ADR 0003 §9.

### 8.5 Welcome (sponsor → joiner, inside the channel)
`Welcome := { vault_id, epoch, VK, device_list (signed state), RPK, sync_mode, server_url, pw_verify (§8.6) }`.

**Sealed (pairing v2, ADR 0013 §4.1).** After the Hellos the joiner sends its device record as Sealed kind 0x17 to the sponsor's `DKPK`, and the sponsor sends the Welcome as Sealed kind 0x16 to the joiner's `DKPK`, both inside the CPace channel (ctx_aad in §4). A recorder therefore has to break CPace **and** X-Wing to read VK, ASK, `pw_verify` or RPK. The ctx_aad holds only values both sides know before opening (the device ids from the Hellos and `T_final`); the joiner checks the Welcome's `vault_id` against the export after opening. Each side validates the peer's X-Wing key (length and the FIPS 203 modulus check) when it parses the Hello. A v2 device never sends or accepts an unsealed Welcome. The sponsor also signs and publishes `device_add(joiner)`. Bulk vault data then syncs over the home network, the internet or Keylet Sync (§9). BLE carries only keys and a few KB of state.

**Version 2 (ADR 0013 V10, step 3d):** a sponsor that has crossed to a q-chain sends `{0: 2, …}`: key 2 is 0, key 3 is VKq, key 6 the chain's counting Kit RPK (if any), key 8 pins the q-chain export (§6.7), key 9 is absent, and key 10 = `{0: chain_id, 1: ASKq}`. Version 2 without key 10, or with key 9, or with an epoch other than 0, is invalid; a version above 2 is "update this device". A version 1 Welcome still ignores integer keys ≥ 10 other than 11. **Key 11 (ADR 0013 Phase 4b, both versions):** `SHA-256(FPK)` of the Kit named by key 6, present exactly when that Kit has FPK (32 bytes; never without key 6). FPK itself travels in the export (old chain: export body key 13; q-chain: the admin-signed `kit_set` in the chain records), which keeps the Welcome inside the 8 KiB pre-auth frame. The joiner refuses a Welcome whose key 11 (or key 6, on a q-chain) disagrees with the export, and seals every Recovery seal in suite 0x02 from the start.

**Refined by ADR 0003 §11 (2026-11-17):** exact Welcome encoding; `device_list` is replaced by a reference (length + SHA-256) to the sponsor's signed export, whose device ops are checked against the genesis anchor in the Welcome; sync mode and server URL are reserved keys until 3.3/3.4. Making a Welcome needs the master password again on the sponsor.

### 8.6 Master password on the joiner
The joiner asks for the master password and checks it against `pw_verify = { salt_pw_S, params_S, tag = HMAC(HKDF(MKey_S, "keylet/v1/pw-verify"), vault_id) }`, sent only inside the pairing channel. After a match, the joiner derives its own `salt_pw`/`params` and writes its `wrap_pw` (§5.1). This is the only password-derived value that ever crosses devices. It goes only to a device the user just paired in person, and that device will hold an equally guessable `wrap_pw` anyway.

**Refined by ADR 0003 §11:** `tag = HMAC-SHA256(HKDF-SHA256(MKey_S, salt = ∅, info = "keylet/v1/pw-verify", 32), vault_id)`; the sponsor's parameters must pass the same floor and ceiling checks as a stored header.

### 8.7 Fallback transport
For the 6-word code, or a QR on a device without Bluetooth: the same CPace handshake over the home network. Peers find each other with an mDNS service whose instance name is `HKDF(first word, ∅, "keylet/v1/pair/lan", 8)` (hex). Only the first word is used, so a LAN observer can't guess the whole code offline (ADR 0003 §9). For a QR the name is `HKDF(secret, ∅, "keylet/v1/pair/lan-qr", 8)`: the secret has 128 random bits, so its hash can't be guessed. While adding a device the sponsor listens for the six words and the current QR at once; the first handshake message on any of them ends the others, so one session still allows one guess. The "Bluetooth only" setting disables this path.

## 9. Sync transport

### 9.1 Home-network discovery
mDNS service `_keylet._udp`, instance name `tag = HMAC(DK, u64(unix_time / 600))[0..8]` (hex). It rotates every 10 minutes, so only devices holding VK can recognize a sibling, and no device name or stable ID is broadcast. Keylet never attaches iroh's own mDNS or DNS/pkarr address lookup, so the stable EndpointId is never broadcast or published (§14 Q3).

### 9.2 Peer connections (iroh 1.x)
- Endpoint built with `Builder::empty()` (no address lookup, no default relays). Keylet then sets its relay to the Keylet Sync relay only, never n0's public relays, and adds one app-supplied `AddressLookup`. It is fed by §9.1 (LAN addresses) and the device records (relay URL). "Sync only at home" sets no relay at all.
- QUIC through iroh, ALPN `"keylet/sync/1"`, authenticated by NPK (EndpointId).
- **Vault membership proof**, both directions, immediately after connecting: `sig = Ed25519(DSK, "keylet/v1/peer" ‖ exporter)`, where `exporter` = TLS keying-material exporter (label `"EXPORTER-keylet-peer"`, 32 bytes). This binds the proof to this connection. Close if the DPK/NPK pair isn't an active device record.
- Messages: `VV` (version vector) → `WANT` (ranges) → `OPS` (Envelopes 0x03, still OLK-encrypted inside QUIC) → `ACK`.

### 9.3 Keylet Sync (drop box)
- Address: `MBID` (§3). Auth: `Authorization: Bearer base64url(MBT)`. The server compares `H(MBT)` in constant time. **No accounts and no device keys on the server.**
- `POST /mb/{MBID}/ops` uploads Envelope 0x03 blobs, padded with Padmé, with a 1 KiB floor (§14 Q6). `GET /mb/{MBID}/ops?after=cursor` downloads. `POST /mb/{MBID}/ack` per device cursor (the device ID is an HMAC under MK, not the raw `device_id`).
- Deletion: when every registered cursor has passed a blob, or after 90 days.
- The "home network first" rule: wait 30 s for direct ACKs, then upload only if some active device hasn't acknowledged.
- Push: devices register APNs/FCM tokens under the mailbox. Pings carry no payload (`{}` / content-available only).
- Rotation (§6.6) creates a new mailbox. The old one keeps only a pointer op, then expires.

**Refined by ADR 0003 §14 (Accepted 2026-11-17):** one mailbox per ring key; reader ids are per-mailbox HMAC pseudonyms; segments are Envelope 0x09 under OLK, signed by the writer and carrying its VV; uploads go, per peer, to the newest mailbox that peer can open (this replaces the pointer op); the server API is binary and sans-accounts, with proof of work on mailbox creation; the core is sans-IO and the platform runs HTTP.

## 10. Browser extension ↔ app

- Chrome launches the native host `app.keylet.nm` (manifest `allowed_origins` = Keylet's extension ID only). The host relays over a per-user Unix socket / named pipe (owner-only permissions) to the running app.
- **Pairing (once per browser profile):** the extension creates an X25519 keypair (kept in `chrome.storage.local`). The app shows a 6-digit SAS from `HKDF(X25519(app, ext) ‖ nonces, "keylet/v1/ext/sas")` and the extension shows the same. The user confirms in the app.
- **Each session (v2, ADR 0013 §4.2):** ephemeral X25519 + the static keys, plus one ephemeral ML-KEM-768 exchange (the extension sends `kem_pk`, the app answers `kem_ct`) → `HKDF(salt = th, X25519 ×3 ‖ ss_mlkem, "keylet/v2/ext/keys")` → two directional AEAD keys with counter nonces. `th` covers both KEM fields. Authentication is unchanged (the paired X25519 statics). The app accepts the classical v1 session for one release cycle after Phase 5 (`keylet_ext::V1_ACCEPTED`); the extension sends only v2. A pairing that has completed one v2 session is pinned (`"v2": true` on its record) and never gets v1 again (ADR 0013 Phase 5b). Vectors: `core/vectors/ext-channel-v2.json`, `mlkem768-acvp.json`.
- **What crosses:** fill requests carry `{origin from chrome.tabs (not page-supplied), frame origin, field hints}`. Responses carry only the chosen credential, never VK, item keys or the whole vault. The vault list in the popup is fetched page by page, titles only, until the user opens an item.
- Lock state is shared: locking the app invalidates the session keys.

## 11. Exports and imports

- `.keylet` export (implemented in `keylet-import::archive`): `salt = rand(16)`, `export_id = rand(16)`, `EK = Argon2id(NFKC(export_password), salt, m = 256 MiB, t = 4, p = 4)`. File = `"KEYLETX1" ‖ salt[16] ‖ m_kib u32 BE ‖ t u32 BE ‖ p u32 BE ‖ export_id[16] ‖ Envelope(0x07, EK, epoch 0, cbor)` with envelope AAD `"keylet/v1/export" ‖ export_id`. Salt and `export_id` are fresh per file. The header bytes are bound without a separate MAC: a changed salt or params derives a different key, and `export_id` is in the AAD. Import refuses params below the vault floor (§5.1) or above twice the export params (512 MiB, t = 8, p = 8), since the unauthenticated header is read before the AEAD check, so a hostile file cannot make an import spend more than that, and a wrong password and a damaged file both fail the AEAD as one error. The plaintext is a canonical CBOR map `{0: 1 (format version), 1: created_ms, 2: [item, …]}`; each item is a map keyed by the ADR 0003 §4 field ids (0 type, 1 favorite, 2 trashed_ms, 3 created_ms, 4 modified_ms, 16 title, 17 username, 18 password, 19 urls, 20 notes, 21 totp, 22 passkey record, unknown ids kept as they are). The export password is separate from the master password; the policy (at least 10 characters and zxcvbn ≥ 3) is enforced in core, not by the UI.
- Plain exports (CSV / Bitwarden JSON) need re-authentication and a warning, are written with owner-only file permissions (0600), and come with a reminder to delete them.
- Imports parse in a sandboxed step (no network) and are fuzzed. The source file is never copied into app storage.
- **Implemented importers (PLAN 1.5a, `core/keylet-import`, 2026-11-20):** the format is detected from content: Bitwarden JSON and CSV, Chrome/Edge/Brave CSV, Firefox CSV, Apple Passwords CSV.
  - Limits: 64 MiB input, 100 000 entries, 64 KiB per field (a longer entry is skipped and counted). Errors carry no file content.
  - Item types Keylet can't hold yet (notes, cards, identities, SSH keys) are counted, not imported.
  - Custom fields and an unrecognised TOTP go into the notes, so nothing typed is lost.
  - A Bitwarden passkey (`fido2Credentials`, P-256 or Ed25519, GUID or `b64.` credential id) imports when its PKCS#8 key matches its declared algorithm and it has a user handle. Otherwise the login comes without it and the drop is counted.
  - Plain exports: Bitwarden JSON (with passkeys, private keys in the clear, so the re-authentication and warning above apply) and CSV in Bitwarden's layout (no formula escaping, which would corrupt passwords). Robustness is covered by proptest no-panic tests on stable. A `cargo-fuzz` run needs nightly and is still to do.
- **In the apps (PLAN 1.5c, 2026-11-20):**
  - Every export (`.keylet` too) needs the master password, checked in core by the vault's throttled password check (`logins_for_export`); a wrong one counts toward the same back-off as unlock. Exports are the only way a passkey private key leaves the vault, so an unlocked, unattended device is not one tap from a full dump. Exports hold live logins only.
  - Core writes the file itself (`export_to_file`: `O_EXCL`, mode 0600, a partial file is removed), so the plaintext never becomes a Swift string. Without a chosen path the apps write into a fresh 0700 `KeyletExport-<uuid>` folder in their temp directory, and the system file mover moves it where the person picks. Cancel, lock and the next launch delete that folder.
  - Imports pass a path to core (`read_import_file`: regular files only, 64 MiB cap, read into zeroized memory). The parsed logins stay in a core `PendingImport`; the apps see only counts until the person confirms. Closing the sheet or locking discards it. The picker opens the file in place, so it is never copied into app storage.
  - An imported passkey whose account `(rp_id, user handle)` the vault already holds (or an earlier entry in the same file) is dropped from that login, never overwriting or duplicating one; the login still comes in and the drop is counted. Imported logins are live, keep their favourite flag and creation time (if not in the future), and land in one commit.
  - A wrong `.keylet` password is its own error, kept apart from the master-password back-off. It isn't throttled in the app, since the file can be attacked offline anyway; the KDF cap above bounds the cost.
  - The UI also refuses an export password equal to the master password, shows a warning before a plain export, and reminds the person to delete a plain file afterwards.
- **Password-protected Bitwarden JSON (PLAN 1.5d, 2026-11-20, `keylet-import::protected`):** mirrors the Bitwarden clients. Key = PBKDF2-HMAC-SHA256(password, salt string's UTF-8, iterations) or Argon2id(password, SHA-256(salt), t, m MiB, p); then HKDF-Expand-SHA256 only (no Extract) into `enc` and `mac` keys; EncString type 2 = AES-256-CBC/PKCS#7 + HMAC-SHA256 over `iv ‖ ct`, checked in constant time before decrypting. KDF limits are checked before any derivation (PBKDF2 5 000–2 000 000; Argon2id 16–512 MiB, t 2–10, p 1–16), so a hostile file can't make an import spend more. A MAC failure on `encKeyValidation_DO_NOT_EDIT` is a wrong password; one on `data` is a damaged file. The decrypted text goes through the plain Bitwarden parser with the same limits. Account-restricted exports (no `passwordProtected`) still can't be read. Fixtures come from `tools/bitwarden-fixtures/gen.mjs`, an independent Node implementation; a file made by Bitwarden itself has not been tested yet.

## 12. Passkeys

- New credential: `credential_id = rand(16)`. Key pair ES256 by default (EdDSA if the RP lists it first). The private key is a `passkey` field: PKCS#8 DER inside the item payload.
- Authenticator data flags: UP=1, UV=1 after local unlock or biometric check, **BE=1, BS=1** (synced credential), AT on create.
- Attestation: `"none"`. AAGUID: a fixed Keylet AAGUID (16 random bytes chosen once, to be registered with the community passkey AAGUID list for name/icon).
- Sign counter: always 0 (synced passkeys).
- RP ID check: done in core, not in the browser shim. `rp_id` must equal the effective domain or a registrable suffix of the caller origin (Public Suffix List). Calls from cross-origin iframes are refused unless the user allows them.
- CXP/CXF (Credential Exchange) import/export maps 1:1 to these fields.

**Implemented in `core/keylet-passkey` (2026-11-20, PLAN 1.4a):**
- AAGUID `3d2db978-cf99-4798-a099-0e3bd5f417fc`.
- Algorithm: the first of ES256 (-7) or EdDSA (-8) in the RP's `pubKeyCredParams` order; an empty list means ES256; anything else is refused.
- Keys come only from `getrandom` bytes (a P-256 scalar is retried if invalid); no `rand_core`.
- Signatures: ES256 is DER-encoded ECDSA over `authData ‖ clientDataHash`; EdDSA is raw 64 bytes.
- Flags: create = UP|UV|BE|BS|AT (`0x5D`), get = UP|UV|BE|BS (`0x1D`); UV is set only when the caller verified the user. The counter is always 0, and there are no extensions.
- **RP ID check** (`check_rp_id`): ASCII only (punycode), lowercased, a valid host name, never an IP literal. It must not be a public suffix (full PSL, private section included, via the `psl` crate; refresh it with crate updates). For a web caller, the origin must be exactly `https://host[:port]` (`http` only for `localhost`), and the RP ID must equal the host or be a dot-bounded suffix of it. A frame whose top origin differs needs the user's consent, and its `clientDataJSON` then carries `crossOrigin: true` and `topOrigin`.
- `Caller::OsVerified` skips the origin match. It is only for OS credential-provider entry points where the OS has already bound the RP ID to the caller and supplies `clientDataHash` (Apple AutoFill, Android Credential Manager for a verified app).
- user.id is 1–64 bytes. Names are cut to 256 bytes on a character boundary.
- **Record** (login field 22, ADR 0003 §4; CBOR map): `{0: credential_id, 1: rp_id, 2: user_handle, 3: user_name, 4: user_display_name, 5: alg, 6: PKCS#8 private key, 7: created_ms}`. Unknown keys ≥ 8 are kept. Decoding checks that the key parses for the stated algorithm.
- **In the vault (PLAN 1.4b):** `passkey_candidates` runs the RP-ID check before it lists anything, so a page can't enumerate another site's accounts. Only live (not trashed) logins are offered. `passkey_register` honours `excludeCredentials`, and one account `(rp_id, user handle)` holds one passkey: a new one replaces the old in place. Attaching to a login that already holds another account's passkey is refused, never overwritten. Signing works on a read-only (removed) device, since it writes nothing. The FFI never returns a private key or user handle (`PasskeyInfo`), and editing a login keeps its passkey. Removing a passkey writes `null`. Like any field ≥ 16, the old record stays in the item's encrypted field history until the item is deleted forever.
- Conformance: `tools/passkey-conformance/run.sh` checks registration and authentication with @simplewebauthn/server and py_webauthn (the library behind webauthn.io), covering ES256, EdDSA, a subdomain origin, a 64-byte handle and a Unicode name. A tampered signature is refused.

## 13. Generators and TOTP

- Random characters: rejection sampling from the OS CSPRNG (no modulo bias). "At least N digits/symbols" is guaranteed by construction, then a Fisher–Yates shuffle.
- Passphrases: EFF large wordlist (7 776 words, 12.9 bits/word). Default 5 words + 1 digit ≈ 68 bits.
- Entropy shown = exact bits from the generator's settings. zxcvbn is used only for passwords the user types.
- TOTP: RFC 6238 with SHA-1/256/512, 6–8 digits, 30/60 s periods. Steam Guard variant. Clock skew handled with the device clock and HLC hints.

## 14. Decisions on the Phase 0 open questions (closed 2026-11-16)
Facts as researched on 2026-11-16 (sources below). Each decision still has one check, in a spike or in Phase 1.1.

1. **X-Wing ships in suite 0x01. No interim suite.**
   - **The facts.**
     - X-Wing is still an individual draft (draft-connolly-cfrg-xwing-kem-11, Sep 2026). IANA has registered HPKE KEM ID 0x647A for it.
     - Nothing in Rust is audited. `hpke` 0.15 (rozbb) has X-Wing in its default features. The RustCrypto `x-wing` crate says it follows draft 06.
   - **Why ship it anyway.** A hybrid is as strong as its *stronger* half.
     - If the ML-KEM code is wrong, X25519 (`x25519-dalek`, audited) still protects every sealed box. An unaudited ML-KEM costs nothing against today's attackers.
     - Dropping it leaves every recorded sealed box open to a future quantum computer. That includes the long-lived Recovery backup (§7.2).
   - **Conditions.**
     - Pin exact crate versions.
     - Phase 1.1 must pass the draft-11 X-Wing vectors and the HPKE vectors for 0x647A. If it doesn't, `keylet-crypto` implements the X-Wing combiner itself over `ml-kem` + `x25519-dalek` (one SHA3-256 call) and keeps `hpke` for the rest.
     - The external review (PLAN Phase 9) covers it.
   - **Phase 1.1 result (2026-11-17):** `hpke` 0.15.1 over `x-wing` 0.1.1 and `ml-kem` 0.3.4 (despite its "draft 06" label, `x-wing` reproduces the draft-11 vectors) pass both gates, so the fallback combiner is not needed. Pinned: `hpke =0.15.1` with features `alloc, getrandom, mlkem, x25519, chacha, hkdfsha2` (no AES, no NIST curves); the rest are pinned through `Cargo.lock`. Encapsulation is checked only through the HPKE vector, because `hpke` does not expose deterministic X-Wing encapsulation.
   - **If the RFC changes the wire format,** that becomes a new suite byte. Old suites stay readable forever, because backups are long-lived.
2. **CPace, not SPAKE2.**
   - **Why the PAKE carries real weight.** The 6-word fallback is only about 62 bits. A transcript that allowed offline guessing could be brute-forced, so resistance to offline guessing matters here. CPace allows one online guess per session.
   - **Why CPace.** It is the CFRG's choice of balanced PAKE. draft-irtf-cfrg-cpace-21 is in the RFC Editor queue, and it needs no trusted setup constants.
   - **Why not the existing crates.**
     - The RustCrypto `spake2` crate is a pre-release (0.5.0-pre.0). It warns it may not be constant-time, and it is unaudited.
     - The only Rust CPace crate (`pake-cpace` 0.1.7) hasn't had a release since Dec 2023.
   - **So** `keylet-pair` implements CPACE-RISTR255-SHA512 itself, in about 200 lines on the audited `curve25519-dalek` (ristretto255) and `sha2`. It is checked against the draft's test vectors and is in the external review's scope.
   - The 128-bit QR path doesn't rely on the PAKE for its strength. Only the 6-word path does.
3. **iroh: Keylet uses none of iroh's own discovery.**
   - **The current API.** iroh 1.x is out (1.4.1 on docs.rs), and "discovery" is now called "address lookup". `Endpoint::builder().empty()` starts with no address lookup and no relays.
   - **What Keylet adds.** Only its own relay (Keylet Sync) and one `AddressLookup` of its own, fed by §9.1 and the device records.
   - **What Keylet never adds.**
     - iroh's mDNS lookup, which is a separate crate (`iroh-mdns-address-lookup`).
     - DNS/pkarr publishing (`PkarrPublisher`).
     - So the EndpointId is never broadcast or published.
   - **Spike 0.5a still checks two things.**
     - A dial works from direct addresses alone.
     - A packet capture shows whether the peer's EndpointId appears in clear in the QUIC Initial, for example in the TLS SNI.
   - **If it does,** devices switch to daily transport keys that only vault members can compute: `NSK_day = Ed25519 seed HKDF(DK, salt = device_id, info = "keylet/v1/nsk" ‖ u32(day), 32)`. Any member can derive any device's daily key. That is acceptable because identity is proved by the DSK signature in §9.2, not by the transport key.
4. **AutoFill memory: iPhone/iPad use the Constrained class, and the extension prefers biometrics.**
   - **The facts.** Password-manager vendors report an iOS AutoFill limit of about 120 MB in total. KeePassium recommends at most 32 MB for Argon2, and Strongbox requires less than 64 MB.
   - **iPhone/iPad.** They derive `wrap_pw` with the Constrained params (32 MiB, t = 6), in both the app and the extension, which share one `wrap_pw` through the app group.
   - **The extension's normal path** is Face ID or Touch ID (§5.2), with no Argon2. The PLAN §8 budget of under 40 MB applies to that path. A password unlock may peak around 75 MB.
   - **Android** keeps 64 MiB, because its autofill service runs in the app's own process.
   - **macOS.** No figure was found, so spike 0.5d measures it. Until then, the macOS extension unlocks with Touch ID or else through the unlocked menu-bar app (PLAN 5.4). It runs the 256 MiB derivation itself only if the spike shows headroom.
5. **Windows Hello: keep the signature-derived key, hardened.**
   - **Why it works.** Microsoft's Windows Hello guide says KeyCredential keys are RSA, verified with PKCS#1 padding, which is deterministic. KeePassXC derives its quick-unlock key the same way.
   - **The hardening.** Microsoft doesn't promise determinism, so the derived key only ever unwraps an Envelope. If the signature changes (PIN reset, TPM clear, an OS change), the AEAD fails. Keylet then asks for the master password once and re-enrols.
   - Nothing is kept in Windows Credential Manager, where other local processes can read it.
   - Phase 7.2 tests stability across a reboot, a Windows feature update and a PIN change.
6. **Padding: Padmé with floors.**
   - Every padded length uses Padmé (Nikitin et al., "PURBs", PETS 2019). It leaks O(log log L) bits of the length and adds at most 12%.
   - The floors are 256 B for DB rows and 1 KiB for mailbox blobs.
   - The beta measures item sizes only to tune the floors.
   ```
   padme(L):  E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, z = E − S, mask = 2^z − 1  →  (L + mask) & ~mask
   padded(L, floor) = floor if L ≤ floor, else padme(L)
   ```

Sources:
- X-Wing draft: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- IANA HPKE registry: https://www.iana.org/assignments/hpke/hpke.xhtml
- rust-hpke: https://github.com/rozbb/rust-hpke
- RustCrypto KEMs: https://github.com/RustCrypto/KEMs
- CPace draft: https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/
- RustCrypto PAKEs: https://github.com/RustCrypto/PAKEs
- iroh endpoint builder: https://docs.rs/iroh/latest/iroh/endpoint/struct.Builder.html
- iroh address lookup: https://docs.rs/iroh/latest/iroh/address_lookup/index.html
- KeePassium AutoFill memory article: https://support.keepassium.com/kb/autofill-memory/
- Microsoft Windows Hello guide: https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello
- KeePassXC Windows Hello pull request: https://github.com/keepassxreboot/keepassxc/pull/7384

## 15. Test vectors (to be produced in Phase 1.1, `core/vectors/`)
`agility.json` (ADR 0013 Phase 2): `device_caps` body, the same op as SignedOp v1 and v2 with their signing messages, and a device record with key 7 and an unknown key.
`qchain.json` (ADR 0013 step 3a, §6.7): `DPK_pq` from ξ, APKq from ASKq, a `q_genesis` with `chain_id` and both blocks, `q_enrol` and `kit_set` as op v3 with their admin content and blocks, the invite binding (ctx, IWK, inner envelope, plaintext layout) and a segment v3; deterministic ML-DSA/SLH-DSA variants so the file is reproducible. The NIST ACVP ML-DSA-65 and SLH-DSA-SHA2-128s KATs run from `keylet-crypto/tests/acvp.rs` with `ACVP_DIR` (files not committed).
Argon2id per class · every HKDF label · Envelope encode/decode for every `kind` · Sealed box for every `kind` · SignedOp sign/verify · op merge cases (concurrent field edits, delete vs edit, device remove vs add) · QR and Recovery Kit encodings with CRC · CPace (the draft's ristretto255 vectors plus our transcript) + SAS emoji · X-Wing draft-11 vectors (`xwing-draft11.json`, from draft-11 Appendix C: seed → public key, ciphertext → shared secret; passing) and HPKE with KEM 0x647A (`hpke-xwing-0x647a.json`, the base-mode HKDF-SHA256/ChaCha20Poly1305 entry from rust-hpke's copy of the draft-ietf-hpke-pq vectors; passing) · Recovery Key (`recovery.json`) · sealed suite 0x02 with every intermediate value (`recovery-suite2.json`) and the FrodoKEM-976-SHAKE reference KATs (`keylet-crypto/tests/frodo_kat.rs` regenerates the reference response file and checks its SHA-256; the file isn't committed) · Padmé lengths · TOTP RFC 6238 appendix B · passkey authenticatorData encodings. Every FFI target (Rust, Swift, Kotlin) must pass the same vectors.
