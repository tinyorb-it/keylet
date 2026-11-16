# Tuck — Cryptography Specification

- **Version:** draft 1 (Phase 0.3), 2026-11-16
- **Status:** Design spec. Not implemented, not reviewed. External review is required before v1.0 (PLAN.md Phase 9).
- **Companion:** `docs/THREAT_MODEL.md` (what this protects against and why)

Notation: `‖` concatenation · `u8/u16/u32/u64` big-endian unsigned integers · `[n]` n bytes · `rand(n)` n bytes from the OS CSPRNG (`getrandom`) · `"label"` ASCII bytes, no terminator · `H()` SHA-256 · `HKDF(ikm, salt, info, L)` HKDF-SHA-256 (RFC 5869) · `AEAD` XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, 24-byte nonce, 16-byte tag).

---

## 1. Design rules

1. **Nothing that leaves a device can be brute-forced.** Everything a server, relay, network or backup sees is encrypted under 256-bit random keys, or sealed to a public key whose secret comes from 128+ bits of randomness. Password-derived material never leaves the device it was created on. The single exception is the pairing verifier in §8.6, which goes only to a newly paired device inside the pairing channel.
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
| Signatures | Ed25519 (RFC 8032), `verify_strict` | `ed25519-dalek` |
| Public-key sealing | HPKE (RFC 9180) base mode: KEM **X-Wing** (X25519 + ML-KEM-768 hybrid), KDF HKDF-SHA256, AEAD ChaCha20Poly1305 | `hpke` + `x-wing` (see §14 Q1) |
| PAKE | SPAKE2 over Ed25519 group | `spake2` (see §14 Q2) |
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
| `RK` Recovery Key | 16 (128-bit) | `rand(16)`, shown once as the Recovery Kit | **never stored by Tuck**; paper or the user's own storage | only as the printed Kit |
| `RSK/RPK` Recovery KEM pair | X-Wing | derived from RK (§7.1) | `RPK` in the synced vault state; `RSK` only in memory during recovery | `RPK` yes (inside encrypted state) |
| `DSK/DPK` Device signing pair | Ed25519 | `rand` at device setup | OS keystore (§5.4) | `DPK` yes |
| `DKSK/DKPK` Device KEM pair | X-Wing | `rand` at device setup | OS keystore | `DKPK` yes |
| `NSK/NPK` Transport (iroh) key | Ed25519 | `rand` at device setup, separate from DSK | OS keystore | `NPK` yes (it is the EndpointId) |
| `device_id` | 16 | `rand(16)` | header | yes |

**Derived from VK** (all `HKDF(VK, salt = vault_id, info = label ‖ u32(epoch), 32)`):

| Label | Name | Use |
|---|---|---|
| `"tuck/v1/kwk"` | KWK | wraps item keys |
| `"tuck/v1/olk"` | OLK | encrypts op-log entries and snapshots |
| `"tuck/v1/mailbox-id"` | MBID | Tuck Sync mailbox address (first 16 bytes) |
| `"tuck/v1/mailbox-token"` | MBT | bearer token for that mailbox. The server stores `H(MBT)` only |
| `"tuck/v1/backup-write"` | BWT | write token for the backup slot. The server stores `H(BWT)` |
| `"tuck/v1/discovery"` | DK | home-network discovery tags (§9.1) |
| `"tuck/v1/meta"` | MK | encrypts device-list metadata (names, platforms) |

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
| 0x01 | item payload | IK | `"tuck/v1/item" ‖ vault_id ‖ item_id[16]` |
| 0x02 | wrapped item key | KWK | `"tuck/v1/ik" ‖ vault_id ‖ item_id` |
| 0x03 | op-log entry | OLK | `"tuck/v1/op" ‖ vault_id ‖ device_id ‖ u64(seq)` |
| 0x04 | snapshot | OLK | `"tuck/v1/snap" ‖ vault_id ‖ device_id ‖ snapshot_id[16]` |
| 0x05 | local password wrap of VK | LUK (§5.1) | `"tuck/v1/lw-pw" ‖ vault_id ‖ device_id` |
| 0x06 | device metadata | MK | `"tuck/v1/meta" ‖ vault_id ‖ device_id` |
| 0x07 | `.tuck` export | EK (§11) | `"tuck/v1/export" ‖ export_id[16]` |
| 0x08 | attachment chunk | per-attachment key, wrapped like IK | `"tuck/v1/att" ‖ vault_id ‖ item_id ‖ att_id[16] ‖ u32(chunk)` |

Decryption rejects unknown `version`/`suite`/`kind`, and any `epoch` this device doesn't hold a key for.

**Sealed box (public-key):** `Sealed := magic "TS" ‖ version 0x01 ‖ kind u8 ‖ suite 0x01 ‖ enc[1120] ‖ ct`. Here `enc` is the HPKE encapsulated key (X-Wing ciphertext, 1120 bytes) and `ct` is the HPKE `Seal(info = "tuck/v1/sealed/" ‖ kind, aad = header ‖ ctx_aad)`. Sealed kinds: 0x10 VK delivery to a device, 0x11 password-wrap delivery (§5.3), 0x12 backup (§7.3), 0x13 VK to the recovery key, 0x14 share to a person (v1).

## 5. Local storage and unlock (per device)

### 5.1 Master password → Local Unlock Key
```
salt_pw   = rand(16)                       (per device, stored in the header)
params    = {m_KiB, t, p}                  (per device class, stored in the header)
pw_norm   = NFKC(password) as UTF-8        (no trimming, no case folding)
MKey      = Argon2id(pw_norm, salt_pw, m, t, p, out = 32)
LUK       = HKDF(MKey, salt = vault_id, info = "tuck/v1/luk" ‖ device_id, 32)
wrap_pw   = Envelope(kind 0x05, key = LUK, plaintext = VK ‖ u32(epoch))
```
Default params by device class. Each device picks its own, because nothing password-derived leaves the device:

| Class | m | t | p | Target |
|---|---|---|---|---|
| Desktop (Mac, Windows, Linux) | 256 MiB | 3 | 4 | ≈ 0.5 s |
| Phone/tablet | 64 MiB | 3 | 2 | ≈ 0.5 s |
| Constrained (AutoFill extension memory, see §14 Q4) | 32 MiB | 6 | 1 | ≈ 0.6 s |

The app benchmarks at setup and may raise `t` (never lower it below the table). Wrong password = AEAD failure on `wrap_pw`, with no separate verifier stored. The UI applies exponential back-off after 5 failures.

**Password policy at setup:** at least 10 characters and a zxcvbn score ≥ 3, with a passphrase suggested. The password protects only against someone holding this device's storage, so the policy is firm but not hostile.

### 5.2 Other local wraps of VK
| Wrap | How | Notes |
|---|---|---|
| Biometric (Apple) | Secure Enclave P-256 key with `kSecAccessControlBiometryCurrentSet` + `.privateKeyUsage`. Seal with `SecKeyCreateEncryptedData(.eciesEncryptionCofactorX963SHA256AESGCM, VK ‖ epoch)` | Re-enrolling biometrics invalidates it, so the password is needed once |
| Biometric (Android) | Keystore AES-256-GCM key, `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, StrongBox when available, used through `BiometricPrompt.CryptoObject` | |
| Windows Hello | `KeyCredentialManager` key signs a fixed challenge `H("tuck/v1/hello" ‖ vault_id ‖ device_id)`. `HKDF(sig, …)` wraps VK, plus a DPAPI layer | Same approach as Bitwarden. Review in spike 0.5 |
| Linux | Secret Service item + polkit prompt | Weakest platform; documented in the threat model |
| Recovery | `Sealed(kind 0x13)` of `VK ‖ epoch` to `RPK` (§7) | Lets any device rotate VK without knowing RK |

### 5.3 Changing the master password
On device A (unlocked): derive new `LUK_A'` → write new `wrap_pw`. Then, for every other active device B in the device list:
1. A runs Argon2id with **B's** `salt_pw_B` and `params_B` (published in B's device record, §6.3) on the new password, derives `LUK_B'` and builds `wrap_pw_B'`.
2. A sends `Sealed(kind 0x11, to DKPK_B, plaintext = wrap_pw_B' ‖ change_id[16] ‖ u64(hlc))` as an op (§6).
3. B, even while locked, opens it with `DKSK_B`, checks the inner signature, and replaces its `wrap_pw`. From then on the new password unlocks B. The old one stops working once B processes the change.

Neither VK nor any item key changes. B's biometric wrap stays valid. The server only ever sees a sealed blob it can't open.

### 5.4 Device keys at rest
DSK, DKSK and NSK are stored with "available after first unlock, this device only" protection (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` on Apple, Android Keystore-wrapped, DPAPI/TPM on Windows, Secret Service on Linux). They must be usable while the vault is locked, to receive sync data, password changes and pairing. They can't decrypt vault content: that needs VK.

### 5.5 Local database
SQLite (WAL). Every column holding user data is an Envelope. In plaintext: `item_id`, `epoch`, `hlc`, row sizes padded to 256-byte buckets, `device_id`, `seq`. No titles, URLs or usernames are ever stored in plaintext. The search index is built in memory after unlock and dropped on lock.

## 6. Vault state, op-log and sync messages

### 6.1 Items
```
ItemPayload (CBOR map) := { 0: type u8, 1: fields [ Field ], 2: created hlc, 3: modified hlc, 4: tags [tstr], 5: folder_id? }
Field := { 0: field_id u16, 1: kind u8 (text|secret|url|totp|passkey|card_number|…), 2: value bstr|tstr, 3: hlc u64 }
StoredItem := item_id[16] ‖ Envelope(0x02, wrapped IK) ‖ Envelope(0x01, ItemPayload under IK)
```
Field-level last-writer-wins: per field, the higher `hlc` wins. Ties break on the greater `device_id`. Every replaced `secret`-kind value is appended to the item's password history (also encrypted), so concurrent edits never lose a password.

### 6.2 Hybrid logical clock
`hlc = u48(unix_ms) << 16 | u16(counter)`. Standard HLC update rules. Clocks more than 24 h ahead of local time are clamped and flagged in the UI ("Your iPad's clock looks wrong").

### 6.3 Device records
```
DeviceRecord := { 0: device_id, 1: DPK[32], 2: DKPK[1216] (X-Wing pk), 3: NPK[32],
                  4: added_by device_id, 5: added_hlc, 6: status (active|removed|lost),
                  7: kdf { salt_pw[16], m, t, p },  8: Envelope(0x06, {name, platform, model}) }
```
The device list is part of vault state and changes only through signed ops (`device_add`, `device_remove`, `device_lost`). **Root of trust:** the creating device is self-signed at `epoch 0`. Every later `device_add` must be signed by a device that was active at the time. `remove`/`lost` beats `add` for the same `device_id`.

### 6.4 Op-log entry
```
Op (CBOR) := { 0: v=1, 1: vault_id, 2: epoch, 3: device_id, 4: seq u64 (per device, from 1, no gaps),
               5: hlc, 6: kind u8, 7: body bstr }
kinds: 0x01 item_put (body = StoredItem, or a field-level delta)  0x02 item_trash  0x03 item_restore
       0x04 item_purge  0x10 device_add  0x11 device_remove  0x12 device_lost  0x13 password_change (Sealed 0x11)
       0x14 vk_rotate (§6.6)  0x15 recovery_rotate  0x20 settings_put
SignedOp := Op_bytes ‖ sig[64]   where sig = Ed25519(DSK, "tuck/v1/op-sig" ‖ H(Op_bytes))
Wire/stored form := Envelope(kind 0x03, key = OLK, plaintext = SignedOp)
```
On receipt: decrypt with OLK → parse → check that `device_id` is in the device list and was active at `hlc` → `verify_strict` the signature → check that `seq` = last_seen(device_id)+1, buffering it if ahead → apply.

**Version vector:** `{device_id → highest contiguous seq}`. If a seq is missing for longer than a sync round, ask another peer for it. A server that drops ops is detected; it can't forge, change or reorder them.

### 6.5 Snapshots and compaction
Every 1 000 ops or 7 days, a device writes a `Snapshot := { vault_id, epoch, version_vector, items [StoredItem], device_list, settings, created_hlc }`, signed like an op and wrapped as Envelope 0x04. Peers that acknowledge a snapshot can drop ops it covers. Item history is kept inside items, not in the op-log.

### 6.6 VK rotation (device removed or marked lost)
1. A device builds `VK' = rand(32)`, `epoch' = epoch + 1`, re-wraps every IK under `KWK'`, and writes a snapshot at `epoch'`.
2. For each remaining active device: `Sealed(kind 0x10, to DKPK, VK' ‖ epoch')`. For the recovery key: `Sealed(0x13, to RPK, VK' ‖ epoch')`.
3. A `vk_rotate` op is signed by the rotating device and published under **both** the old mailbox (as a pointer) and the new one.
4. **Marked "lost"** (not just removed): also generate fresh IKs and re-encrypt every item, because the lost device may hold old IKs. This takes about a second for 10 000 items.
5. The removed device loses access to the new mailbox (MBID/MBT changed) and is refused by peers (its DPK/NPK are marked removed). It keeps whatever it already had; no system can prevent that.

## 7. Recovery Key and encrypted backup

### 7.1 Recovery Key
```
RK        = rand(16)
Kit text  = Crockford-Base32(RK ‖ crc16(RK)) = 29 characters shown in groups of 4, e.g. "7KQ2-9WXM-…", plus a QR of the same
RSK, RPK  = X-Wing.DeriveKeyPair(seed = HKDF(RK, salt = "tuck/v1/rk", info = "tuck/v1/recovery-kem", 32))
backup_id = H("tuck/v1/backup-id" ‖ RPK)[0..16]
BRT       = HKDF(RK, salt = "tuck/v1/rk", info = "tuck/v1/backup-read", 32)   (backup read token)
```
`RPK` lives in synced vault state, so every device can seal to it. `RSK` and `BRT` exist only in memory while someone types or scans the Kit.

Uses:
- **Forgot the master password but still have a device:** enter RK → derive RSK → open `Sealed(0x13)` (stored in the local header) → VK → choose a new master password (§5.3 propagates it).
- **Lost every device:** restore from the backup (§7.3).

Rotation ("I lost my Recovery Kit"): any unlocked device makes `RK2`, shows it once, publishes `RPK2` (op `recovery_rotate`), re-seals VK to it, deletes the old backup slot, and creates a new one.

### 7.2 Backup slot on Tuck Sync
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
"TUCK1:" ‖ Base32(secret[16] ‖ flags u8 ‖ crc16)
flags: bit0 = displayer is sponsor, bit1 = displayer accepts the LAN fallback
Valid for 120 s. One use. Regenerated on dismiss.
```
6-word fallback: `code` = 6 words from the EFF short wordlist (1 296 words, ≈ 62 bits), also 120 s and one use.

### 8.3 Bluetooth LE transport
- `svc_uuid = UUIDv8(HKDF(secret, salt = "tuck/v1/ble", info = "svc", 16))`, so observers see a random UUID with no link to Tuck.
- **The scanner (phone) advertises** `svc_uuid` as a GATT peripheral. **The displayer (desktop) scans** and connects as central. This works with `btleplug` on Windows/Linux, which supports only the central role.
- GATT: one write characteristic (central → peripheral) and one notify characteristic (peripheral → central). Frames: `u16 len ‖ bytes`, chunked to the negotiated MTU.
- BLE link-layer pairing/bonding is **not used and not trusted**. All security comes from the steps below.

### 8.4 Handshake
```
1. SPAKE2 (Ed25519 group), A = scanner, B = displayer
     password  = secret (QR) | UTF-8 of the normalized 6 words (fallback)
     idA = "tuck/v1/pair/scanner", idB = "tuck/v1/pair/displayer"
     → K (32)
2. Key confirmation: A sends HMAC(HKDF(K,…,"cA"), T), B sends HMAC(HKDF(K,…,"cB"), T)
     T = transcript hash of all messages so far. Abort on mismatch (wrong code or attacker).
3. Channel keys: k_ab = HKDF(K, "tuck/v1/pair/ab"), k_ba = HKDF(K, "tuck/v1/pair/ba")
     messages = AEAD(k, nonce = u64 counter (zero-padded to 24 bytes), msg, aad = "tuck/v1/pair" ‖ T)
4. Hello exchange (both directions):
     Hello := { device_id, DPK, DKPK, NPK, platform, sig = Ed25519(DSK, "tuck/v1/pair/hello" ‖ T ‖ H(fields)) }
5. SAS: 4 emoji = 4 × 6 bits of HKDF(K ‖ T_final, "tuck/v1/pair/sas") over a fixed 64-emoji table.
     Both screens show them, and the user must tap "They match" on the sponsor.
```

### 8.5 Welcome (sponsor → joiner, inside the channel)
`Welcome := { vault_id, epoch, VK, device_list (signed state), RPK, sync_mode, server_url, pw_verify (§8.6) }`. The sponsor also signs and publishes `device_add(joiner)`. Bulk vault data then syncs over the home network, the internet or Tuck Sync (§9). BLE carries only keys and a few KB of state.

### 8.6 Master password on the joiner
The joiner asks for the master password and checks it against `pw_verify = { salt_pw_S, params_S, tag = HMAC(HKDF(MKey_S, "tuck/v1/pw-verify"), vault_id) }`, sent only inside the pairing channel. After a match, the joiner derives its own `salt_pw`/`params` and writes its `wrap_pw` (§5.1). This is the only password-derived value that ever crosses devices. It goes only to a device the user just paired in person, and that device will hold an equally guessable `wrap_pw` anyway.

### 8.7 Fallback transport
For the 6-word code, or a QR on a device without Bluetooth: the same SPAKE2 handshake over the home network. Peers find each other with an mDNS service whose instance name is `HKDF(code, "tuck/v1/pair/lan")[0..8]` (hex). The "Bluetooth only" setting disables this path.

## 9. Sync transport

### 9.1 Home-network discovery
mDNS service `_tuck._udp`, instance name `tag = HMAC(DK, u64(unix_time / 600))[0..8]` (hex). It rotates every 10 minutes, so only devices holding VK can recognize a sibling, and no device name or stable ID is broadcast. (Replaces iroh's default local discovery, which broadcasts the stable EndpointId; see §14 Q3.)

### 9.2 Peer connections (iroh 1.0)
- QUIC through iroh, ALPN `"tuck/sync/1"`, authenticated by NPK (EndpointId).
- **Vault membership proof**, both directions, immediately after connecting: `sig = Ed25519(DSK, "tuck/v1/peer" ‖ exporter)`, where `exporter` = TLS keying-material exporter (label `"EXPORTER-tuck-peer"`, 32 bytes). This binds the proof to this connection. Close if the DPK/NPK pair isn't an active device record.
- Messages: `VV` (version vector) → `WANT` (ranges) → `OPS` (Envelopes 0x03, still OLK-encrypted inside QUIC) → `ACK`.

### 9.3 Tuck Sync (drop box)
- Address: `MBID` (§3). Auth: `Authorization: Bearer base64url(MBT)`. The server compares `H(MBT)` in constant time. **No accounts and no device keys on the server.**
- `POST /mb/{MBID}/ops` uploads Envelope 0x03 blobs, padded to 1 KiB buckets. `GET /mb/{MBID}/ops?after=cursor` downloads. `POST /mb/{MBID}/ack` per device cursor (the device ID is an HMAC under MK, not the raw `device_id`).
- Deletion: when every registered cursor has passed a blob, or after 90 days.
- The "home network first" rule: wait 30 s for direct ACKs, then upload only if some active device hasn't acknowledged.
- Push: devices register APNs/FCM tokens under the mailbox. Pings carry no payload (`{}` / content-available only).
- Rotation (§6.6) creates a new mailbox. The old one keeps only a pointer op, then expires.

## 10. Browser extension ↔ app

- Chrome launches the native host `app.tuck.nm` (manifest `allowed_origins` = Tuck's extension ID only). The host relays over a per-user Unix socket / named pipe (owner-only permissions) to the running app.
- **Pairing (once per browser profile):** the extension creates an X25519 keypair (kept in `chrome.storage.local`). The app shows a 6-digit SAS from `HKDF(X25519(app, ext) ‖ nonces, "tuck/v1/ext/sas")` and the extension shows the same. The user confirms in the app.
- **Each session:** ephemeral X25519 + the static keys → `HKDF` → two directional AEAD keys with counter nonces.
- **What crosses:** fill requests carry `{origin from chrome.tabs (not page-supplied), frame origin, field hints}`. Responses carry only the chosen credential, never VK, item keys or the whole vault. The vault list in the popup is fetched page by page, titles only, until the user opens an item.
- Lock state is shared: locking the app invalidates the session keys.

## 11. Exports and imports

- `.tuck` export: `salt = rand(16)`, `EK = Argon2id(export_password, salt, m = 256 MiB, t = 4, p = 4)`, file = `"TUCKX1" ‖ salt ‖ params ‖ Envelope(0x07, EK, CBOR export)`. The export password is separate from the master password, with the same strength policy (zxcvbn ≥ 3).
- Plain exports (CSV / Bitwarden JSON) need re-authentication and a warning, are written with owner-only file permissions (0600), and come with a reminder to delete them.
- Imports parse in a sandboxed step (no network) and are fuzzed. The source file is never copied into app storage.

## 12. Passkeys

- New credential: `credential_id = rand(16)`. Key pair ES256 by default (EdDSA if the RP lists it first). The private key is a `passkey` field: PKCS#8 DER inside the item payload.
- Authenticator data flags: UP=1, UV=1 after local unlock or biometric check, **BE=1, BS=1** (synced credential), AT on create.
- Attestation: `"none"`. AAGUID: a fixed Tuck AAGUID (16 random bytes chosen once, to be registered with the community passkey AAGUID list for name/icon).
- Sign counter: always 0 (synced passkeys).
- RP ID check: done in core, not in the browser shim. `rp_id` must equal the effective domain or a registrable suffix of the caller origin (Public Suffix List). Calls from cross-origin iframes are refused unless the user allows them.
- CXP/CXF (Credential Exchange) import/export maps 1:1 to these fields.

## 13. Generators and TOTP

- Random characters: rejection sampling from the OS CSPRNG (no modulo bias). "At least N digits/symbols" is guaranteed by construction, then a Fisher–Yates shuffle.
- Passphrases: EFF large wordlist (7 776 words, 12.9 bits/word). Default 5 words + 1 digit ≈ 68 bits.
- Entropy shown = exact bits from the generator's settings. zxcvbn is used only for passwords the user types.
- TOTP: RFC 6238 with SHA-1/256/512, 6–8 digits, 30/60 s periods. Steam Guard variant. Clock skew handled with the device clock and HLC hints.

## 14. Open questions (to settle before Phase 1 code freeze)

1. **X-Wing maturity.** Is there an audited Rust X-Wing + HPKE implementation by Phase 1? If not, ship `DHKEM(X25519)` as **suite 0x02-interim** and switch to X-Wing at suite 0x01 when available. The envelope `suite` byte makes this a clean upgrade. Owner: crypto review.
2. **SPAKE2 vs CPace.** The CFRG recommends CPace for balanced PAKE. `spake2` is what magic-wormhole uses. Decide after a crate review.
3. **iroh discovery.** Confirm iroh 1.0 allows a custom discovery service so the stable EndpointId is never broadcast on the LAN (spike 0.5a).
4. **AutoFill extension memory.** Measure the iOS/macOS credential provider extension memory limit (spike 0.5d) and confirm 32–64 MiB Argon2 fits. Otherwise the extension unlocks by biometric only and sends password unlocks to the main app.
5. **Windows Hello key derivation.** Confirm that `KeyCredentialManager` signatures are deterministic for the same challenge (RSA PKCS#1 v1.5 is; ECDSA is not), or switch to a TPM-bound wrapping key.
6. **Metadata padding sizes.** 256 B for DB rows and 1 KiB for mailbox blobs are guesses. Measure real item-size distributions in the beta.

## 15. Test vectors (to be produced in Phase 1.1, `core/vectors/`)
Argon2id per class · every HKDF label · Envelope encode/decode for every `kind` · Sealed box for every `kind` · SignedOp sign/verify · op merge cases (concurrent field edits, delete vs edit, device remove vs add) · QR and Recovery Kit encodings with CRC · SPAKE2 transcript + SAS emoji · TOTP RFC 6238 appendix B · passkey authenticatorData encodings. Every FFI target (Rust, Swift, Kotlin) must pass the same vectors.
