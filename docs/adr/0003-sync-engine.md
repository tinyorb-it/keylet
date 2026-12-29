# ADR 0003 — Sync engine, device keys and pairing core (Phase 3 design pass)

- **Status:** Accepted (design pass, 2026-11-17). Refines CRYPTO.md §3, §6 and §8; CRYPTO.md points here.
- **Scope now:** `keylet-crypto` device keys, `keylet-cbor`, `keylet-sync` (PLAN 3.1) and the `keylet-pair` core (CPace + the §8.4 state machine). **Waits for the owner's iPhone / team ID:** BLE, iroh, on-device pairing, keychain storage of device keys (spikes 0.5a–d). **Built since:** the vault wiring and persistence (§8, §10). **Built since:** the export/Welcome wire form (§11). **Built since:** VK rotation (§12). **Built since:** the password-change op (§13). **Built since:** the mailbox (§14): core, server, `SyncRound`, FFI and app wiring. **Revised 2026-11-17:** device removal and causal stability (§5, §6: the admin key and order-free removal). **Next:** transports (3.3), on-device pairing.

## 1. Device keys

- `keylet_crypto::device::DeviceKeys` holds three 32-byte secrets: the Ed25519 seed of **DSK**, the X-Wing seed of **DKSK** (draft-11 `sk`, as `XWingKeyPair::from_seed`) and the Ed25519 seed of **NSK**. Public halves: `DPK` (32), `DKPK` (1216), `NPK` (32). Generated with `getrandom`, zeroized on drop, `Debug` redacted.
- **Per (device, vault).** A device that joins two vaults has two unrelated identities, so vaults can't be linked by key.
- **Where they live.** The Rust core never persists them. It exports one 96-byte secret blob (`DSK ‖ DKSK ‖ NSK` seeds) that the platform stores as a single item, "available after first unlock, this device only" (CRYPTO §5.4):
  - Apple: keychain generic password, service `app.keylet.device-keys`, account = hex(`vault_id`), `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable, in the data-protection keychain of the app's access group. **Until the team ID exists (changed 2026-11-17):** KeyletKit uses `FileDeviceKeyStore`, a `0600` file `.keylet-device-<hex vault_id>.keys` next to the vault. It is a development stopgap: the legacy login keychain prompts after every ad-hoc-signed rebuild and in `swift test`. It loses "this device only": a copy or backup of the folder carries the identity, so a restored copy can reuse seqs (equivocation). Replace it with the keychain store before any build leaves the owner's Mac.
  - Android: Keystore AES key wrapping the blob in app-private storage. Windows: DPAPI (+TPM). Linux: Secret Service.
- Signatures: Ed25519 (`ed25519-dalek =3.0.0`, which shares `curve25519-dalek 5` and `sha2 0.11` with the existing tree), verification with `verify_strict` only.

## 2. Op-log (CRYPTO §6.4, refined)

**Op** (deterministic CBOR map): `{0: v=1, 1: vault_id, 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind, 7: body bstr}`.
`SignedOp = Op_bytes ‖ Ed25519(DSK, "keylet/v1/op-sig" ‖ SHA-256(Op_bytes))`.

**OpRecord** (stored and sent): `device_id[16] ‖ u64(seq) ‖ Envelope(0x03, OLK_epoch, pad(SignedOp, 256), ctx_aad = "keylet/v1/op" ‖ vault_id ‖ device_id ‖ u64(seq))`.
- *Why device_id/seq sit outside:* the receiver needs them to rebuild the AAD before it can decrypt. They are visible only to vault members: on a direct link they travel inside authenticated QUIC; on Keylet Sync, records are batched into a mailbox segment encrypted again under OLK with no device identity in its AAD (envelope kind 0x09, specified with the mailbox in 3.4). So CRYPTO rule 4 holds: the server can't link updates to devices.
- **Order of checks:** AEAD (outer AAD) → unpad → split off the signature → `verify_strict` with the author's DPK when the record reaches the head of its device's sequence → strict-decode the Op. A record that fails AEAD or the signature is dropped and never counted. A **signed** record whose Op doesn't decode counts as received but has no effect. That covers a bad header, an unknown `v`, a header that disagrees with the outer `device_id`/`seq`/`epoch`, and a malformed body. So a buggy or newer peer can't stall a device's sequence.
- Padding (Padmé, 256 B floor) matches §5.5 for rows at rest.

**Bodies** (CBOR maps):

| kind | name | body |
|---|---|---|
| 0x01 | item_put | `{0: item_id, 1: {field_id: value}}` — field writes; `null` clears a field |
| 0x04 | item_purge | `{0: item_id}` |
| 0x10 | device_add | `{0: device_id, 1: DPK, 2: DKPK, 3: NPK, 4: kdf (opaque map), 5: meta (bstr, Envelope 0x06), 6: admin_sig (§5)}` |
| 0x11 / 0x12 | device_remove / device_lost | `{0: device_id, 1: cutoff_seq, 2: admin_sig (§5)}` |
| 0x14 | vk_rotate | `{0: epoch', 1: commit, 2: [[device_id, delivery], …]}` (§12) |
| 0x16 | vk_grant | `{0: device_id, 1: [[epoch, commit], …], 2: delivery}` (§12) |
| 0x13 | password_change | `{0: [[device_id, delivery], …], 1: admin_sig}` (§13) |

0x02 item_trash / 0x03 item_restore are **not used**: trash and restore are `item_put` writes of the `trashed` field. Unknown or reserved kinds (0x15 recovery_rotate, 0x20 settings_put) are verified, kept and forwarded, but change no state yet. 0x13 password_change is specified in §13.

**Op bodies carry plaintext field writes inside the OLK envelope; there is no IK layer in ops.** OLK already gives confidentiality and integrity against everyone outside the vault. Item keys become purely local at-rest keys: each device wraps its own copy of an item under its own IK. Consequence: §6.6 step 4 ("lost" → fresh IKs everywhere) is moot, because a lost device's IKs protect only its own disk.

## 3. Clock

- `hlc = u48(unix_ms) << 16 | u16(counter)`, as a `u64`. Local event: `hlc = max(last + 1, now_ms << 16)`. Receive: `last = max(last, remote)`.
- **Merges use the op's signed HLC, never a clamped one**, because devices clamping differently would diverge.
- **The local clock absorbs remote HLCs only up to `now + 24 h`.** So an edit beats everything its device has seen from devices with sane clocks, and an absurd or poisoned HLC can't drag every clock to `u64::MAX`.
- A remote HLC more than 24 h ahead **flags** that device ("Your iPad's clock looks wrong"). Its writes may keep winning until real time passes them; the values they beat stay in history (§4).

## 4. Items: a state-based CRDT (the field model, §6.1 refined)

An item is `item_id → {field_id → Register}` plus a `purged` flag. A **write** is `(hlc, device_id, value)`; its id `(hlc, device_id)` is unique and totally ordered (higher hlc wins, ties go to the greater `device_id`). Every write in one op carries that op's `(hlc, device_id)`.

- **Register** = the top `HISTORY_CAP + 1` writes ever seen for the field: the highest is the **winner** (current value), the rest is that field's **history**, newest first. `HISTORY_CAP = 32`.
- **Merge** = per field, the top `CAP + 1` of the union (de-duplicated by write id); `purged` = OR. `top_k(top_k(A) ∪ top_k(B)) = top_k(A ∪ B)`, so merge is commutative, associative and idempotent. Applying an op is merging a one-write delta. Snapshots merge with the same function.
- **History rule:** fields with id ≥ 16 keep history; ids 0–15 (metadata) keep only the winner. So nothing a user typed is lost: every replaced value stays in history until 32 newer writes to that field push it out. Secret fields are shown as password history; others as item history.
- **Purge wins** (remove-wins tombstone): it drops every field immediately on every device, and later or concurrent writes to that `item_id` are ignored. *Why:* "Delete forever" is a confirmed action on an item already in Trash, and the user expects the secret gone everywhere; resurrecting would mean keeping deleted secrets around until causal stability. Item ids are random and never reused.
- An item is shown only when field 0 (type) is set and it is not purged. Partial items (an edit that arrived before the create) stay hidden until the create arrives.

**Field ids** (they replace the Milestone A flat keys at migration):

| id | field | history |
|---|---|---|
| 0 | type (0 = Login) | no |
| 1 | favorite (bool) | no |
| 2 | trashed_ms (int, or null) | no |
| 3 | created_ms | no |
| 4 | modified_ms (display only; ordering uses HLC) | no |
| 5–15 | reserved (folder, tags, …) | no |
| 16 title, 17 username, 18 password (secret), 19 urls (array, one register), 20 notes, 21 totp (secret) | Login | yes |
| 22 | passkey (Login; one register holding the whole CBOR record from CRYPTO §12, so the key and credential id never tear apart; `null` = removed). A value this version can't decode is kept as an unknown field. | yes |
| 23 … 2^32−1 | future well-known fields | yes |
| 2^32 … 2^63−1 | custom fields: id = 2^32 + a uniform random value below 2^63 − 2^32, chosen at creation, so concurrent additions never collide (narrowed by ADR 0011 §4) | yes |
| 2^63 … 2^64−1 | collection membership (ADR 0011 §5.2) | yes |

**At-rest/snapshot encoding of an item:** CBOR array `[2, item_id, purged, {field_id: [[hlc, device_id, value], …]}]`, winner first, then history newest first. The Milestone A flat payload is a CBOR **map**, so the two never get confused.

## 5. Devices, validity and removal (revised 2026-11-17: the admin key and order-free removal) — Accepted

This revision closes the 2026-11-17 open problem (High): a removed device could back-date a counter-removal and undo its own removal. It also fixes the compaction bug (Medium) with the same root cause. Option (1) of the three weighed was chosen and refined. Option (2), "concurrent mutual removals remove both", survives inside it as the rule for late removes. Option (3), seniority, was rejected because a stolen senior device would win.

- **Trust anchor:** the genesis device `G`, its DPK and the vault's **admin public key `APK`**, kept in the vault header and sent in the pairing Welcome. `G`'s seq 1 is `device_add(G)`.

**The admin key.** The device list changes only with the master password or the Recovery Kit.
- `ASK` is an Ed25519 seed, `rand(32)`, made once when the vault is created (or migrated, §8). `APK` is its public key.
- Each device keeps two wraps of `ASK` in its header, and never holds ASK in the clear while the vault is just unlocked:
  - `admin_wrap = Envelope(0x0A, AWK, ASK)`, with `AWK = HKDF(MKey, salt = vault_id, info = "keylet/v1/admin-wrap" ‖ device_id, 32)` and aad `"keylet/v1/admin-wrap" ‖ vault_id ‖ device_id`. MKey is the same Argon2id output that gives LUK (CRYPTO §5.1).
  - `admin_rk_wrap = Sealed(0x15, to RPK, ASK, ctx "keylet/v1/rk-admin" ‖ vault_id ‖ device_id)`.
- An admin action (sponsoring a joiner, removing a device) asks for the master password, opens `admin_wrap`, signs, and drops ASK.
- *Why a random secret behind the password, not a key derived from it:*
  - APK never changes when the password changes or is recovered, so no key chain has to be ordered. Ordering a chain would reopen the back-dating problem.
  - No password-derived value leaves the device, so CRYPTO §5.1 still holds. ASK crosses devices only inside the Welcome, like VK.
  - The offline-guessing exposure is exactly `wrap_pw`'s: the same MKey, the same per-device parameters, the same file. No new verifier is published.
- *Does an unlocked app ever hold MKey?* No. Unlock derives MKey, keeps LUK and drops MKey. LUK can't open `admin_wrap` because of its different HKDF label. So a thief holding an unlocked device can't add or remove devices without the password, even with DSK or a memory dump. MKey exists only for the moment of an unlock or an admin action, like the password itself.
- **Password change** (§13): the old MKey opens `admin_wrap`; the new MKey re-wraps it, and the `password_change` op carries each other device's new `admin_wrap` next to its new LUK, since the author runs that device's Argon2 anyway. The op is admin-signed. APK stays the same.
- **Recovery Kit.**
  - Recovery opens `admin_rk_wrap` with RSK and re-wraps ASK under the new password.
  - A new Kit re-seals ASK to RPK2 at commit, so starting one needs the master password. The exception is right after a recovery: the vault keeps the recovered ASK until that offer is answered or the vault locks.
  - A vault whose Kit predates the admin key gets `admin_rk_wrap` at the next password unlock, since sealing needs only RPK.
- **Accepted limit:** ASK can't be revoked short of a new vault. Someone who learns the master password and holds one of the vault's devices, even a removed one, can keep removing devices: a denial of service. They can't make a removed device active again, add a trusted device, author a valid key op (so they can't read a new epoch), or cut anyone's edits. Changing the password doesn't end this, because "before the change" can always be claimed.

**Admin-signed device ops.** `device_add` gains body key 6, and `device_remove`/`device_lost` gain body key 2:
`admin_sig = Ed25519(ASK, "keylet/v1/admin-sig" ‖ vault_id ‖ author_id ‖ u64(seq) ‖ u32(epoch) ‖ u64(hlc) ‖ u8(kind) ‖ SHA-256(body without the signature key))`, verified with `verify_strict` under APK.
- *Why bind author, seq, epoch and hlc:* a signature can't be lifted into another op, and a device holding DSK but not ASK can't re-issue its own admin-signed op at the same seq with another clock (equivocation that would reorder adds).
- Only the genesis's own `device_add` at seq 1 needs no admin signature, because the anchor covers it.
- A device op without a valid admin signature is verified, kept and forwarded like any op, but changes nothing.
- A vault with no APK yet (a development vault, §8) can't add or remove devices.

**Registry.** It is order-free, and it replaces the HLC-ordered replay. The inputs are the anchor and every device op, each with the DPK its record was verified against.
1. **Removals.** Every admin-signed remove counts, whoever authored it and whenever. The admin signature is the authority, not the author's standing.
   - `removed(X)` holds if any remove targets X. `lost(X)` holds if any of those is a `device_lost`.
   - `cut_all(X)` is the **minimum** cutoff over all of them.
2. **Trusted** (one pass over admin-signed adds, in `(hlc, device_id, seq)` order):
   - An add counts if its author is trusted with the DPK its record was verified against, its seq ≤ `cut_all(author)` (no limit if the author isn't removed), and the target's DPK isn't set yet.
   - The genesis is trusted from the anchor. The first add that counts fixes the DPK.
3. **In and late removes.** A remove is *in* if its author is trusted and its seq ≤ `cut_all(author)`. Otherwise it is *late*.
   - `cut(X)` is the minimum cutoff over the in-removes of X (no limit if there are none).
4. **Known** (the same pass, with `cut` in place of `cut_all`): which devices' records verify, and with which DPK. A device is trusted only if both passes fixed the same DPK.
5. **Active** means trusted and not removed. Only active devices author ops and get keys.
6. **Validity:**
   - An **item op** counts if its author is known and its seq ≤ `cut(author)`.
   - A **key op** (§12) counts if its author is trusted and its seq ≤ `cut_all(author)`.
   - Device ops follow steps 1–4.

Why each rule:
- *Why order-free:* HLCs and cutoffs are chosen by their author, so any rule that orders removals lets a removed device claim it acted first. Here no order is involved. A removed device without the password can't sign a remove that counts, and every other op it authors past its cutoff is void.
- *Why the minimum (was the maximum):* a maximum would let anyone with the password extend a removed device's cutoff and make it count again. Concurrent removes of one device now keep only what every remover accepted. So a few last edits of the removed device can disappear on the device that had seen them.
- *Why two cutoffs:*
  - `cut_all` (every removal) guards everything that gives power: trust, adds and key ops.
  - `cut` (in-removes only) decides which edits count.
  - A late remove is authored by a device past its own cutoff, so concurrently with or after its own removal. It still deactivates its target, but it never retracts anyone's edits. That is what keeps compaction safe (§6).
- *Concurrent mutual removal* (A removes E while E removes A): both removes are late, so both devices are removed and neither loses its edits. Each one's edits keep counting, because it has no `cut`.
  - The UI shows such a device as removed with its edits not cut off. Removing it again from another device sets a cut: `remove_device` is allowed for any known device other than this one that has no `cut` yet.
  - This replaces "the earlier HLC wins".
- *Threats, checked:*
  - **A removed device without the password:** it can't sign a remove or an add. Its item ops past `cut` and its key ops past `cut_all` are void, and back-dating gains nothing. This closes the High problem.
  - **A removed device with the password:**
    - It can remove devices. Its removes are late: they deactivate and never cut.
    - Once every device that removed it is removed too, it has no in-remove left, so its edits count again.
    - It can't become active, add a trusted device, author a valid key op or cut anyone's edits.
    - Recovery from this is a new vault. Documented and accepted.
  - **A thief holding an unlocked active device without the password:** it can edit and rotate until it is removed, as before. It can no longer add or remove devices, even with the raw DSK.
- **Retraction:** when a newly arrived device op changes the registry, the engine rebuilds item state = base ⊔ every valid op still in the log.
- **Device-op HLCs (unchanged):** a locally authored device op gets `hlc = max(tick(now), highest device-op HLC held + 1)`. That keeps a device's adds after the add that admitted it, which the single pass needs.
- `cutoff_seq` is the remover's version-vector entry for X: "I accept X's ops up to here". The engine removes only a known device other than itself with no `cut` yet.
- **Removal does not cascade:** devices that X added stay until they are removed themselves. On removal, the UI lists the devices X added so the user can remove them too.
- **Trust limit:** members are trusted. Two conflicting `device_add(X)` ops, which only someone holding ASK could make, can leave replicas counting X's ops differently. So can an ASK holder equivocating an admin-signed op (two records for one `(device, seq)`): replicas keep the first they saw and may disagree on whether a remove is in or late. That is the same caveat as equivocation. A device added between its adder's `cut_all` and `cut` (again only with ASK) is known but not trusted: its records verify, but it never authors, gets keys or counts for stability, and its removes are always late.
- **Superseded:**
  - "Remove beats add" became "removal is permanent", and adds never undo it.
  - The "known edge (Low)" no longer applies.
  - The "open problem (High)" is closed by the rules above.

## 6. Version vectors, receipt and compaction

- `VV = {device_id → highest contiguous seq received and signature-verified}`. Ops ahead of a gap, or from a device not yet known, wait in **pending** and are **not** counted in the VV, so peers keep resending them until they are verified. A signature failure drops the record (and it's never counted).
- Every device stores and forwards every record it holds (gossip). Sync between two engines: exchange VVs → each sends the records the other lacks → each acknowledges with its new VV.
- Same `(device_id, seq)` with different bytes = equivocation: keep the first, flag the device. Backups never restore a `device_id` or seq; a restored device re-pairs as a new device.
- **Causal stability (revised 2026-11-17, Accepted).** An item op `(D, s)` is stable when, for every trusted device Y other than this one, either:
  - Y acknowledged `VV_Y[D] ≥ s` and we hold Y's own ops up to `VV_Y[Y]` (as before), or
  - Y is removed and we hold Y's ops up to `cut_all(Y)`.
- *Why it holds:*
  - An edit is retracted only by a new in-remove (§5).
  - An in-remove that Y authors after its ack has a cutoff ≥ its ack, because VVs only grow. One authored before the ack is already held. An in-remove by a removed Y has seq ≤ `cut_all(Y)`, so it is held too.
  - Late removes never retract. New removals only turn more removes late, which raises `cut`.
  - So a concurrent removal that arrives after a compaction can't retract a folded op. Compaction never waits for a removed device itself, which matters because a stolen phone never acks. *Was:* stability counted only active devices, so a late counter-removal could flip the registry after compacting and make active devices diverge.
- **Compaction** folds stable item ops into the base snapshot and drops their records. Device ops are never compacted (they are few, and the registry needs all of them). A joining device bootstraps from its sponsor's export: base + device ops + unstable records.
- A removed device may stop converging after compaction. That is intended: its later ops are void and VK rotation cuts it off (§12).

## 7. Done-check for PLAN 3.1 (property tests)

3 devices (G adds B and C). Random edits, creates, trash/restore, purges, random partial/reordered/duplicated deliveries, partitions, clock skew (including one device 2 days ahead) and compactions; then heal and sync until quiet. Assert:
1. **Convergence:** every device has byte-identical item state and the same VV.
2. **Reference model:** the state equals a naïve fold of all valid ops (independent implementation).
3. **No data loss:** every item created and never purged exists everywhere; every write to it is the winner or in history, unless 32 newer writes to that field exist.
4. **Order independence:** the same op set applied in two random orders gives the same state.
5. A variant with a random `device_remove` of C: still converges, and C's ops past the cutoff are absent everywhere.

## 8. Migration of Milestone A vaults (built 2026-11-17)

Milestone A vaults are development-only, but the migration is cheap. The store migrates the schema to v3 on open (structure only, no keys needed). The data migrates at the first unlock (or recover) after that, which is when the caller's device keys and VK are both at hand. A v3 header with `genesis_id` unset means "data not migrated yet". In one transaction:
1. This device becomes the genesis with the caller's device keys and its existing `device_id`: `device_add(self)` at seq 1. `genesis_id`/`genesis_dpk` go into the header.
2. Each flat Login becomes one `item_put` with all its fields, in item-id order, at the migration clock: 0 type = 0; 16–21 keep their ids (an absent totp is not written); 22 favorite → 1, 25 trashed → 2 (only when set), 23 created → 3, 24 modified → 4; unknown keys ≥ 26 keep their id. Unknown keys 1–15 were reserved and never written by a released client; they are dropped. Display times survive in fields 3/4.
3. The device is alone, so every op is stable at once and compaction folds them into the base. Every item row is rewritten in the §4 array form under a fresh IK. Only the `device_add` record stays in `ops`.

If anything fails, the transaction rolls back and the vault stays as it was; the next unlock tries again.

**Admin key (added 2026-11-17, store schema v4).** `meta` gains `admin_pk` (plaintext), `admin_wrap` and `admin_rk_wrap` (§5). A vault with `admin_pk` unset (v3 vaults made before the admin key) gets one at its next unlock or recover, in the same transaction as any data migration, but only if the registry knows no device other than this one (the genesis). Otherwise its device list stays fixed. Such vaults exist only in development.

## 9. Pairing core (CRYPTO §8, refined)

Android's side (permissions, camera, where the keys wait) is ADR 0004 §9.

- **CPace:** CPACE-RISTR255-SHA512 per draft-irtf-cfrg-cpace-21, initiator-responder mode, implemented in `keylet-pair` on `curve25519-dalek` (ristretto255) + `sha2`; it must reproduce the draft's ristretto255 test vectors, including the invalid-point cases. `PRS`, `sid`, `ADa = ADb = empty` as §8.4. `CI = lv_cat("keylet/v1/pair/scanner", "keylet/v1/pair/displayer")` with the draft's `lv_cat`. Scalars: 64 random bytes reduced mod ℓ, zero rejected.
- **Messages:** `msg1 = 0x01 ‖ sid[16] ‖ Ya[32]` (A→B) · `msg2 = 0x02 ‖ Yb[32] ‖ tagB[32]` · `msg3 = 0x03 ‖ tagA[32]`.
  - `K = HKDF(ISK, salt = sid, info = "keylet/v1/pair/k", 32)`; `T = SHA-256("keylet/v1/pair/T" ‖ msg1 ‖ 0x02 ‖ Yb)`.
  - `tagX = HMAC-SHA256(HKDF(K, ∅, "keylet/v1/pair/cX", 32), T)` for X ∈ {A, B}, compared in constant time. B confirms first; A verifies tagB before sending tagA.
  - Channel: `k_ab`/`k_ba = HKDF(K, ∅, "keylet/v1/pair/ab"|"ba", 32)`, XChaCha20-Poly1305, nonce = 16 zero bytes ‖ u64 counter (strictly sequential per direction), `aad = "keylet/v1/pair" ‖ T`.
  - Channel frames are raw `ct ‖ tag`, with no type byte. Each direction counts from 0.
  - **Pairing v2 (ADR 0013 §4.1, built 2026-12-07; replaces v1, which is refused).** After msg3 the channel frames are, in order:
    1. B → A, B's frame 0: `commit = SHA-256("keylet/v2/pair/hello-commit" ‖ helloB)` (32 bytes). B builds helloB, with its fresh nonce, before it can have seen helloA.
    2. A → B, A's frame 0: helloA.
    3. B → A, B's frame 1: helloB. A aborts (`BadCommit`) unless `SHA-256("keylet/v2/pair/hello-commit" ‖ helloB) = commit`, checked before anything in helloB is parsed.
    4. Joiner → sponsor (the joiner's next frame): `Sealed(0x17, to DKPK_sponsor, record, ctx_aad = "keylet/v2/joiner-record" ‖ joiner device_id ‖ sponsor device_id ‖ T_final)`. The record is the joiner's `DeviceRecord` (§11 "Device metadata"); the sponsor still accepts it only if its device id and public keys equal the joiner's Hello.
    5. Sponsor → joiner (the sponsor's next frame), after "They match" and the record: `Sealed(0x16, to DKPK_joiner, Welcome CBOR, ctx_aad = "keylet/v2/welcome" ‖ sponsor device_id ‖ joiner device_id ‖ T_final)`.

    So the Welcome is the scanner's frame 1 or the displayer's frame 2. The sealing and opening live in `keylet-pair` (`Handshake::send_record`, `confirm`, `handle`), so no transport can send or accept an unsealed Welcome.
  - Hello (both ways): `fields_cbor ‖ sig[64]`, where `sig = Ed25519(DSK, "keylet/v2/pair/hello" ‖ T ‖ SHA-256(fields_cbor))`.
    - Fields: `{0: device_id, 1: DPK, 2: DKPK (1216), 3: NPK, 4: platform (tstr ≤ 64 B), 5: role (0 joiner, 1 sponsor), 6: version (uint, 2), 8: nonce (bstr 32, fresh per Hello)}`, canonical, in this order; key 7 is reserved and must be absent.
    - Version first: key 6 missing or below 2, or key 8 missing, aborts with `PeerOutdated` ("Update Keylet on the other device first"); key 6 above 2 aborts with `PeerNewer` ("Update Keylet on this device first"). Then the strict shape, then `DKPK` must parse as an X-Wing key (FIPS 203 modulus check on the ML-KEM half), then the signature.
    - Each side aborts unless the peer's role is the opposite of its own.
    - *Why the version can't be downgraded:* it sits inside the CPace channel and under `T_final`, so changing or stripping it needs the code; and there is no v1 code path to fall back to. The QR flag bit 2 and the `KEYLETPAIR2` probe (§8.7 transport) only let a device refuse earlier; their presence relaxes nothing.
    - *Labels:* CPace, `K`, `T`, the confirmation tags and the channel keys keep their `keylet/v1/pair/…` labels, so a v1 peer still completes CPace and gets the clear refusal at its Hello instead of a "wrong code" failure. Everything that changed in v2 (Hello signature, commitment, SAS, sealed AADs) uses `keylet/v2/…`.
  - `T_final = SHA-256(T ‖ SHA-256(helloA) ‖ SHA-256(helloB))` over the full Hello bytes, signature included; SAS = 4 × 6 bits of `HKDF(K ‖ T_final, ∅, "keylet/v2/pair/sas", 3)` over the 64-emoji table of the Matrix SAS spec (chosen for cross-platform legibility). Vectors: `core/vectors/pairing-v2.json`.
  - **Both users confirm the emoji.** "They match" on the sponsor sends the Welcome (§8.5, opaque to the state machine). On the joiner, a Welcome that arrived first is held, and the joiner reaches `Paired` only after its own "They match". "They don't match" on either side wipes everything and aborts. *Why both:* the sponsor's check stops a stranger joining the vault; the joiner's check stops someone who saw the code pulling the new device into *their* vault.
- **One guess per code:** any failure (bad tag, AEAD failure, out-of-order message, bad Hello signature) aborts, and the code is burned. The caller must show a new one.
- **LAN probe (v2):** the joiner sends `"KEYLETPAIR2" ‖ name` and `"KEYLETPAIR1" ‖ name`; a sponsor answers each with the same bytes ‖ `u16 port`. A v2 sponsor still answers v1 probes, so an old joiner reaches the handshake and the sponsor shows the update message. A joiner that gets only v1 answers for 3 probe rounds stops with "Update Keylet on the other device first".
- **LAN fallback name (§8.7, changed):** the mDNS instance name is `HKDF(first word, ∅, "keylet/v1/pair/lan", 8)` (hex), not a hash of the whole code. A hash of the whole 6-word code would let a LAN observer guess it offline; the first word leaks ≤ 10.3 bits, and the other five (≈ 51.7 bits) stay behind CPace's one online guess.

**QR over the network, one confirmation screen (2026-12-22).** The sponsor shows a QR (CRYPTO.md §8.2) above the six words, and an iPhone scans it. The apps have no Bluetooth transport yet, so the QR uses the §8.7 network path, under its own name derived from the secret. The app also puts the emoji check and the master password on one screen: *They Match, Add Device* on the sponsor, *They Match, Join* on the joiner. *What this costs:* someone in a hurry can type the password without looking at the pictures, where a separate step would have made them stop. *Why we accept it:* the pictures sit directly above the password, the button states the claim, *They Don't Match* is next to it, and nothing is sent before the tap. With a QR, an attacker must also have photographed the code and connected first within 120 s.

**QR on Windows and Linux (2026-12-24).** The desktop sponsor now shows the same QR as the Mac above the six words. The payload, LAN name, handshake, picture check and password step are unchanged, and so are the rules: a new QR every 60 s, each valid for 120 s, one attempt per session across the words and every QR, and the session's 5-minute limit. The desktop only shows a QR. It has no scanner, and its joiner still takes the six words only.
- *One listener per secret.* The words and each live QR get their own TCP port, as in `keylet-ffi`, so a connection is only ever tried against the secret whose name was asked for. The first valid handshake message spends the session's one attempt: it closes all of them, stops answering every name and takes the QR away, and if our reply then cannot be sent the session fails instead of listening again.
- *A slow connection cannot stretch a QR's life, or hold up the others.* The sponsor reads the first messages of several connections side by side without blocking, so rotation, expiry and cancel are never kept waiting. Each first message must arrive whole within 10 s in total (not 10 s per read), and never later than the QR's expiry or the session's end. At most 16 unfinished connections are kept per port; one more drops the oldest, because a real device sends its message at once. *What this costs:* a stranger who opens 16 connections while a real device's first message is still arriving can push that device out. The session survives and the device can try again; the same stranger could already end the session, so this gives them nothing new. Handshakes are still made one at a time, and only for a whole message, so there is still one attempt per session. The QR's expiry is also kept next to its text, so the window gets nothing once it has passed.
- *What a stranger on the network can do.* Any device that finds one of the ports can send a well-formed first message without knowing a secret, and so end the session. It learns nothing and gets no second guess; the user starts again. This was already true for the words; up to three open ports make it a little easier.
- *The picture is made in Rust and the window asks for it.* A new command, `pair_qr`, returns the code's black and white squares, or nothing. The `pair-progress` event goes to every Keylet window, so it carries no QR: it only tells the window to ask again. Only the main window may call `pair_qr` (its own capability file), and it answers only while the vault is unlocked and this session is a sponsor still waiting. Asking does not count as activity, so an open pairing view does not hold off auto-lock. The window never gets the `KEYLET1:` text. The squares are as secret as that text (anyone who can read them can decode it), so they are never logged, stored, copied or put in an event, and no accessibility label spells them out.
- *When it goes away.* Used, expired, cancelled, failed, timed out or locked: the session drops the text and `pair_qr` returns nothing. Locking cancels the session, also when the lock lands while the session is starting. The core side is what counts. A window that missed an event may show an old picture, but its listener is closed and its name is no longer answered. The page's own copy is dropped with the view; neither the webview, nor the encoder's buffers, nor the squares on their way to the page are wiped from memory (the same limit as the six words). What bounds that is the 120 s life and the single attempt.
- *Encoder:* `qrcodegen` 1.8.0, pinned (MIT, no dependencies, no I/O). It only sees the payload in memory. `rqrr`, a decoder, is a test-only dependency, so the tests can read the code the way a phone does.
- *Not protected:* screenshots, screen sharing and remote desktop can record the QR, as they can the six words. What limits it is the short life, the single attempt, and the pictures and password on this device.
- *Rejected:* sending the text to the page and encoding it in JavaScript (puts the secret and a new library in the webview); an image file or a `data:` picture (a secret in one more format, for no gain).

**The same connection limits on the Mac and iPhone (2026-12-25).** `keylet-ffi` had the QR first, but read each new connection's first message while blocking, with 10 s per read. A stalled or dripping device could hold up a real one, and the QR's change and expiry with it. The shared sponsor now follows the rules under "QR on Windows and Linux", with the same numbers. No message, label, key or byte on the wire changes, and neither does any function the apps call.
- *Reading.* First messages of several connections are read side by side without blocking, at most 16 unfinished per port, each whole within 10 s in total and never later than its QR's expiry or the session's end. Only a whole message is handed to a handshake, one at a time. A message that is not a valid first message costs that connection only. As on the desktop, 16 quick connections can push out a real device whose message is still arriving; it can try again.
- *Spending the attempt.* The first valid first message ends the wait: every listener and unfinished connection closes, every LAN name goes silent and the QR text is dropped, before our reply is sent. If the reply cannot be sent, the session fails; before, it went back to listening, which gave a second attempt. After this point each further message has 10 s in total, until the pictures are shown. The time for people to compare the pictures is unchanged. The app's Bonjour advertisement still runs until the pairing ends, as before; it carries only the fixed name "Keylet".
- *A peer that hangs up.* On Apple systems a socket the peer has reset refuses a new timeout but still returns the bytes that had arrived. The sponsor reads them, so an older joiner that says hello and leaves still gets the "Update Keylet" message.
- *The QR text.* `PairSession.qr()` returns it only for a sponsor that is still waiting and not cancelled, and only until the code's own expiry, which is stored next to it. The apps poll it, so they show nothing after that.
- *Cancel.* Once `cancel()` returns, the QR text is gone and no probe is answered. A cancelled session can let go of the discovery port a moment later, so a new one retries a port that is in use for up to 1 s before it reports it as taken. *What this costs:* `pair_start_sponsor` can keep its caller, and a lock request queued behind it, waiting for that second when another program holds the port.
- *Joining is unchanged.* A joiner makes one connection of its own choice, so there is nobody to hold up; its limits stay as they are.
- *Two copies.* The desktop app and `keylet-ffi` each keep their own transport code, as before. Merging them is a separate job; until then a change to one of these rules must be made in both.
- *Back to the desktop (2026-12-25, roadmap 1.4c).* The desktop's copy now has the three rules it lacked. A valid first message uses up the attempt even if the peer hangs up right after it, and what it sent is still read. Only a port that is in use is retried; any other error is reported at once. A probe is answered only while holding the session's lock and after checking for Cancel, so no answer leaves once `cancel()` has returned. Nothing on the wire changes. Windows may throw away bytes that arrived before a reset; then no first message was read, and the attempt is not used up.

**Bonjour for iOS (2026-12-19).** The joiner finds the sponsor with a UDP probe to the broadcast address. A real iPhone cannot send broadcast or multicast without the `com.apple.developer.networking.multicast` entitlement, which needs a paid account and Apple approval. Without it the probe is dropped and the Mac is never found. Unicast UDP and Bonjour browsing need no entitlement, only `NSLocalNetworkUsageDescription` and `NSBonjourServices`. So the sponsor now also advertises the Bonjour service `_keylet-pair._udp` on port 47831 while a pairing is open, with the fixed instance name "Keylet". The name and port say nothing about the code. The core still owns the UDP port. The joiner browses for about two seconds, turns each result into an IP address, and calls `pair_start_joiner_at`, which probes those addresses (IPv4 or IPv6) as well as the broadcast address. The probe bytes, the handshake and the code check are unchanged: a Bonjour result only tells the joiner where to send the same probe, and only the sponsor that knows the code answers it. The advertisement stops when the pairing ends, is cancelled, fails or succeeds.

**Bonjour on Windows and Linux (2026-12-25).** The desktop app only knew the broadcast probe, which a real iPhone can neither send nor (without the same entitlement) reliably receive, so the two did not find each other. It now does what the Mac does, in both roles, with a small mDNS library inside the app (`mdns-sd`; no Bonjour service has to be installed).
- *Showing the code:* it advertises `_keylet-pair._udp`, instance "Keylet", with the discovery port, IPv4 only and no TXT record. The host name is `keylet-` plus random hex, new for each pairing, never the PC's name. The advertisement belongs to the same object as the offers, so first contact, Cancel, expiry and failure all end it and send the mDNS goodbye.
- *Typing the code:* it browses while it probes. An address it finds only gets the same probe the broadcast address gets, on the fixed port 47831: the advertised port, name and TXT are ignored. Anyone on the network can advertise, so only private, link-local and loopback addresses count (nobody can point the probes at the internet), at most 8 from one advertisement and 64 in all.
- *What it gives away:* that a Keylet pairing is open on this address, for as long as it is open, and, from the joiner's question, that someone there is trying to pair. The Mac and iPhone already say so. If the app is quit during a pairing, the goodbye may not be sent, and the advertisement then lasts until it expires in the other devices' caches.
- *What a hostile network can do:* the probe bytes, the handshake and the code check are unchanged, so a false advertisement never gets a code, a key or a pairing. It can get in the way: many false advertisements can fill the 64 places before the real device is seen, and a flood costs memory for as long as the joiner is looking. Someone on the same network could already stop a pairing by dropping or flooding packets, so this is accepted. Browsing starts again if a flood ends it.
- *If mDNS fails to start*, nothing is shown: the broadcast probe still works between computers.

**Adding and removing a device on the Mac and iPhone (2026-12-29, roadmap 1.6c).** The Mac app now follows the rules Android got in ADR 0004 §9. The model, the marks and the Devices list are shared code. The iPhone can't start a pairing yet, so there only removing and the marks show. *Security review 2026-12-29: may be built with the rules below; nothing for the owner to decide.*
- *One attempt.* Every start, cancel, failure and lock ends the attempt before it. Each attempt has a stop switch that can be read from any thread. "They match" can be sent only from the pictures screen, with exactly four pictures and the joiner's record captured together with them, and "They don't match" only from there.
- *Right before the core call.* `VaultService` is an actor. In one turn of it, without an `await`, it reads the ids of the active devices, checks that the attempt isn't stopped and that the session still waits for confirmation, calls the core, and reads the ids again. If the check fails, the password isn't checked and nothing is saved. The core checks the password, saves the device and only then returns the welcome and export.
- *The new device's id* is the difference between the two readings. To find a *new* id both lists count: the old one and, on an upgraded vault, the chain's. A core error with a new id means the device was added. Any other error means "a device may have been added", also when the second reading shows no new id, unless the core refused before doing anything (wrong password, too many attempts, read-only, locked). A success without a new id means the same. In all these cases nothing is sent.
- *Not cancellable while saving.* Closing the page, Esc or a lock during the core call stops the attempt and the session at once, but the call runs to its end. Its result still counts in the back-off and is still marked. Nothing is sent afterwards.
- *Sending* runs outside the actor, so a lock never waits for the network. The app ends it after 2 minutes in total. It counts as finished only if it returned without an error and the core says the session is done. A cancel can come too late, so the app never claims that nothing was sent once sending has begun.
- *Pictures* wait at most 5 minutes, then the attempt ends. The code screen keeps the core's own limit.
- *Marks.* The new id is marked before sending and unmarked only after a finished send. If there is no id to mark, a general "A device may have been added" note is kept. Marks hold only ids, live in memory, survive a lock, and are dropped on a finished removal of that device, when another vault takes this one's place, or at app restart. After a restart the device itself is still listed and removable.
- *Removing* (one device, "Remove and Wipe", and the unknown device in an upgrade) also reads the ids before and after in one actor turn. What counts here is one list: the chain's when it isn't empty, otherwise the old one, because the two can disagree after a broken-off removal. The core takes the device off its list in memory before it renews the vault key, and both before it saves. If the core fails and an asked-for id is no longer active, the removal broke off: the app says so, marks the device and doesn't report success. If either reading failed and the error isn't a refusal from before the change (the four above, not found, invalid input, a refusal with a sentence), it is treated as broken off too. For the unknown device in an upgrade "broken off" means the second reading lists it as removed or lost, except after a wrong password or too many attempts, which the core says before anything else: that call may first join the upgrade and save that, so an error there never says that nothing changed, and both the protection state and Devices are read again. Devices is read again after every error. A removed device with a mark is shown outside the folded "Removed" group.
- *What an unsaved removal does later.* It stays in the open vault's memory. The next save carries it (on an upgraded vault the next change to the chain or the next sync round), and a lock undoes it. A sync round that is already waiting for the network plans its uploads from that memory without saving first, so when a removal breaks off, or an add fails with a new id, the running round is ended in the same actor turn. A new round saves before it sends. No round is started because of a broken-off removal.
- *Settling the mark.* The app can't tell at once which of the two happened. After the next unlock the list comes from the file: if the device is no longer active, the removal was saved after all, so the mark goes and the usual advice to change the master password shows; if it is active, the mark stays and says to remove it again. "Not found" for a marked device means the core already took it off its list, not that the removal failed: the mark and its message stay.
- *Locks.* A result that arrives after a lock changes the back-off and the marks, but puts no error, device list or "recently typed the password" time on the locked app. A late "locked" error never locks a vault that was unlocked again since. The app's own back-off is checked before every such call.
- *An upgraded vault* lists devices added after the upgrade only in the chain. Devices now shows the chain's list when there is one (names and platform come from the old list where it has them), or the mark would have no row and a removed device could look active. Devices that only the old list has, such as one removed before the upgrade, stay listed after them with their wipe status. The core doesn't report whether a device added after the upgrade is up to date, so its row says "Sync status unknown" instead of "Waiting to sync", and the summary only counts devices.
- *Different from Android:* the Mac doesn't stop a pairing when its window loses focus, only on a lock, Cancel, Esc or leaving the page; the idle lock isn't held back.
- *Left over:* the welcome and export are only released after use, not overwritten: both are sealed for the joining device (CRYPTO.md). Swift strings and the FFI's copies are also only released. What an unfinished device may have, and why removal isn't enough then, is as in ADR 0004 §9.

## 10. Persistence and vault wiring (store schema v3, built 2026-11-17)

**Device keys are passed in.** `Vault::create`, `LockedVault::unlock` and `recover` take a `DeviceKeys`; the FFI takes the 96-byte blob and offers `generate_device_keys()` and `vault_id()` (readable while locked, so the platform can find the keys first). If the keys' DPK differs from the registry's DPK for this `device_id` (keys lost, file restored elsewhere), the vault opens **read-only**: items show, every edit fails with `ReadOnly`. *Why not fail the unlock:* the user can still read and copy their passwords. Re-pairing, or a "re-genesis" for a vault with no other active device, comes later with VK rotation. The platform picks the vault id (`new_vault_id()`) and stores the keys before `create`, so a crash never leaves a vault whose keys weren't saved; create and join write the header and the first save in one transaction, so `genesis` unset only ever means a Milestone A vault. Neither touches an existing non-empty file (`AlreadyExists`); an empty file may be reused.

**Tables (v3):**
- `meta` gains `genesis_id`, `genesis_dpk` (plaintext; DPK is public) and `sync_state` (envelope).
- `items`: **the base**, one row per item (tombstones and partial items included), §4 array form under a fresh per-device IK on every write, `hlc` column unused (0). *Why the base is per row and not one Envelope 0x04 blob:* compaction then rewrites only the items it touched. Envelope 0x04 is the wire form of an export (§11), built on demand from these rows.
- `ops(id, device_id, seq, pending, record)`: `pending = 0` rows are verified log records, unique on `(device_id, seq)` (the first one wins, as in §6); `pending = 1` rows wait for a gap or an unknown device and may repeat a `(device_id, seq)`. Records that fail AEAD or the signature are never stored. "Invalid" is not a stored status: a verified record that doesn't decode or that a removal made ineffective stays in the log, and its effect is recomputed from the registry at load.
- `sync_state` = Envelope 0x04 under OLK, `snapshot_id = 0¹⁶` (reserved: no export may use it), padded to the 256 B floor, holding CBOR `{0: VV, 1: clock last HLC, 2: {device_id: acked VV}, 3: {device_id: flags (bit 0 equivocation, bit 1 clock drift)}, 4: key ring (§12), 5: password-change marker `[hlc, author, seq]` (§13)}`. Encrypted, not plaintext columns, so tampering at rest (raising an ack to force early compaction, or the VV to stop fetching) fails the unlock instead of silently losing edits.
- The clock is persisted, not recomputed: recomputing from stored HLCs would either let a poisoned remote HLC raise it or, after a backwards clock jump, let new writes lose to our own older ones.

**Load:** decrypt the base rows, the ops and `sync_state`, then `Engine::restore`: VV, clock, acks and flags as stored; every stored record is re-opened and its signature re-verified (as a bootstrap, like `join`). Any stored log record that fails, or doesn't end up back in the log, makes the unlock fail as corrupt. Items = base ⊔ valid log ops. *Known limit:* someone who can write the database can delete uncompacted records (a gap left by compaction looks the same). That is the same class as deleting the file, which no local format prevents.

**Write:** each vault edit is one local op, then `compact()` (alone in the vault, everything is stable at once), then the engine's `delta()` (log records added and removed since the last save, the pending set if it changed, base items changed, the sync state) is written in one transaction, and only after the commit `mark_persisted`. A failed write leaves the delta unsaved; the next successful one carries it.

**Edits are field diffs.** The vault maps registers to a `Login` view (a wrong-typed value shows as empty and is never rewritten unless the user changes that field). An edit writes only the fields whose view value changed, plus field 4 (modified) when anything did; an edit that changes nothing writes no op. Unknown fields are never cleared by this client: `Login.extra` holds their winners for display, and only changed entries are written. Trash and restore write field 2; Delete forever is an `item_purge`.

## 11. Export (snapshot wire form) and the Welcome (CRYPTO §6.5, §8.5–8.6 refined, 2026-11-17)

**Sealed export** (`Engine::seal_export`): what a sponsor hands a joiner; later also the snapshot inside a backup (§7.3).
- `body` = CBOR `{0: v=1, 1: vault_id, 2: epoch, 3: author device_id, 4: snapshot_id (random, never 0¹⁶), 5: created_hlc, 6: genesis_id, 7: genesis_dpk, 8: base VV, 9: [base items, §4 array form, ascending item_id], 10: [records (bstr): log in (device, seq) order, then pending], 11: key ring (§12), 12: APK (absent if the vault has none, §5), 13: the sponsor's Recovery Kit FPK (15 632 bytes; absent if its Kit has none; ADR 0013 Phase 4b)}`. Keys 12 and 13 are each optional; no other key is accepted.
- `signed = body ‖ Ed25519(DSK_author, "keylet/v1/snap-sig" ‖ SHA-256(body))`.
- `wire = author_device_id[16] ‖ snapshot_id[16] ‖ Envelope(0x04, OLK_epoch, pad(signed, 256), aad = "keylet/v1/snap" ‖ vault_id ‖ author_device_id ‖ snapshot_id)`.
- **Open** (`Engine::join_sealed`): the outer ids → AEAD → unpad → split off the last 64 bytes → strict decode (canonical; `v`, vault, epoch, author and snapshot id must equal the outer values, the genesis must equal the anchor the caller got from the Welcome) → join as today → the author must be active in the joined registry and the signature must pass `verify_strict` with its DPK. Any failure discards the engine.
- *Why sign:* OLK is shared by every member, so the envelope only proves "some member made this". After compaction the base items are no longer individually signed; the signature binds them to the author.

**Welcome** (sponsor → joiner, the last frame of the pairing channel, sealed to the joiner's X-Wing key as kind 0x16 since pairing v2, §9): CBOR `{0: v=1, 1: vault_id, 2: epoch, 3: VK, 4: genesis_id, 5: genesis_dpk, 6: RPK (absent if the vault has none), 7: pw_verify {0: salt_pw_S, 1: m_kib, 2: t, 3: p, 4: tag}, 8: export {0: snapshot_id, 1: length, 2: SHA-256(wire)}, 9: ASK (32 bytes; absent if the vault has no admin key, §5), 11: SHA-256(FPK) (32 bytes; only with key 6, when the Kit has FPK; ADR 0013 Phase 4b)}`. Key 11 and export key 13 go together: both absent, or the export's FPK hashes to key 11; otherwise the join fails. The joiner then seals its Recovery seals in suite 0x02 from the start. The joiner derives APK from ASK; it is the third anchor value and must equal export key 12. Integer keys ≥ 10 are reserved (sync mode, server URL, sponsor addresses: 3.3/3.4) and ignored; any other unknown top-level key is rejected. Two caps are checked at decode, because the joiner acts on them before it trusts anything: Argon2 memory ≤ the Desktop class (256 MiB), since the joiner runs Argon2 with the sponsor's parameters before it knows the password is right, and export length ≤ 256 MiB (`MAX_EXPORT_LEN`), so a transport can size the download from `len`.
- `tag = HMAC-SHA256(HKDF-SHA256(ikm = MKey_S, salt = ∅, info = "keylet/v1/pw-verify", 32), vault_id)`.
- It replaces CRYPTO §8.5's `device_list`: the device ops travel in the export and are checked against the genesis anchor in the Welcome. The export is pinned by length and hash, so the bulk transfer can use any transport. About 1.5 KB with an RPK, so it fits BLE.
- It carries VK: zeroized on drop, `Debug` redacted.
- **Version 2 (ADR 0013 V10, 2026-12-09):** the Welcome of a sponsor that has crossed to a q-chain: `{0: v=2, …, 2: 0, 3: VKq, 6: the chain's Kit RPK (if one counts), 8: pins the q-chain export (CRYPTO §6.7), 10: {0: chain_id, 1: ASKq}}`, never key 9. It pairs the joiner onto that chain only (a q `device_add`). A version above 2 is refused as "update this device first". The pairing bytes before the Welcome (§9: Hellos, commitment, SAS, the sealed record) are unchanged.

**Sponsor** (`UnlockedVault::sponsor(password, joiner_record)`, after both users confirmed the emoji):
1. Re-check the master password (Argon2 with this device's parameters). *Why:* a thief holding an unlocked device must not be able to add their own device; the same MKey gives the `tag` and opens `admin_wrap`, whose ASK signs the add (§5) and travels in the Welcome.
2. `add_device(joiner)` and commit, so the add survives a crash before the Welcome goes out.
3. Seal the export; build the Welcome. VK leaves the device only inside the Welcome.

**Joiner:**
1. `Welcome::check_password(pw)`: Argon2 with the sponsor's parameters (they must pass `KdfParams::validate`, ceiling included), so a typo shows before the bulk transfer.
2. `Vault::join(path, &welcome, pw, class, keys, export_wire)`: length and SHA-256 must match the Welcome; `join_sealed`; the device id is the one the sponsor added for this device's DPK; a fresh `salt_pw` and this device's class parameters give `wrap_pw`; `recovery_wrap` is sealed to RPK and bound to this device (§7.1); ASK from the Welcome must give the export's APK, and is kept as `admin_wrap` under this device's MKey and `admin_rk_wrap` to RPK (§5); one transaction creates the store with the genesis in its header and writes the whole delta (as `create`). Nothing is left on disk on failure, and an existing non-empty file is never touched.

**Device metadata.** The joiner's request (`device_record_with_meta`) carries its metadata in PLAINTEXT CBOR `{0: name, 1: platform, 2: model}` in the record's `meta`: the joiner has no VK yet and the request travels only over the pairing channel (since pairing v2, sealed to the sponsor's X-Wing key as kind 0x17, §9; before that it went as a plain frame on the LAN transport). In `sponsor`, before `device_add`, the sponsor decodes and normalizes it (trim, strip control characters, name at most 64 chars, platform and model at most 32 each; plaintext over 1 KiB is dropped) and replaces it with Envelope 0x06 under `MetaKey` of the current epoch, bound to `"keylet/v1/meta" ‖ vault_id ‖ joiner_device_id`.
An empty `meta` stays empty; an Envelope, junk or an oversize value from a joiner is replaced with empty. The op log therefore only ever holds empty or sponsor-sealed meta, and a device that can't open one (unknown epoch, failed AEAD, bad CBOR) just shows no name. The genesis device seals its own at `create`. `UnlockedVault::devices()` lists the registry's devices with the opened metadata (older epochs open from the key ring).

**Vault sync hooks** (for the transports, 3.3): `version_vector()`, `records_missing_from(peer_vv)`, `receive(records)` (commits and refreshes the view), `record_ack(device, vv)` (commits).

## 12. VK rotation (CRYPTO §6.6) — Accepted 2026-11-17, refined while building

Refinements made while building it: key ops are sealed under the genesis key, deliveries open from records still waiting for a gap, the genesis key's holders are every known device, a new epoch is one above the highest valid one, and epochs must stay dense.

**When.** In the same user action as a `device_remove`/`device_lost` authored by this device, and on demand. Both re-check the master password, as `sponsor` does: a thief holding an unlocked device must not be able to lock the owner's other devices out. The vault authors the remove and the rotation and commits them in one transaction. A device can't remove itself.

**Keys are named by `KeyId = (epoch, commit)`**, `commit = HMAC-SHA256(key = VK, "keylet/v1/vk-commit" ‖ vault_id ‖ u32(epoch))`. The creation epoch (0 for every vault Keylet makes) has exactly one key, the *genesis key*. Every member holds it, because rings are never pruned and every export carries the ring. Rotations always go above the creation epoch. Concurrent rotations can give a later epoch several keys (*candidates*).

**Ops.** Both are *key ops*: verified, kept and forwarded like any op, **never compacted** (like device ops), not part of the registry replay. Both are **sealed under the genesis key** (op epoch = the creation epoch); a key op sealed under any other key is kept but has no effect. *Why (found while building):* a key op sealed under a newer key deadlocks a device that lacks that key, for example a device added concurrently with a rotation, whose grant would be sealed under the very key it needs. A removed device that still sees these records learns only epochs, commits and recipient ids, the same as the old-key sealing exposed; the keys travel inside deliveries.
- `vk_rotate` (0x14): `{0: epoch', 1: commit, 2: [[device_id, delivery], …]}`. `epoch'` = 1 + the highest epoch with a valid candidate in the author's log, so a removal's rotation wins even when the remover was behind. One delivery per device active in the author's view, the author excluded, ascending `device_id` (may be empty).
- `vk_grant` (0x16, new; 0x15 stays `recovery_rotate`): `{0: device_id, 1: [[epoch, commit], …], 2: delivery}`. Gives keys that already exist to one device; the list is strictly ascending and not empty.
- **Delivery** = `Sealed(0x10, to the recipient's DKPK, n × (u32(epoch) ‖ VK), ctx_aad = "keylet/v1/vk-delivery" ‖ vault_id ‖ recipient_id ‖ author_id ‖ u64(seq))`. Entries come in the order the op lists them (one for a rotation). If any entry doesn't match its listed commit, or claims a key at or below the creation epoch other than the genesis key, the whole delivery is ignored. Binding `(author, seq)` stops a delivery being lifted into another op. Opening needs only DKSK.
- Decode caps: ≤ 1024 deliveries per rotation, ≤ 4096 keys per grant.

**Key ring.** Every key the device has ever held, `{KeyId → VK}`, never pruned: device and key ops are never compacted and stay sealed under their original key, and a joiner has to open them. Size: one 36-byte entry per candidate (100 rotations ≈ 3.6 KB). Stored as `sync_state` key 4 (array of `bstr(u32(epoch) ‖ VK)`, ascending by KeyId), so it is sealed under the current OLK: `wrap_pw` gives the current VK, which opens `sync_state`, which gives the ring. A `sync_state` without key 4 (written before rotation existed) means a ring holding only the current key.

**Opening records.** The epoch in the envelope header picks the ring keys to try. A record that no held key opens is *no key yet*: it is kept for the rest of that `receive`, retried whenever a delivery adds keys (so a `vk_rotate` at `e` and records at `e + 1` work in one batch), and then dropped and counted as `no_key`, not flagged. The peer resends it, because our VV never counted it. The decoded op's epoch must equal the epoch of the key that opened it. At restore every stored record must open. A delivery is opened as soon as its record verifies, even while the record waits for a gap in its author's seqs: the ring only decides what can be opened, never what is valid. So a device stuck behind an author's newer-epoch records still gets the grant that unblocks them, in the same batch.

**What enters the ring** (from the independent checks, so that junk keys can never block a later rotation's key):
- Each key must be named by a `vk_rotate` in the log. A delivery whose keys aren't all taken stays unopened. It is retried when a rotation naming one of its keys enters the log, or when the registry changes.
- A key whose candidate is valid always enters (absolute cap 65 536). A key whose candidate isn't valid in our current view counts against the budget of the device that delivered it: 64 such keys per delivering device per session. Junk spends only its sender's budget, so it can't crowd out the removal's rotation or an honest key that only looks invalid during concurrent removals. Delivering a key needs the key itself, so a copied commit spends nothing of anyone else's budget.
- A delivery is decapsulated at most once per session once fully taken.
- A delivery is opened from any verified op of a known author, even one past its author's cutoff. *Why:* while devices hold different parts of the log, the registry can disagree across devices, for example during concurrent mutual removals. If a recipient refused a key because its partial view counted the rotator as cut off, while every other device counted that recipient as a holder, no one would ever grant the key, and the recipient could never open the device ops that would settle the disagreement.
- An active member can still add valid keys, one accepted `vk_rotate` each. That is the same order of harm as flooding the log, which members can already do.

**Derived from the log** (identical on devices holding the same log):
- *Candidates*: the genesis key, plus `(epoch', commit)` of every verified `vk_rotate` sealed at the creation epoch. Two ops naming the same KeyId are one candidate: holders merge, and it is valid if either op is. *Valid*: the genesis key always. A rotation is valid when its author is trusted and its seq ≤ `cut_all(author)` (§5, the strict cutoff; *why:* under the lenient item cutoff, a removed device holding the password could make its own rotation valid and read the next epoch), `epoch'` is above the creation epoch, and, above creation + 1, the log holds a valid candidate at `epoch' − 1`. Epochs stay dense, so no member can jump the epoch toward `u32::MAX`.
- *Holders(K)*: for the genesis key, every device the registry knows (every member holds it, so it is never granted); for a rotation, its author and recipients; plus every recipient of a verified `vk_grant` listing K. Counted only from key ops valid by the same strict rule, so a removed device can neither fake a taint by copying a live commit nor stop grants by listing recipients.
- *Live*: valid and at least one holder is active. `E_max` = the highest epoch with a live candidate.
- *Tainted*: some live candidate at `E_max` has a holder that is known but not active.

**Write key.** A device writes with its held, valid candidate with the highest `(epoch, hlc, author)`. That is usually the global winner. A device that doesn't hold the newest key yet keeps writing at the older epoch instead of stopping (availability first). A removed device could read those few records: the same window as before the rotation reached that device.

**Key maintenance** (`Engine::maintain_keys`). The vault runs it at every commit while the device can author: edits, receive, acks, unlock and sponsoring.
1. If `E_max` is tainted and this device holds a live key at `E_max`, it rotates.
2. For every other active device D, it collects every held candidate K with D ∉ Holders(K), valid or not (honest devices may have written under a candidate that later became invalid), and authors one `vk_grant` per D. Duplicate grants from several holders are harmless.

A device that can't author (locked, removed, mismatched keys) does nothing. A remove and its rotation are authored and committed together; a sponsor's `add_device` and the maintenance that grants the joiner its keys are too. A failed maintenance never blocks saving or unlocking; it is retried at the next commit. A `device_add` whose DKPK doesn't parse as an X-Wing key doesn't decode, so every registered device can be sealed to.

**Epoch switch.** Whenever the engine's write key differs from the header's (a new epoch, or a different candidate at the same epoch), the vault switches in that commit's transaction: every base row re-sealed under the new KWK with a fresh IK, `sync_state` (with the ring) under the new OLK, `wrap_pw` re-wrapped under LUK, `recovery_wrap` re-sealed to RPK, and the header epoch. LUK is kept in memory while unlocked and zeroized on lock. *Why:* no password prompt, and a memory dump already yields VK, DSK and DKSK. Biometric wraps (not built yet) will be re-made by the app after a switch.

**Concurrent rotations, and why they stop.**
- Several candidates at one epoch: every device keeps all of them and writes with its best valid one.
- A rotation authored without knowing a concurrent removal may deliver to the removed device. That taints `E_max`, and every active holder of a live `E_max` key rotates again.
- A rotator cut off before its rotation leaves an invalid candidate that is never written with. The device that cut it off had seen its earlier removal, so it rotates itself.
- *Termination.* Rotations start only from user actions (finitely many) or from taint. No device becomes active again (remove beats add). Once every device op has reached every active device, new rotations and grants reach only active devices, so they create no new taint. A tainted `E_max` is then left after at most one rotation per active holder, and those rotations are clean. Grants stop once every active device holds every candidate. The property test checks this.
- *Accepted inefficiency:* a peer that receives a removal without the rotation right after it (a cut batch) rotates as well. Transports should send a peer's whole missing range in one batch.

**Locked device.** A locked device can't open op records, because they need VK. After unlock it syncs like any device: the `vk_rotate` is sealed under the genesis key, its delivery opens with DKSK, and it switches in that receive's commit. Unlock also runs maintenance, and switches if the write key differs from the header's (after a crash, or once background sync stores records while locked).

**Joiner.** The sealed export body gains key 11: the sponsor's whole ring, in the same encoding. The Welcome is unchanged. Its VK and epoch are the sponsor's write key, which opens the export, and the ring must contain them. The sponsor's commit after `add_device` runs maintenance, which grants the joiner every key, so peers can see from the log that it holds them and don't grant again.

**Exports, backups and restores.** Records keep their epochs. The ring travels in the export, so a backup (CRYPTO §7.3, which seals an export) can open every epoch. Restore re-opens every stored record with the ring from `sync_state`.

**Not affected.**
- Causal stability and compaction, which work by VV.
- The registry: key ops aren't device ops.
- The removed device: it can't open deliveries, and peers refuse its later ops through the cutoff.
- The mailbox pointer (MBID/MBT change, 3.4): the rotation will be published under both mailboxes.

**Tests (written first).**
- 3 devices; removing C rotates. A and B converge at epoch 1, and C can't open any epoch-1 record.
- A device that is locked during the rotation switches at its next unlock.
- Restarts across a rotation.
- Concurrent removals and rotations re-rotate once and end clean.
- A joiner after a rotation opens every old record.
- The Recovery Kit still works after a rotation.
- A convergence property-test variant with random rotations and removals.

## 13. Password change across devices (CRYPTO §5.3) — Accepted 2026-11-17

A master-password change on one device reaches every other active device as one op. Until now it re-wrapped only locally.

**The op.** `password_change` (0x13), an ordinary op sealed under the author's write key: `{0: [[device_id, delivery], …], 1: admin_sig}`. Recipients are strictly ascending and unique, at most 1024. There is one delivery per device active in the author's view, the author excluded, and the list may be empty. `admin_sig` is the §5 signature (the same message, kind 0x13).
- **Delivery** = `Sealed(0x11, to the recipient's DKPK, payload, ctx_aad = "keylet/v1/pw-delivery" ‖ vault_id ‖ recipient_id ‖ author_id ‖ u64(seq))`.
- **Payload** = `salt_pw'[16] ‖ u32(m_kib) ‖ u32(t) ‖ u32(p) ‖ LUK_B'[32] ‖ admin_wrap_B'` (big-endian). The author picks a fresh `salt_pw'` for each recipient and runs Argon2id on the new password with the recipient's parameters. That gives `MKey_B'`, and from it `LUK_B'` and `AWK_B'` (CRYPTO §5.1, bound to the recipient's device id). `admin_wrap_B' = Envelope(0x0A, AWK_B', ASK)`.
- *Why LUK and not a finished `wrap_pw`:* `wrap_pw` holds VK at one epoch. A recipient may sit at another epoch, and it must re-wrap at every later epoch switch without a prompt (§12 keeps LUK in memory for that). With LUK, the recipient wraps its own current VK.
  - The exposure is no worse than today. Opening a delivery needs the op's OLK and the recipient's DKSK. Anyone holding both already gets every key the recipient was ever sent, through its §12 deliveries, which also open with DKSK and an old key.
- *Why the payload states the parameters:* the recipient applies it only if they equal its own header parameters. That stops a buggy or hostile author from setting parameters the device can't run (the iPhone AutoFill limit) or weaker ones. A device never changes its parameters after it joins.

**Parameters are published.** A device record's `kdf` map (§2, CRYPTO §6.3) now carries `{0: m_kib, 1: t, 2: p}`. The genesis writes its own at creation, and a joiner puts the parameters it will join with into the record it hands its sponsor. Join fails if the sponsor's record for this DPK states other parameters. No salt is published, because every delivery brings a fresh one.
- A recipient whose record has no parameters, or whose parameters fail `KdfParams::validate`, gets no delivery. The author reports it as skipped. This affects records written before this change: development vaults only, since on-device pairing doesn't exist yet. Such a device keeps its old password until the password is changed on it.

**Who can change it.** The author must type the old password, which opens `admin_wrap` and gives ASK for the signature. A change **counts** when all three hold:
- its admin signature verifies under APK;
- its author is trusted;
- its seq is ≤ `cut_all(author)` (`Registry::accepts_strict`, the rule for key ops).

*Why both checks:*
- **A thief holding an unlocked device without the password** can't sign, so it can't set a password the owner doesn't know on every device.
- **A removed device that knows the password** holds ASK forever (§5's accepted limit). The strict cutoff voids its changes, so it can't lock the owner out of the other devices. Its remaining power is the documented removal DoS, nothing more.

A change that doesn't count is kept and forwarded, but it does nothing.

**Applying it.** At every commit (receive, unlock, edits), the vault asks the engine for the change that counts, lists this device, and has the highest key `(hlc, author, seq)`. It applies that change only if the key is above its *applied marker*. Applying means:
- open the delivery with DKSK and check the payload;
- set `salt_pw`, `admin_wrap` and `wrap_pw = wrap(LUK_B', VK, epoch)`;
- keep `LUK_B'` in memory;
- write the header and the marker in that commit's transaction.

The marker is persisted as `sync_state` key 5, `[hlc, author, seq]`; it is absent before any change. A delivery that doesn't open, or a payload that fails the checks, still moves the marker, and the device keeps its password. Authoring a change sets the author's marker to its own op. A locally authored change's HLC is above every password change held, as device ops are bumped (§5), so a change made after seeing another one always wins.
- **Concurrent changes:** the highest key wins on every device it lists, the losing author included. That author's password becomes the winner's.
- **Never undone:** a change that stops counting later keeps its effect on devices that already applied it. An example is when its author is removed with a cutoff below it. Devices that hadn't applied it don't apply it. *Why:* the old password can't be brought back (no device keeps it), and keeping both would defeat the change. The resulting split, where some devices have the new password and some the old one, can only come from this race. Changing the password again on any active device ends it.
- **Atomic with the header:** the new header and the op, or the new header and the marker, are written in one transaction. If that write fails, the header stays pending in memory and the next commit writes it, so an op is never saved without the header that matches it.

**A locked or offline device.** A locked device can't open op records, because they need VK. It applies the change the next time it is unlocked, with the old password, and has synced. From then on only the new password opens it. The app on the changing device says so, and a failed unlock suggests trying the old password.
- *Why not let a locked device take the new password early:* that needs a channel outside OLK, and a locked device can't check the registry before trusting a change. Revisit with the transports (3.3).
- An offline device keeps opening with the old password until it syncs. No design can prevent that; removing the device can.

**Removal.**
- Removed devices known to the author get no delivery.
- **A change authored before its author learned of a removal** delivers to the removed device too. That device then holds an offline guessing oracle for the new password at its own Argon2 cost. It can't open anyone else's delivery, and after the rotation it can't read new records. *Accepted;* the UI changes the password on the device that did the removal, after it has synced.
- A removal never changes passwords.

**VK rotation.**
- Deliveries carry no VK, so the epoch doesn't matter.
- The op is an ordinary op, not a key op. A recipient that lacks its key opens it once the §12 grant arrives. That can't deadlock, because the op unlocks no other record.
- An epoch switch after a change re-wraps with the new LUK.
- A rotation never changes passwords.

**Recovery Kit.**
- A change leaves RK, `recovery_wrap` and `admin_rk_wrap` alone, so the Kit keeps opening every device.
- Recovery (forgot the password) is a change too: the new password goes to every other active device, signed with the ASK that the Kit opened (CRYPTO §7.1 "§5.3 propagates it").
  - Before its first commit, recovery moves the marker past any change already held but not applied, so the recovered password wins on this device.
  - Propagation is best effort: the recovery succeeds even if the op can't be authored. With no other active device, no op is written.
- A new Kit still needs the current password.

**Local only, as before,** on a device that can't author: read-only, removed, or a vault without APK.

**Not compacted** (only item ops are). These ops are rare, about 1.3 KB per recipient.

**Tests (written first):**
- A change on A reaches B and C. Each opens with the new password, and the old one fails.
- A locked B applies it at the next unlock with the old password.
- In concurrent changes, the higher key wins on both.
- The thief case (no admin signature) has no effect.
- A removed author's change is void, and an applied change is never undone.
- The change survives a rotation either side of it.
- Recovery propagates.
- The Kit still opens a device after a change.
- A recipient with no parameters is skipped.
- A payload with the wrong parameters, or a delivery lifted into another op, has no effect.
- Restart keeps the marker.

## 14. Keylet Sync mailbox (CRYPTO §9.3, PLAN 3.4) — Accepted 2026-11-17

Keylet Sync is a drop box for devices that can't reach each other directly. It stores encrypted segments until every device they are meant for has acknowledged them, or for 90 days. It has no accounts and holds no device keys. It can't read, forge or link what it stores to a device identity.

**Split.**
- The core is **sans-IO**: it builds requests and consumes responses, and the platform runs the HTTP (URLSession on Apple). *Why:* no TLS stack or proxy code in the core, iOS background sessions keep working, and every platform already has HTTP.
- The server is its own Rust project in `server/` (AGPL-3.0, ADR 0002): axum and SQLite. It depends on no core crate, because it only ever sees opaque bytes.

**One mailbox per ring key.**
- For a key `K = (epoch, commit)`: `MBID_K` and `MBT_K` (CRYPTO §3, HKDF of K's VK at its epoch).
- Two candidates at one epoch get different mailboxes. A rotation always moves to a new one, which a removed device can't derive.
- **Reader id** `rid(K, D) = HMAC-SHA256(MBT_K, "keylet/v1/mb-reader" ‖ device_id)[0..16]`. It is a per-mailbox pseudonym, so the server can't link a device across epochs. Every member holding K can compute any member's rid, because an uploader lists its readers.

**Segment** (envelope kind 0x09):
- `plain` = CBOR `{0: v=1, 1: vault_id, 2: epoch, 3: commit, 4: writer device_id, 5: writer VV, 6: [records (bstr, OpRecord form §2)]}`.
- `signed = plain ‖ Ed25519(DSK_writer, "keylet/v1/mb-seg-sig" ‖ SHA-256(plain))`.
- `wire = Envelope(0x09, OLK_K, pad(signed, 1024), aad = "keylet/v1/mb-seg" ‖ vault_id ‖ u32(epoch))`. The floor is 1 KiB (CRYPTO §14 Q6). The rid travels outside, in the request.

**Opening a segment:**
1. AEAD, unpad, split off the signature, strict decode. The vault, epoch and commit must equal the mailbox's key. Otherwise the whole segment is dropped.
2. The records go to `receive`. Each is self-authenticating (§2), so an unknown writer's records still count.
3. The VV becomes `record_ack(writer, VV)` only if the writer is active and the signature passes `verify_strict` with its registry DPK. *Why sign:* a removed device still holds old OLKs. Without the signature it could post a forged high VV for an honest device and trigger early compaction, which loses edits.

**Server API (v1).**
- Auth: `Authorization: Bearer base64url(MBT)`. The server keeps `H(MBT)` and compares it in constant time.
- Every number is big-endian, and the framing is binary.
- `POST /v1/mb/{mbid hex}/segments`:
  - Body: `u8 n ‖ n × reader rid[16] ‖ writer rid[16] ‖ segment`. Returns `u64 id`.
  - Ids rise per mailbox and never repeat, even after the mailbox is deleted or the server is restored from a backup: an id is at least upload time × 2^20. *Why (found in review):* a recreated mailbox that restarted at 1 would hide new segments behind a reader's old `after`.
  - The first upload creates the mailbox and stores `H(MBT)`. It needs a proof of work, below; without one the server answers 403, and the client fetches a challenge and retries.
  - A GET on an unknown mailbox answers 404. Clients treat that as an empty mailbox with an empty held list.
- `GET /v1/mb/{mbid}/segments?rid={hex}&after={id}`:
  - Returns `u32 h ‖ h × u64` (ids of segments written by this rid that the server still holds), then `(u64 id ‖ u32 len ‖ bytes)…` for every segment after `after` that lists this rid.
  - The batch is capped at 16 MiB, and `Keylet-More: 1` says to fetch again.
- `POST /v1/mb/{mbid}/ack`:
  - Body: `rid[16] ‖ u64 upto`. It removes the rid from every segment at or below `upto`.
  - A segment with no readers left is deleted.
- **Expiry:**
  - Segments are deleted 90 days after upload.
  - A mailbox with no segments, idle for 90 days, is deleted with its `H(MBT)`.
- **Limits:** segment ≤ 4 MiB (clients split), ≤ 255 readers, mailbox ≤ 64 MiB, per-IP rate limits (429). `GET /health` is public.
  - A segment costs `len + 64 + 16 × readers` against the 64 MiB, until it is deleted. *Why:* otherwise 1-byte segments listing 255 readers grow the reader table without limit.
  - Rate limits key IPv6 by /64. Behind a TLS proxy, `KEYLET_TRUST_PROXY=1` takes the client address from the rightmost `X-Forwarded-For` entry. *Why:* otherwise every client behind the proxy shares one bucket.
  - An op record is at most 1 MiB (`MAX_RECORD`); authoring refuses a larger one (`ItemTooLarge`) and receive drops it. *Why (found in review):* a segment can't split one record, so a single huge note would have stopped every mailbox upload for good.
- **Proof of work** on mailbox creation:
  - `GET /v1/pow` returns a challenge, `u64 time ‖ HMAC(server secret, time)[0..16]`.
  - The client sends `Keylet-PoW: hex(challenge ‖ nonce u64)`, where `SHA-256("keylet/v1/pow" ‖ challenge ‖ mbid ‖ nonce)` has 20 leading zero bits. That is about a million hashes, well under a second.
  - The challenge is valid for 10 minutes. *Why:* mailboxes are free and anonymous, so this makes mass creation cost CPU without needing accounts.

**Client state** (`sync_state` key 6, so it is sealed with the rest and written in the same commit). Per mailbox:
- `after`, the last segment id read;
- the VV last announced there;
- the segments it wrote that are still held: id, readers, and per-device seq ranges covered.

- the SHA-256 of the normalized server URL (scheme and host lowercased, no trailing `/`), one value for the whole state, absent in states written before this rule.

Uploads in flight live only in memory. A failed upload is simply planned again.

Cursors and held segments belong to one server: a round that starts against a different (or unrecorded) server first resets every `after` to 0 and clears held segments, announced VVs and uploads in flight. The ack and `after` of a mailbox are the highest id among the segments that opened (AEAD and decode passed): a junk segment is skipped and never moves the cursor. A mailbox is read in at most 64 pages and 64 MiB per round (the next round resumes), and a page with `Keylet-More: 1` that doesn't advance past the cursor aborts the round.

**Which mailboxes to read and write.**
- A device reads the mailbox of every key in its ring.
  - *Why all of them:* an uploader picks a mailbox by its own, possibly older, view of what the reader holds, so the reader can't know which one it chose.
  - Rings are small, one key per rotation, and an empty GET is cheap.
- For each active peer P other than itself, an uploader writes to `T(P)`. That is the highest key `(epoch, commit)` in its ring that P is **confirmed** to hold, or the genesis key. Confirmed means P authored K's rotation, or `acks[P]` covers the `vk_rotate` or `vk_grant` op that gave P the key. *Why not plain Holders (found while building):* a rotation lists its recipients as holders before they have the key, so the rotation itself would go into a mailbox they can't open yet. So a peer still at the old epoch gets the key ops it needs in the old mailbox, together with the records sealed at the new epoch, and they resolve in one batch (§12). This replaces CRYPTO §9.3's "pointer op".

**Sync round** (`Engine` plans, the vault commits, the platform sends):
1. GET every mailbox, following `Keylet-More`. The server's held list refreshes our held segments.
2. Open every segment. Feed all their records to one `receive`, so key ops and records resolve together, and record the acks.
3. Commit.
4. POST an ack per mailbox, up to the last id read. Advance `after` only once the ack succeeds, so a lost ack means a duplicate download, never a lost segment.
5. **Plan the uploads.** For each peer P:
   - `Needs(P)` is every log record of another device with seq above P's known VV (`acks[P]`), minus what our held segments listing P already cover.
   - It is empty while P's VV is unknown. *Why:* until P has spoken we don't know what it lacks; a joiner's export already holds everything. A sponsor sets `acks[joiner]` to the export VV.
6. For each mailbox M, the readers are `{P : T(P) = M}` whose `Needs` isn't empty, plus all of `{P : T(P) = M}` when our VV differs from the one last announced in M, or when we haven't announced there yet. Every reader announces once at first contact, so a fresh device makes itself known. The records are the union of their needs, split into segments of ≤ 4 MiB. No readers means no upload.
7. POST them, then record each id as a held segment, which is persisted at the next commit.

*Termination:* a device that only received an ack announces nothing new, since its VV didn't change. Segments are deleted once their readers ack. So two devices settle at 0 bytes on the server after one round each way.
- *Accepted cost:* a sender can't tell a segment its reader acked from one the server dropped, so it plans the records again until the reader's VV arrives. If it syncs twice before the reader replies, the reader gets duplicates, which dedup.

**Home network first** (30 s, PLAN §5): it arrives with the transports (3.3). The planner will then skip records a peer acknowledged directly within the grace period. Until then every round may upload.

**Push** (APNs/FCM content-free pings): later; it needs the team ID.

**Threats.**
- **The server:**
  - It sees per-mailbox pseudonyms, sizes, timing and IPs.
  - It can drop, delay or replay segments. A replay is harmless (records dedup, acks only grow). A dropped segment shows up as a VV gap: the peer's announced VV stays behind, our held list no longer has the segment, and the records are planned again.
  - It can't read, forge or reorder records, and it can't fake an ack.
- **A removed device holding an old key:**
  - It can read old mailboxes. Records there that are sealed at newer epochs stay closed to it; it learns what §12 already accepts.
  - It can post junk or ack as anyone there. That is a DoS that a re-upload heals; members are trusted otherwise.
  - It can't post a VV that counts, and it can't reach the new mailbox.
- **Anyone without VK:** can't derive an MBID or token.

**Tests (written first).**
- Two vaults never online together converge through an in-process server. The server holds 0 bytes once both have acked.
- A rotation reaches a device that is still reading the old mailbox.
- A dropped segment is re-sent.
- A forged VV in a segment from a removed device is ignored.
- Codec and limit tests.
- PoW accept and reject.
- Expiry.
- **Interop** (`tools/mailbox-interop`): real engines against the real server in-process. Convergence to 0 bytes, a settled pair stays quiet, rotation, and a mailbox recreated after expiry.
