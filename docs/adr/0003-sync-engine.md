# ADR 0003 — Sync engine, device keys and pairing core (Phase 3 design pass)

- **Status:** Accepted (design pass, 2026-11-17). Refines CRYPTO.md §3, §6 and §8; CRYPTO.md points here.
- **Scope now:** `tuck-crypto` device keys, `tuck-cbor`, `tuck-sync` (PLAN 3.1) and the `tuck-pair` core (CPace + the §8.4 state machine). **Waits for the owner's iPhone / team ID:** BLE, iroh, on-device pairing, keychain storage of device keys (spikes 0.5a–d). **Next after this:** wiring `tuck-sync` into `tuck-vault`/`tuck-store` (the migration below), then VK rotation (§6.6) and the mailbox (§9.3).

## 1. Device keys

- `tuck_crypto::device::DeviceKeys` holds three 32-byte secrets: the Ed25519 seed of **DSK**, the X-Wing seed of **DKSK** (draft-11 `sk`, as `XWingKeyPair::from_seed`) and the Ed25519 seed of **NSK**. Public halves: `DPK` (32), `DKPK` (1216), `NPK` (32). Generated with `getrandom`, zeroized on drop, `Debug` redacted.
- **Per (device, vault).** A device that joins two vaults has two unrelated identities, so vaults can't be linked by key.
- **Where they live.** The Rust core never persists them. It exports one 96-byte secret blob (`DSK ‖ DKSK ‖ NSK` seeds) that the platform stores as a single item, "available after first unlock, this device only" (CRYPTO §5.4):
  - Apple: keychain generic password, service `app.tuck.device-keys`, account = hex(`vault_id`), `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable. Until the team ID exists, dev builds use the legacy login keychain; with it, the data-protection keychain in the app's access group.
  - Android: Keystore AES key wrapping the blob in app-private storage. Windows: DPAPI (+TPM). Linux: Secret Service.
- Signatures: Ed25519 (`ed25519-dalek =3.0.0`, which shares `curve25519-dalek 5` and `sha2 0.11` with the existing tree), verification with `verify_strict` only.

## 2. Op-log (CRYPTO §6.4, refined)

**Op** (deterministic CBOR map): `{0: v=1, 1: vault_id, 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind, 7: body bstr}`.
`SignedOp = Op_bytes ‖ Ed25519(DSK, "tuck/v1/op-sig" ‖ SHA-256(Op_bytes))`.

**OpRecord** (stored and sent): `device_id[16] ‖ u64(seq) ‖ Envelope(0x03, OLK_epoch, pad(SignedOp, 256), ctx_aad = "tuck/v1/op" ‖ vault_id ‖ device_id ‖ u64(seq))`.
- *Why device_id/seq sit outside:* the receiver needs them to rebuild the AAD before it can decrypt. They are visible only to vault members: on a direct link they travel inside authenticated QUIC; on Tuck Sync, records are batched into a mailbox segment encrypted again under OLK with no device identity in its AAD (envelope kind 0x09, specified with the mailbox in 3.4). So CRYPTO rule 4 holds: the server can't link updates to devices.
- **Order of checks:** AEAD (outer AAD) → unpad → split off the signature → `verify_strict` with the author's DPK when the record reaches the head of its device's sequence → strict-decode the Op. A record that fails AEAD or the signature is dropped and never counted. A **signed** record whose Op doesn't decode counts as received but has no effect. That covers a bad header, an unknown `v`, a header that disagrees with the outer `device_id`/`seq`/`epoch`, and a malformed body. So a buggy or newer peer can't stall a device's sequence.
- Padding (Padmé, 256 B floor) matches §5.5 for rows at rest.

**Bodies** (CBOR maps):

| kind | name | body |
|---|---|---|
| 0x01 | item_put | `{0: item_id, 1: {field_id: value}}` — field writes; `null` clears a field |
| 0x04 | item_purge | `{0: item_id}` |
| 0x10 | device_add | `{0: device_id, 1: DPK, 2: DKPK, 3: NPK, 4: kdf (opaque map), 5: meta (bstr, Envelope 0x06)}` |
| 0x11 / 0x12 | device_remove / device_lost | `{0: device_id, 1: cutoff_seq}` |

0x02 item_trash / 0x03 item_restore are **not used**: trash and restore are `item_put` writes of the `trashed` field. Unknown or reserved kinds (0x13 password_change, 0x14 vk_rotate, 0x15, 0x20) are verified, kept and forwarded, but change no state yet.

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
| 22 … 2^32−1 | future well-known fields | yes |
| ≥ 2^32 | custom fields: random 64-bit id chosen at creation, so concurrent additions never collide | yes |

**At-rest/snapshot encoding of an item:** CBOR array `[2, item_id, purged, {field_id: [[hlc, device_id, value], …]}]`, winner first, then history newest first. The Milestone A flat payload is a CBOR **map**, so the two never get confused.

## 5. Devices, validity and removal

- **Trust anchor:** the genesis device `G` and its DPK, kept in the vault header (and sent in the pairing Welcome). `G`'s seq 1 is `device_add(G)`.
- **Registry** = replay of every device op in the canonical order `(hlc, device_id, seq)`. An op is valid at its turn if its author is known by then and its seq ≤ the author's cutoff so far. `device_add(X)` makes X known (the first valid add of X fixes its DPK). `device_remove/lost(X, c)` sets `cutoff(X) = max(cutoff(X), c)`. **Remove beats add:** an add of X after a valid remove of X is ignored.
- **Device-op HLCs:** a locally authored device op gets `hlc = max(tick(now), highest device-op HLC held + 1)`, so it always sorts after every device op its author has seen, including the add that admitted it, even when the author's clock is capped (§3). Only device ops get this bump. The clock itself isn't raised.
- `cutoff_seq` = the remover's version-vector entry for X: "I accept X's ops up to here". The engine creates a remove only for a device that is active in its own view. Concurrent removes take the **max**, so ops some remover had already accepted are kept.
- **Item op validity:** the author is known in the final registry, the signature verifies, and seq ≤ the final cutoff.
- **Retraction:** when a newly arrived device op changes the registry, the engine rebuilds item state = base ⊔ every valid op still in the log. Rare: only removals do this.
- **Known edge (Low, accepted):** device ops are checked against the cutoff so far in that order, item ops against the final cutoff. With two concurrent removes `c1 < s ≤ c2`, X's item op `s` stays but X's device op `s` can be dropped. It is still deterministic.
- **Removal does not cascade:** devices that X added stay until removed themselves. On removal, the UI lists the devices X added so the user can remove them too.
- **Trust limit (documented, not defended):** members are trusted. Two conflicting `device_add(X)` ops (only a malicious member could make them) can leave replicas counting X's ops differently. That is the same caveat as equivocation. A thief holding an unlocked device can do anything a member can before it is removed, including backdating HLCs to win the order of device ops. The defence is the visible device list, removal and VK rotation (§6.6, built in 3.2).

## 6. Version vectors, receipt and compaction

- `VV = {device_id → highest contiguous seq received and signature-verified}`. Ops ahead of a gap, or from a device not yet known, wait in **pending** and are **not** counted in the VV, so peers keep resending them until they are verified. A signature failure drops the record (and it's never counted).
- Every device stores and forwards every record it holds (gossip). Sync between two engines: exchange VVs → each sends the records the other lacks → each acknowledges with its new VV.
- Same `(device_id, seq)` with different bytes = equivocation: keep the first, flag the device. Backups never restore a `device_id` or seq; a restored device re-pairs as a new device.
- **Causal stability:** an op `(D, s)` is stable when, for every active device E, the latest VV that E acknowledged has `VV_E[D] ≥ s`, and we hold E's own ops up to `VV_E[E]`. Any remove made after such an ack has a cutoff ≥ s, so a stable op can never be retracted.
- **Compaction** folds stable item ops into the base snapshot and drops their records. Device ops are never compacted (they are few, and the registry replay needs all of them). A joining device bootstraps from its sponsor's export: base + device ops + unstable records.
- A removed device is outside causal stability, so after compaction it may stop converging. That is intended: peers refuse it and VK rotation cuts it off (§6.6).

## 7. Done-check for PLAN 3.1 (property tests)

3 devices (G adds B and C). Random edits, creates, trash/restore, purges, random partial/reordered/duplicated deliveries, partitions, clock skew (including one device 2 days ahead) and compactions; then heal and sync until quiet. Assert:
1. **Convergence:** every device has byte-identical item state and the same VV.
2. **Reference model:** the state equals a naïve fold of all valid ops (independent implementation).
3. **No data loss:** every item created and never purged exists everywhere; every write to it is the winner or in history, unless 32 newer writes to that field exist.
4. **Order independence:** the same op set applied in two random orders gives the same state.
5. A variant with a random `device_remove` of C: still converges, and C's ops past the cutoff are absent everywhere.

## 8. Migration of Milestone A vaults (built in the next step)

Milestone A vaults are development-only, but the migration is cheap. At the first unlock after the upgrade (store schema v3):
1. Create device keys (§1) and make this device the genesis: `device_add(self)` at seq 1.
2. Map each flat Login to one `item_put` with all its fields: 16–21 keep their ids; 22 favorite → 1, 25 trashed → 2, 23 created → 3, 24 modified → 4; unknown keys ≥ 26 keep their id. Display times survive in fields 3/4; HLCs start from the migration clock.
3. Rewrite each item row as the §4 array form. New tables: `ops` (records, plus pending/invalid status), the base snapshot (Envelope 0x04), acks; new header columns: genesis id and DPK.

## 9. Pairing core (CRYPTO §8, refined)

- **CPace:** CPACE-RISTR255-SHA512 per draft-irtf-cfrg-cpace-21, initiator-responder mode, implemented in `tuck-pair` on `curve25519-dalek` (ristretto255) + `sha2`; it must reproduce the draft's ristretto255 test vectors, including the invalid-point cases. `PRS`, `sid`, `ADa = ADb = empty` as §8.4. `CI = lv_cat("tuck/v1/pair/scanner", "tuck/v1/pair/displayer")` with the draft's `lv_cat`. Scalars: 64 random bytes reduced mod ℓ, zero rejected.
- **Messages:** `msg1 = 0x01 ‖ sid[16] ‖ Ya[32]` (A→B) · `msg2 = 0x02 ‖ Yb[32] ‖ tagB[32]` · `msg3 = 0x03 ‖ tagA[32]`.
  - `K = HKDF(ISK, salt = sid, info = "tuck/v1/pair/k", 32)`; `T = SHA-256("tuck/v1/pair/T" ‖ msg1 ‖ 0x02 ‖ Yb)`.
  - `tagX = HMAC-SHA256(HKDF(K, ∅, "tuck/v1/pair/cX", 32), T)` for X ∈ {A, B}, compared in constant time. B confirms first; A verifies tagB before sending tagA.
  - Channel: `k_ab`/`k_ba = HKDF(K, ∅, "tuck/v1/pair/ab"|"ba", 32)`, XChaCha20-Poly1305, nonce = 16 zero bytes ‖ u64 counter (strictly sequential per direction), `aad = "tuck/v1/pair" ‖ T`.
  - Channel frames are raw `ct ‖ tag`, with no type byte. Each direction counts from 0: Hello is frame 0, the Welcome is frame 1.
  - Hello (both ways, A first, after A's msg3): `fields_cbor ‖ sig[64]`, where `sig = Ed25519(DSK, "tuck/v1/pair/hello" ‖ T ‖ SHA-256(fields_cbor))`.
    - Fields: `{0: device_id, 1: DPK, 2: DKPK (1216), 3: NPK, 4: platform (tstr ≤ 64 B), 5: role (0 joiner, 1 sponsor)}`.
    - Each side aborts unless the peer's role is the opposite of its own.
  - `T_final = SHA-256(T ‖ SHA-256(helloA) ‖ SHA-256(helloB))` over the full Hello bytes, signature included; SAS = 4 × 6 bits of `HKDF(K ‖ T_final, ∅, "tuck/v1/pair/sas", 3)` over the 64-emoji table of the Matrix SAS spec (chosen for cross-platform legibility).
  - **Both users confirm the emoji.** "They match" on the sponsor sends the Welcome (§8.5, opaque to the state machine). On the joiner, a Welcome that arrived first is held, and the joiner reaches `Paired` only after its own "They match". "They don't match" on either side wipes everything and aborts. *Why both:* the sponsor's check stops a stranger joining the vault; the joiner's check stops someone who saw the code pulling the new device into *their* vault.
- **One guess per code:** any failure (bad tag, AEAD failure, out-of-order message, bad Hello signature) aborts, and the code is burned. The caller must show a new one.
- **LAN fallback name (§8.7, changed):** the mDNS instance name is `HKDF(first word, ∅, "tuck/v1/pair/lan", 8)` (hex), not a hash of the whole code. A hash of the whole 6-word code would let a LAN observer guess it offline; the first word leaks ≤ 10.3 bits, and the other five (≈ 51.7 bits) stay behind CPace's one online guess.
