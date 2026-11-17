# ADR 0003 — Sync engine, device keys and pairing core (Phase 3 design pass)

- **Status:** Accepted (design pass, 2026-11-17). Refines CRYPTO.md §3, §6 and §8; CRYPTO.md points here.
- **Scope now:** `tuck-crypto` device keys, `tuck-cbor`, `tuck-sync` (PLAN 3.1) and the `tuck-pair` core (CPace + the §8.4 state machine). **Waits for the owner's iPhone / team ID:** BLE, iroh, on-device pairing, keychain storage of device keys (spikes 0.5a–d). **Built since:** the vault wiring and persistence (§8, §10). **Built since:** the export/Welcome wire form (§11). **Next:** VK rotation (§12, Accepted 2026-11-17), then the mailbox (§9.3).

## 1. Device keys

- `tuck_crypto::device::DeviceKeys` holds three 32-byte secrets: the Ed25519 seed of **DSK**, the X-Wing seed of **DKSK** (draft-11 `sk`, as `XWingKeyPair::from_seed`) and the Ed25519 seed of **NSK**. Public halves: `DPK` (32), `DKPK` (1216), `NPK` (32). Generated with `getrandom`, zeroized on drop, `Debug` redacted.
- **Per (device, vault).** A device that joins two vaults has two unrelated identities, so vaults can't be linked by key.
- **Where they live.** The Rust core never persists them. It exports one 96-byte secret blob (`DSK ‖ DKSK ‖ NSK` seeds) that the platform stores as a single item, "available after first unlock, this device only" (CRYPTO §5.4):
  - Apple: keychain generic password, service `app.tuck.device-keys`, account = hex(`vault_id`), `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable, in the data-protection keychain of the app's access group. **Until the team ID exists (changed 2026-11-17):** TuckKit uses `FileDeviceKeyStore`, a `0600` file `.tuck-device-<hex vault_id>.keys` next to the vault. It is a development stopgap: the legacy login keychain prompts after every ad-hoc-signed rebuild and in `swift test`. It loses "this device only": a copy or backup of the folder carries the identity, so a restored copy can reuse seqs (equivocation). Replace it with the keychain store before any build leaves the owner's Mac.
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
| 0x14 | vk_rotate | `{0: epoch', 1: commit, 2: [[device_id, delivery], …]}` (§12) |
| 0x16 | vk_grant | `{0: device_id, 1: [[epoch, commit], …], 2: delivery}` (§12) |

0x02 item_trash / 0x03 item_restore are **not used**: trash and restore are `item_put` writes of the `trashed` field. Unknown or reserved kinds (0x13 password_change, 0x15 recovery_rotate, 0x20 settings_put) are verified, kept and forwarded, but change no state yet.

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
- **Open problem (High, found 2026-11-17 while building §12; must be decided before release).** Replay order is author-chosen HLC, and a remove is checked only against cutoffs earlier in that order. So a device *already removed*, which still holds its DSK and an old VK, can author a `device_remove` of its remover with an HLC just above its own last op: below the remover's HLC, and allowed because the remover absorbed E's ops. That remove sorts first and wins. The removed device is active again, the owner's device is cut off at a cutoff the attacker picks, and that device's later ops (its rotation included) are retracted. No order rule based on HLC fixes this, because "concurrent" is always claimable. Options to weigh:
  - (1) Removals must also carry a signature by a key derived from the master password. A thief with an unlocked app holds VK and LUK, not MKey. This adds a password-key op and an offline-guessing target equal to `wrap_pw`.
  - (2) Concurrent mutual removals remove both devices, and a removal's cutoff never retracts its target's device ops. This trades the takeover for a denial of service of one device.
  - (3) A seniority tiebreak. A stolen senior device then wins.
  - The same root causes a correctness bug (Medium). Compaction judges causal stability on a partial registry, so a later, earlier-ordered removal can flip which devices count as active. Active devices then diverge after compacting. The rotation proptest gossips before it compacts for this reason.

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

## 8. Migration of Milestone A vaults (built 2026-11-17)

Milestone A vaults are development-only, but the migration is cheap. The store migrates the schema to v3 on open (structure only, no keys needed). The data migrates at the first unlock (or recover) after that, which is when the caller's device keys and VK are both at hand. A v3 header with `genesis_id` unset means "data not migrated yet". In one transaction:
1. This device becomes the genesis with the caller's device keys and its existing `device_id`: `device_add(self)` at seq 1. `genesis_id`/`genesis_dpk` go into the header.
2. Each flat Login becomes one `item_put` with all its fields, in item-id order, at the migration clock: 0 type = 0; 16–21 keep their ids (an absent totp is not written); 22 favorite → 1, 25 trashed → 2 (only when set), 23 created → 3, 24 modified → 4; unknown keys ≥ 26 keep their id. Unknown keys 1–15 were reserved and never written by a released client; they are dropped. Display times survive in fields 3/4.
3. The device is alone, so every op is stable at once and compaction folds them into the base. Every item row is rewritten in the §4 array form under a fresh IK. Only the `device_add` record stays in `ops`.

If anything fails, the transaction rolls back and the vault stays as it was; the next unlock tries again.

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

## 10. Persistence and vault wiring (store schema v3, built 2026-11-17)

**Device keys are passed in.** `Vault::create`, `LockedVault::unlock` and `recover` take a `DeviceKeys`; the FFI takes the 96-byte blob and offers `generate_device_keys()` and `vault_id()` (readable while locked, so the platform can find the keys first). If the keys' DPK differs from the registry's DPK for this `device_id` (keys lost, file restored elsewhere), the vault opens **read-only**: items show, every edit fails with `ReadOnly`. *Why not fail the unlock:* the user can still read and copy their passwords. Re-pairing, or a "re-genesis" for a vault with no other active device, comes later with VK rotation. The platform picks the vault id (`new_vault_id()`) and stores the keys before `create`, so a crash never leaves a vault whose keys weren't saved; create and join write the header and the first save in one transaction, so `genesis` unset only ever means a Milestone A vault. Neither touches an existing non-empty file (`AlreadyExists`); an empty file may be reused.

**Tables (v3):**
- `meta` gains `genesis_id`, `genesis_dpk` (plaintext; DPK is public) and `sync_state` (envelope).
- `items`: **the base**, one row per item (tombstones and partial items included), §4 array form under a fresh per-device IK on every write, `hlc` column unused (0). *Why the base is per row and not one Envelope 0x04 blob:* compaction then rewrites only the items it touched. Envelope 0x04 is the wire form of an export (§11), built on demand from these rows.
- `ops(id, device_id, seq, pending, record)`: `pending = 0` rows are verified log records, unique on `(device_id, seq)` (the first one wins, as in §6); `pending = 1` rows wait for a gap or an unknown device and may repeat a `(device_id, seq)`. Records that fail AEAD or the signature are never stored. "Invalid" is not a stored status: a verified record that doesn't decode or that a removal made ineffective stays in the log, and its effect is recomputed from the registry at load.
- `sync_state` = Envelope 0x04 under OLK, `snapshot_id = 0¹⁶` (reserved: no export may use it), padded to the 256 B floor, holding CBOR `{0: VV, 1: clock last HLC, 2: {device_id: acked VV}, 3: {device_id: flags (bit 0 equivocation, bit 1 clock drift)}, 4: key ring (§12)}`. Encrypted, not plaintext columns, so tampering at rest (raising an ack to force early compaction, or the VV to stop fetching) fails the unlock instead of silently losing edits.
- The clock is persisted, not recomputed: recomputing from stored HLCs would either let a poisoned remote HLC raise it or, after a backwards clock jump, let new writes lose to our own older ones.

**Load:** decrypt the base rows, the ops and `sync_state`, then `Engine::restore`: VV, clock, acks and flags as stored; every stored record is re-opened and its signature re-verified (as a bootstrap, like `join`). Any stored log record that fails, or doesn't end up back in the log, makes the unlock fail as corrupt. Items = base ⊔ valid log ops. *Known limit:* someone who can write the database can delete uncompacted records (a gap left by compaction looks the same). That is the same class as deleting the file, which no local format prevents.

**Write:** each vault edit is one local op, then `compact()` (alone in the vault, everything is stable at once), then the engine's `delta()` (log records added and removed since the last save, the pending set if it changed, base items changed, the sync state) is written in one transaction, and only after the commit `mark_persisted`. A failed write leaves the delta unsaved; the next successful one carries it.

**Edits are field diffs.** The vault maps registers to a `Login` view (a wrong-typed value shows as empty and is never rewritten unless the user changes that field). An edit writes only the fields whose view value changed, plus field 4 (modified) when anything did; an edit that changes nothing writes no op. Unknown fields are never cleared by this client: `Login.extra` holds their winners for display, and only changed entries are written. Trash and restore write field 2; Delete forever is an `item_purge`.

## 11. Export (snapshot wire form) and the Welcome (CRYPTO §6.5, §8.5–8.6 refined, 2026-11-17)

**Sealed export** (`Engine::seal_export`): what a sponsor hands a joiner; later also the snapshot inside a backup (§7.3).
- `body` = CBOR `{0: v=1, 1: vault_id, 2: epoch, 3: author device_id, 4: snapshot_id (random, never 0¹⁶), 5: created_hlc, 6: genesis_id, 7: genesis_dpk, 8: base VV, 9: [base items, §4 array form, ascending item_id], 10: [records (bstr): log in (device, seq) order, then pending], 11: key ring (§12)}`.
- `signed = body ‖ Ed25519(DSK_author, "tuck/v1/snap-sig" ‖ SHA-256(body))`.
- `wire = author_device_id[16] ‖ snapshot_id[16] ‖ Envelope(0x04, OLK_epoch, pad(signed, 256), aad = "tuck/v1/snap" ‖ vault_id ‖ author_device_id ‖ snapshot_id)`.
- **Open** (`Engine::join_sealed`): the outer ids → AEAD → unpad → split off the last 64 bytes → strict decode (canonical; `v`, vault, epoch, author and snapshot id must equal the outer values, the genesis must equal the anchor the caller got from the Welcome) → join as today → the author must be active in the joined registry and the signature must pass `verify_strict` with its DPK. Any failure discards the engine.
- *Why sign:* OLK is shared by every member, so the envelope only proves "some member made this". After compaction the base items are no longer individually signed; the signature binds them to the author.

**Welcome** (sponsor → joiner, frame 1 of the pairing channel, §9): CBOR `{0: v=1, 1: vault_id, 2: epoch, 3: VK, 4: genesis_id, 5: genesis_dpk, 6: RPK (absent if the vault has none), 7: pw_verify {0: salt_pw_S, 1: m_kib, 2: t, 3: p, 4: tag}, 8: export {0: snapshot_id, 1: length, 2: SHA-256(wire)}}`. Integer keys ≥ 9 are reserved (sync mode, server URL, sponsor addresses: 3.3/3.4) and ignored; any other unknown top-level key is rejected. Two caps are checked at decode, because the joiner acts on them before it trusts anything: Argon2 memory ≤ the Desktop class (256 MiB), since the joiner runs Argon2 with the sponsor's parameters before it knows the password is right, and export length ≤ 256 MiB (`MAX_EXPORT_LEN`), so a transport can size the download from `len`.
- `tag = HMAC-SHA256(HKDF-SHA256(ikm = MKey_S, salt = ∅, info = "tuck/v1/pw-verify", 32), vault_id)`.
- It replaces CRYPTO §8.5's `device_list`: the device ops travel in the export and are checked against the genesis anchor in the Welcome. The export is pinned by length and hash, so the bulk transfer can use any transport. About 1.5 KB with an RPK, so it fits BLE.
- It carries VK: zeroized on drop, `Debug` redacted.

**Sponsor** (`UnlockedVault::sponsor(password, joiner_record)`, after both users confirmed the emoji):
1. Re-check the master password (Argon2 with this device's parameters). *Why:* a thief holding an unlocked device must not be able to add their own device; the same MKey gives the `tag`.
2. `add_device(joiner)` and commit, so the add survives a crash before the Welcome goes out.
3. Seal the export; build the Welcome. VK leaves the device only inside the Welcome.

**Joiner:**
1. `Welcome::check_password(pw)`: Argon2 with the sponsor's parameters (they must pass `KdfParams::validate`, ceiling included), so a typo shows before the bulk transfer.
2. `Vault::join(path, &welcome, pw, class, keys, export_wire)`: length and SHA-256 must match the Welcome; `join_sealed`; the device id is the one the sponsor added for this device's DPK; a fresh `salt_pw` and this device's class parameters give `wrap_pw`; `recovery_wrap` is sealed to RPK and bound to this device (§7.1); one transaction creates the store with the genesis in its header and writes the whole delta (as `create`). Nothing is left on disk on failure, and an existing non-empty file is never touched.

**Vault sync hooks** (for the transports, 3.3): `version_vector()`, `records_missing_from(peer_vv)`, `receive(records)` (commits and refreshes the view), `record_ack(device, vv)` (commits).

## 12. VK rotation (CRYPTO §6.6) — Accepted 2026-11-17, refined while building

Refinements made while building it: key ops are sealed under the genesis key, deliveries open from records still waiting for a gap, the genesis key's holders are every known device, a new epoch is one above the highest valid one, and epochs must stay dense.

**When.** In the same user action as a `device_remove`/`device_lost` authored by this device, and on demand. Both re-check the master password, as `sponsor` does: a thief holding an unlocked device must not be able to lock the owner's other devices out. The vault authors the remove and the rotation and commits them in one transaction. A device can't remove itself.

**Keys are named by `KeyId = (epoch, commit)`**, `commit = HMAC-SHA256(key = VK, "tuck/v1/vk-commit" ‖ vault_id ‖ u32(epoch))`. The creation epoch (0 for every vault Tuck makes) has exactly one key, the *genesis key*. Every member holds it, because rings are never pruned and every export carries the ring. Rotations always go above the creation epoch. Concurrent rotations can give a later epoch several keys (*candidates*).

**Ops.** Both are *key ops*: verified, kept and forwarded like any op, **never compacted** (like device ops), not part of the registry replay. Both are **sealed under the genesis key** (op epoch = the creation epoch); a key op sealed under any other key is kept but has no effect. *Why (found while building):* a key op sealed under a newer key deadlocks a device that lacks that key, for example a device added concurrently with a rotation, whose grant would be sealed under the very key it needs. A removed device that still sees these records learns only epochs, commits and recipient ids, the same as the old-key sealing exposed; the keys travel inside deliveries.
- `vk_rotate` (0x14): `{0: epoch', 1: commit, 2: [[device_id, delivery], …]}`. `epoch'` = 1 + the highest epoch with a valid candidate in the author's log, so a removal's rotation wins even when the remover was behind. One delivery per device active in the author's view, the author excluded, ascending `device_id` (may be empty).
- `vk_grant` (0x16, new; 0x15 stays `recovery_rotate`): `{0: device_id, 1: [[epoch, commit], …], 2: delivery}`. Gives keys that already exist to one device; the list is strictly ascending and not empty.
- **Delivery** = `Sealed(0x10, to the recipient's DKPK, n × (u32(epoch) ‖ VK), ctx_aad = "tuck/v1/vk-delivery" ‖ vault_id ‖ recipient_id ‖ author_id ‖ u64(seq))`. Entries come in the order the op lists them (one for a rotation). If any entry doesn't match its listed commit, or claims a key at or below the creation epoch other than the genesis key, the whole delivery is ignored. Binding `(author, seq)` stops a delivery being lifted into another op. Opening needs only DKSK.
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
- *Candidates*: the genesis key, plus `(epoch', commit)` of every verified `vk_rotate` sealed at the creation epoch. Two ops naming the same KeyId are one candidate: holders merge, and it is valid if either op is. *Valid*: the genesis key always. A rotation is valid when the final registry accepts its author at that seq (like item ops), `epoch'` is above the creation epoch, and, above creation + 1, the log holds a valid candidate at `epoch' − 1`. Epochs stay dense, so no member can jump the epoch toward `u32::MAX`.
- *Holders(K)*: for the genesis key, every device the registry knows (every member holds it, so it is never granted); for a rotation, its author and recipients; plus every recipient of a verified `vk_grant` listing K. Counted only from ops the registry accepts at that seq, so a removed device can neither fake a taint by copying a live commit nor stop grants by listing recipients.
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
