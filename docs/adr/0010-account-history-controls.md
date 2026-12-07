# ADR 0010 — Account history controls: "Stop saving account history" (round 8 #34, part)

Status: **Accepted** by the owner 2026-12-05 (recommendation B, then C/D; open questions answered as proposed in §6). B is built. **C/D: approved to build with the required changes** of the Opus security review of 2026-12-07 (end of this file); the changes are written into §3–§5 below, and owner question R1 decides D's exact wording before D's UI ships. Builds on ADR 0003 §4 (field registers, history), §5 (admin-signed ops) and §6 (compaction); the History view is #35.

## 1. What we are deciding
Settings gets a switch, "Stop saving account history". People mean two different things by it:
1. **Stop recording** old usernames, passwords, notes and addresses from now on.
2. **Remove what is already kept**, from every device.

History is not a separate log. It is part of the CRDT state (ADR 0003 §4): a field register keeps its winner plus the 32 newest replaced writes, merge is `top_k(A ∪ B)`, and the same writes also sit in op-log records and snapshots until compaction folds them (§6) and in Keylet Sync mailbox segments until the server drops them. So "stop" and "remove" are sync features, not UI features.

## 2. Facts that shape the options
- **The winner never depends on the cap.** `top_1` of any union is the same on every device, so the current value of every field converges whatever retention each device uses. "No data loss" for current data is untouched. What a cap changes is only how many *replaced* values survive.
- **Retention differs per device in a mixed fleet, and that is not a divergence of data you can see.** A device with cap 1 that merges with a device with cap 33 truncates its own copy and keeps going; the other device still holds the history and keeps sending it. Every merge on the cap-1 device re-truncates. Nothing oscillates, but the history cannot be removed from the device that was not told.
- **Unknown op kinds are verified, kept and forwarded with no state effect** (`OpKind::Other`; compaction never drops them). A device that has not upgraded therefore cannot apply a new setting or purge, and also does not break on seeing one. It keeps recording and keeps sending history.
- A device that is offline or lost can bring old writes back at any time. A purge that is only an event ("delete what you have now") is undone by the next sync from such a device.
- Whoever holds an unlocked device can already read every history value. A *thief* could also use a purge to destroy the owner's only copy of an old password (change the password, then purge). That is a data-loss path, so a purge must not be free.

## 3. Options
**A. Local display only.** A switch that hides the History view on this device. Core and sync unchanged.
- Convergence: none affected. Old devices: no effect.
- It does not stop saving anything, so calling it "Stop saving" would be false. Fine as "Hide history in this app", never as the answer to #34.

**B. Vault-wide synced setting, `history = on | off`.** One hidden settings item (a reserved item type that old clients already ignore, since an item shows only when its type is a known one) with a last-writer-wins register. When `off`, every upgraded device writes registers with cap 1 for all fields from then on and truncates existing registers on the next commit. Any active device may change it (it only reduces what is kept; no master password).
- Convergence: the setting is one register, so it converges; the winner of every field is unaffected (§2). Histories may differ between devices during rollout, which is allowed.
- Not upgraded: keep recording and keep sending history. After they upgrade they truncate on their own. Until then the UI must say so.
- Does not remove existing history, and cannot recall copies in logs, backups and mailbox segments.

**C. Purge operation.** A new op, `history_purge` (kind 0x17, still free in `op.rs`; 0x18 is ADR 0008's `device_wipe`), signed by the admin key like `device_remove`, so it needs the master password. Its effect is a **monotone floor** derived from the purge ops held: for each register the floor is the max over the purges that cover it. Merge stays commutative, associative and idempotent, and a late write from an offline device cannot bring a purged value back. *(Amended by the C/D review, 2026-12-07; the rules below replace "drop every non-winner with `hlc ≤ floor`".)*
- **Body** (exact maps): all `{0: 0, 1: floor_hlc, 2: admin_sig}`; items `{0: 1, 1: floor_hlc, 2: admin_sig, 3: [item_id, …]}` (1 to 1 024 ids, sorted, unique); one field (D) `{0: 2, 1: [hlc, device_id], 2: admin_sig, 3: [item_id, field_id]}`. `admin_sig` is the ADR 0003 §5 admin signature over the body without key 2, with `kind = 0x17` bound. A body that does not decode, or whose floor is above the op's own `hlc`, has no effect. The app sets `floor_hlc` to the purge op's own `hlc`.
- **What C drops** ("everything already replaced at the floor"): in a register, among the writes that B's `keeps(w)` allows, let `m` be the greatest write id with `hlc ≤ floor`. Every non-winner write below `m` is dropped. `m` itself stays, so the value that was current when the purge was made stays as history once it is later replaced. *Why not "drop every non-winner ≤ floor":* that also drops the value that was current at the purge as soon as it is edited, for example the old password after a site's password change fails. *Why `m` counts only writes that `keeps` allows:* those writes are never dropped by B, so every device can compute the same `m` whatever it dropped earlier.
- **Scope:** history fields (id ≥ 16) of items other than the settings item. The settings item is never purged, because its register is B's toggle timeline, and dropping toggles would let off-window writes still in the log come back as history. Fields below 16 keep only their winner anyway.
- **Who counts:** a purge counts if its admin signature verifies under APK, and its author is known and its seq ≤ `cut(author)`. That is the item-op rule of ADR 0003 §5, so the §6 stability argument applies: a late remove can't void a stable purge. It is re-checked on every registry change, like item ops.
- **Where it applies:** the item view is `normalize(base ⊔ log)` under the floors of every purge that counts. The base, the rows at rest and the export only take floors from **causally stable** purges. When a purge becomes stable, every base register in its scope is normalized and rewritten. Normalizing means a full pass over every register in scope, not only the registers an op touches. The purge op is never compacted, like device ops, so joiners and old devices receive it.
- Compaction then folds and drops the op records that still carry the dropped values. That needs acknowledgements from every trusted device, so an offline device delays it.
- Convergence: preserved (the floor is a max-register). Current values unchanged.
- Not upgraded: ignore the op, keep their history, keep sending it. Upgraded devices drop it again at every merge, but only if they learn the floor, so the floor must travel in the snapshot form and an upgrading device must **re-evaluate the unknown ops it already holds once** (today they have no state effect, so nothing would apply them). That is a required part of the work, not an option.
- Destructive and irreversible, hence the master password and a typed confirmation.

**D. Per-value delete.** Same op as C with the one-field scope `(item, field, write id)`. It is the History view's "Remove from history", useful for a password that leaked and should not linger. Same signature, validity, stability and scope rules as C. *(Amended by the C/D review.)*
- **What D drops:** every non-winner write of that one field whose id `(hlc, device)` is at or below the named write id, that is, the chosen value and every older value of the field. The winner is never dropped. If the named write is still the winner on a device, it goes when it is replaced there.
- *Why not exactly one write:* removing a single write from the middle frees a slot under the 33-write cap. A device that had already pushed the 34th write out can't take it back, but a device that still holds it does, so the histories diverge. A floor drops a down-set, which commutes with the cap.
- **The app names** the newest history write of that field holding the chosen value, so every copy of that value in the field's history goes, including copies made by restores. The UI says "Remove this and older values". The same value in other fields, other items or the current value is not touched, and the UI says so. The current value can't be removed this way; to remove it, change it first.

## 4. Effect on devices that have not upgraded
| | A | B (setting) | C/D (purge) |
|---|---|---|---|
| Old device keeps recording | yes | yes | yes |
| Old device keeps old history | yes | yes | yes, until it upgrades and replays |
| Old device breaks or diverges | no | no (ignores the item and op) | no (ignores the op) |
| Current values converge | yes | yes | yes |
| History equal on all devices | n/a | not until all upgraded | not until all upgraded |

To keep the promise honest, device records should carry the app's protocol version (the metadata envelope already carries platform and model), and the switch shows "N devices have not updated and may still keep history".

## 5. Recommendation
Ship **B + C (and D)**, in this order: B first (small: one register, no new op, no secrets involved), then C/D with the floor and the replay of unknown ops, after an Opus review of the merge change. Do **not** ship A as the answer to "Stop saving"; at most offer it as "Hide history" beside it.
- The switch off means: stop recording everywhere it is understood, then offer **"Delete existing history"** (C) behind the master password, with the plain limit: copies on devices that have not updated, in Recovery Kit backups and in Keylet Sync segments the server has not expired remain until they update or expire. *(Wording fixed by the C/D review:)* after a purge the app says **"Deleted from this device's history. Your other devices delete it when they next sync, if they run this version or later. Until every device has synced, and on removed devices, older copies can remain."** It never says "deleted from all devices".
- "Restore" keeps working with history off: it writes the old value as the current one; the value it replaces is simply not kept.
- The generator history (#26) is separate: local to the device, never synced, cleared with its own button, and deleted with the vault on a wipe (ADR 0008 §3).

## 6. Open questions
1. Cap `0` versus keeping the previous value for undo: with history off, should "Undo last change" still work for one step (cap 2)? Proposed: no; off means off.
2. Should a lost or removed device's last-known history count as "not updated"? Proposed: yes, listed in the warning, but never blocks the purge.
3. Do compaction folds need to rewrite snapshots already given to a mailbox? Proposed: no; they expire by TTL.

## Review (B), 2026-12-05
Opus security/sync review of option B, done before building it. B is built with the two corrections below; neither adds an op or changes a wire or at-rest format.

**Corrections to §3 B as written**
1. *"Truncates existing registers on the next commit" is a free purge.* Any active device, including a thief holding an unlocked one, could turn history off and every upgraded device would cut its history at its next commit; compaction makes that permanent. §2 says a purge must not be free. **Built:** off never touches history already kept. Deleting it is C, behind the master password.
2. *A cap that depends on what the device knows right now can't be reproduced.* The engine rebuilds `items = base ⊔ log` at every restart and every registry change, in `(device, seq)` order, not arrival order. So a rule keyed on when this device learned the setting gives different registers after a restart. **Built:** a rule that depends only on the write and the setting's timeline. The settings register keeps its newest 33 writes, which is the toggle history in HLC order. A replaced write stays in history only if the setting was on at the write's own id `(hlc, device)`. The winner is never filtered. The filter runs before the cap, so writes made while off never push out kept ones. For a fixed timeline, merge is still commutative, associative and idempotent. A rebuild derives the timeline first, then applies the ops.

**Checked**
- *Convergence.* The setting is one LWW register, so it converges, and concurrent toggles are ordered by `(hlc, device)`. Current values are unaffected because winners are never filtered. HLC causality makes "off" hold everywhere it is known: once a device has received the toggle, its clock is past the toggle's HLC, so every later write it makes falls in the off window. Upgraded devices end with byte-identical state, including after compaction. A stable op's past is complete when it is folded: each trusted device acked it after observing its HLC, so every lower-HLC op they authored is already held. So the timeline at a folded write is final, given honest clocks.
- *Old devices.* The setting is an `item_put` to the reserved item `keylet:settings\0` with type 65 (reserved by ADR 0011), on field 16. Old apps show only the types they know, so this item never appears. They store, merge, export and forward it like any other item. They keep recording history and keep sending it; upgraded devices drop the off-window writes they receive from them.
- *Restore with history off* is an ordinary write of the old value. The replaced value is not kept if it was written while history was off.
- *Tests.* `keylet-sync/tests/account_history.rs` covers concurrent toggles with partial sync, compaction and restarts against a reference fold; the end-to-end off case; a device that predates the setting (records forwarded byte for byte, and a device joining from its export ends equal to the upgraded devices); and folding under the timeline. Unit tests cover the policy, the merge laws under a policy, and filter-before-cap.

**Limits (accepted, Low)**
- The value that was current when the switch went off was written while history was on. When it is later replaced, it is kept like earlier history. Dropping it would need a record of the dropped write: a new at-rest marker that old joiners can't decode, or C's floor. The Mac copy says "values entered from now on", so it makes no promise about that value.
- The timeline holds the newest 33 toggles. After that, a write from an older off window counts as on again. That matters only for writes still in the uncompacted log; the base has already dropped them.
- A custom client holding a raw DSK could backdate a toggle and so remove history written after that date. Any active device can already push history out by writing 33 values per field, so this adds no new power. The app's clock is a monotone HLC, so the app itself can't backdate. Purging the settings item pins the setting at on, which loses nothing. C should treat both like its floor.
- A toggle from a device that is later removed with a cut is voided, which can leave history different between devices. Current values are unaffected.
- §4's "N devices have not updated" needs a protocol version in device records. That is a data-model change and is not built; the Mac note states the limit in general terms.

**For C/D:** the floor composes with this rule. A register keeps its winner plus the newest `HISTORY_CAP` writes that pass both `keeps(w)` and `hlc > floor`.

## Review (C/D), 2026-12-07
Opus security and sync review of C and D, done before building them. It checks the text against ADR 0003 (§2–§6), ADR 0008, CRYPTO §5.5, §7.3 and §11, and the code on this branch: `keylet-sync` `state.rs` (`HistoryPolicy`, `Register::absorb`), `engine.rs` (`apply_op`, `rebuild_items`, `compact`, `restore`, `export`), `op.rs` (kinds, `admin_message`); `keylet-vault` `history.rs`, `vault.rs` (`delete_forever`); `keylet-store` (pragmas). Kind 0x17 is still free: `op.rs` assigns 0x10–0x14, 0x16 and 0x18, and 0x15/0x20 are reserved. **Verdict: approved to build, with the blocking fixes below.** They are already written into §3 and §5.

**Blocking fixes (written into §3 C/D and §5)**
1. **"Drop every non-winner with `hlc ≤ floor`" deletes values that were current when the purge was made.**
   - *Scenario:* the password was set in January and history is purged in December. In March the owner changes it, the site rejects the change, and they open History for the old one. Under the old rule it is gone the moment it is replaced, because its HLC is below the floor.
   - *Fixed:* C drops only writes that were already replaced at the floor. The greatest kept write at or below the floor stays.
   - It still converges. `m` is the greatest write at or below the floor among the writes `keeps` allows. Those writes are never dropped by B, and `m` only grows as the union grows. So every device drops the same down-set whatever it saw first, and a down-set filter commutes with the top-33 cap: if `m` has fallen out of the cap, every write below it has too.
2. **D as "remove one write id" makes histories diverge.**
   - Removing a write from the middle of a full register frees a slot. A device that already pushed the 34th write out keeps 32 writes, while a device or old peer that still holds it fills the slot. That breaks byte-identical state, which the B tests assert. Exact removal would need a placeholder per removed id at rest, which is a format change old joiners can't decode.
   - *Fixed:* D is a per-field floor at the named write id, so it drops that value and every older one in the field. The app names the newest history write holding that value, so restored copies go too. Owner question R1 covers the wording.
3. **Unbounded floor.**
   - A floor in the future turns history off for good in its scope: every later edit up to that date is dropped once replaced, and no B toggle can undo it.
   - *Fixed:* a purge whose floor is above its own op HLC has no effect, and the app uses its own HLC.
4. **Validity was unspecified.**
   - "Like `device_remove`" would let any admin-signed purge count, whoever authored it. ADR 0003 §5 accepts that for removes because they only deactivate.
   - *Fixed:* the admin signature (extend `admin_message` to 0x17) plus the item-op rule: author known and seq ≤ `cut(author)`.
   - With that rule, the §6 stability argument covers purges. A stable purge can't be voided later, so folding its floor into the base is safe.
   - A `cut_all` rule would let a removed device that knows the password void the owner's purges with a cutoff-0 late remove, so devices that had compacted and devices that hadn't would diverge.
5. **The floor never reached the base, and the base was rewritten too early.**
   - Today the policy filters only writes being absorbed: `put_with` and `merge_with` filter the incoming field, and base registers that no op touches are never re-filtered. So after a purge the History view would still show base history, and `export()` would hand it to joiners.
   - *Fixed:* normalize every register in scope.
   - The base and the rows at rest take floors only from stable purges. An unstable purge can still be voided by an in-remove of its author with a lower cutoff. If the base had already dropped data for it, a device that folded the purge and a device that didn't would end up with different histories.
6. **Purging the settings item would resurrect history.** B's timeline is the settings item's history register. Dropping old toggles makes writes still in the log that were made in old off windows count as "on" again. *Fixed:* the settings item and fields below 16 are outside every scope.
7. **Honest wording** (§5): see items 3 and 4 of the answers below.

**Answers to the review questions**
1. *Unlocked device without the master password:* it can't purge.
   - ASK sits only in `admin_wrap` under an HKDF label LUK can't produce (ADR 0003 §5). DSK alone can't sign an admin signature, and a body without a valid one has no effect.
   - A **replayed** purge is a duplicate `(device, seq)` and changes nothing, since floors merge by max. A signature can't be lifted into another op or kind, because author, seq, epoch, HLC, kind and body hash are bound.
   - A **removed device** without the password can do nothing. With the password, a purge it authors past its `cut` is void. A purge it authored before its removal (or that is in under a late remove) counts. That equals what it could do while active, and is accepted (ADR 0003 §5 limit).
   - Not caused by C, but a related hole: `delete_forever` (item purge) needs no master password (`vault.rs` `delete_forever` checks only `require_edit`). A thief can therefore trash and purge an item and destroy its current value and history together, the exact §2 data-loss path. See R2.
2. *Composition:*
   - **Concurrent edits:** HLC order decides. A concurrent write below the floor counts as "before"; one above it is kept.
   - **Offline devices:** their late writes at or below the floor are dropped once they are non-winners, so they can't resurrect a purged value. A late write that is the newest still wins.
   - **HLC skew:** a purge from a device whose clock runs ahead drops intermediate history written by others inside the skew window. That window is at most about 24 h for an app-made op (ADR 0003 §3). Accepted, Low.
   - **Restore from history:** a restore is a new write above the floor and is kept. D's "newest copy" rule covers earlier restores of the same value.
   - **B's "kept once" value:** it is `m` if it was current at the floor, so it stays.
   - **A current value is never dropped**, because winners are exempt everywhere.
   - **An upgraded device** recomputes from base and log at every restore, and `restore` re-decodes the stored records. So a 0x17 record held as `Other` is applied on the first launch of the new build. The base rows must then be normalized (fix 5), or the purged values stay in the base and in exports.
3. *Devices that haven't upgraded:*
   - They verify, store and forward 0x17 as `OpKind::Other`. Their compaction keeps it, because only item ops fold.
   - They keep their history and keep showing it.
   - They don't resend old item records to upgraded devices, which already hold those seqs. They do hand full history to a joiner through an export, and the joiner, if upgraded, drops it, since the purge record travels in the export.
   - The §3 promise is honest only with the §5 wording as amended. No per-device protocol version exists (ADR 0008 S5), so the UI must not count "N devices not updated" for 0x17. The ADR 0008 v2 hello does not prove a device understands 0x17.
4. *Residue:*
   - **Op-log records.** The purged values still sit in the op-log records (OLK envelopes) until compaction, which needs every trusted device's acknowledgement. Meanwhile they are re-sent only to peers that lack them.
   - **SQLite.** `secure_delete = ON` is already set on every connection (`keylet-store` `lib.rs`), so freed cells and pages in the main file are zeroed. In WAL mode the old page images stay in `-wal` until a checkpoint and reuse.
     - *Recommendation:* no VACUUM. It copies the whole database through the WAL and temp files, is slow on phones, and erases nothing more on SSDs.
     - Instead, run `PRAGMA wal_checkpoint(TRUNCATE)` once after the base rewrite of a stable purge, and once after the compaction that drops the covered records.
   - **Other copies.**
     - Recovery Kit backups keep the latest 2 versions. A purge must schedule a backup at the next allowed slot and one more after it, so both kept versions postdate it.
     - Keylet Sync segments expire when acked or after 90 days.
     - Exports carry only current values (CRYPTO §11), so they hold no history.
     - OS-level backups of the vault folder, and SSD remanence, keep old copies protected by the master password. That is accepted and stated.
5. *D's identifier:*
   - `(item, field, (hlc, device))` is unique (ADR 0003 §4). Under the floor form an equivocated or fabricated id can only drop that field's history at or below it, never a winner, and never above the op's HLC.
   - There is no "someone else's write" in a single-owner vault. The admin signature is the authority, and a password holder may remove any history.
6. *Limits:*
   - Purge bodies are tiny. The items scope holds at most 1 024 ids, sorted and unique (about 17 KB, well under `MAX_RECORD`).
   - Purge ops are never compacted, so every one costs log space forever. The app rate is bounded by the master-password prompt and Argon2. The check counts toward the same back-off as unlock.
   - A custom client holding ASK can spam purges. That only grows the log, like device-op spam: accepted.

**Accepted risks (Low)**
- B corner: if the value current at the floor was written while history was off, the value before it (written while on) counts as `m` and survives C. The History view still shows it, and D removes it. After a C purge the app checks its own state and offers D for any history still at or below the floor.
- A custom client holding ASK can set a far-future op HLC and with it the floor. It already has the master password.
- A purge that is in but not yet stable can be voided by an in-remove of its author with a lower cutoff (only the password holder can make one). Until then it applies to the view only.
- Removed devices and devices that never update keep their history. Copies in the log stay until every trusted device has acknowledged.

**Rules the implementation must follow**
- `OpBody::HistoryPurge`, kind 0x17, with exact-map decoding as in §3.
  - Reject a floor above the op HLC, an empty, unsorted or duplicate id list or one over 1 024 ids, a field below 16, and `SETTINGS_ITEM_ID`.
  - `admin_message` covers it. Not an item op, device op or key op for compaction: never compacted.
- Validity: admin signature under APK plus `registry.accepts(author, dpk, seq)`. It is recomputed in the stale check of `refresh_registry` and in `rebuild_items`.
- The policy is B's timeline plus floors per register: a global floor, item floors, and field floors from D. The drop rule is the down-set of §3, applied after the winner is chosen and before the cap.
- A full normalize pass over every register in scope runs in `rebuild_items`, in `restore` and when a purge becomes stable.
- `compact` folds under the floors of stable purges only, then normalizes and marks dirty the base rows in their scope. Then `wal_checkpoint(TRUNCATE)` runs.
- The app sets the floor to the op's own HLC. For D it names the newest history write holding the value. It requires the master password through the throttled check, and a typed confirmation for C.

**Tests it must have**
- Unit:
  - The merge laws (commutative, associative, idempotent) under random timelines, floors and D floors.
  - Filter and cap commute.
  - The winner is never dropped.
  - Fix 1 regression: the value current at the purge stays as history after a later edit.
  - A floor above the op HLC has no effect.
  - Decoder rejections.
- Property test against a reference fold, with 3 devices, purges (all, items, field), B toggles, partial and reordered delivery, skew (one device 2 days ahead), restarts, compaction and a random removal. Assert:
  - byte-identical item state and base;
  - the result equals the fold;
  - no current value lost.
- Authority:
  - no signature, a wrong signature, or a signature lifted from `device_remove` has no effect;
  - a replayed record is a no-op;
  - a removed author past `cut` is void;
  - a late remove does not void a stable purge;
  - an in-remove below the purge's seq voids an unstable purge, and the history comes back in the view with the base unchanged.
- An offline device's late write below the floor is not resurrected; one above the floor is kept.
- The settings item and fields below 16 are untouched.
- A purge during an off window (B corner) behaves as documented.
- Legacy: a pre-0x17 engine (like `emulate_pre_history_setting`):
  - stores, forwards and keeps 0x17 byte for byte through compaction;
  - after "upgrading" (restore with the new decoder) it applies the purge, rewrites the base rows, and its export carries no purged write;
  - a joiner from an old sponsor's export ends equal to the upgraded devices.
- Residue: after a stable purge, compaction and checkpoint, the old base-row ciphertext and the dropped record bytes appear in neither the database file nor `-wal`, and `PRAGMA secure_delete` reads 1 on every connection.
- App: a wrong master password counts toward the unlock back-off, and the post-purge text matches §5.

**Owner questions**
- **R1.** D removes the chosen value *and every older value of that field* (fix 2). Is that acceptable as "Remove this and older values"? Exact single-value removal needs a placeholder per removed write at rest, which is a format change, and another review. Proposed: yes, ship the floor form.
- **R2.** Should "Delete forever" (item purge) also ask for the master password? Today a thief with an unlocked device can destroy an item's current value and history without it, which makes C's password gate weaker than §2 intends. Proposed: yes, as a separate change.

**Owner answers, 2026-12-07:** R1 yes (D ships as "Remove this and older values"). R2 yes ("Delete forever" asks for the master password; built as a separate change). **Built (R2):** `Vault::delete_forever` and `delete_forever_many` check the master password before purging (a wrong one counts toward the unlock back-off); the Mac, iOS and Windows prompts call them.
