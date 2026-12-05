# ADR 0010 — Account history controls: "Stop saving account history" (round 8 #34, part)

Status: **Accepted** by the owner 2026-12-05 (recommendation B, then C/D; open questions answered as proposed in §6). An Opus security review of the merge change (C/D) is still required before that code ships. Builds on ADR 0003 §4 (field registers, history), §5 (admin-signed ops) and §6 (compaction); the History view is #35.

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

**C. Purge operation.** A new op, `history_purge` (kind 0x17, body `{scope: all | item_ids, floor_hlc}`), signed by the admin key like `device_remove`, so it needs the master password. Its effect is a **monotone floor** kept in state: a replaced (non-winner) write with `hlc ≤ floor` is dropped. State is `(registers, floor)`; merge is `floor = max`, `registers = normalize(top_k(union), floor)`. Because a winner is never dropped and a dropped write would be a non-winner in any larger union too, merge stays commutative, associative and idempotent, and a late write from an offline device cannot bring a purged value back. Compaction then lets the log and snapshots forget the dropped writes too.
- Convergence: preserved (the floor is a max-register). Current values unchanged.
- Not upgraded: ignore the op, keep their history, keep sending it. Upgraded devices drop it again at every merge, but only if they learn the floor, so the floor must travel in the snapshot form and an upgrading device must **re-evaluate the unknown ops it already holds once** (today they have no state effect, so nothing would apply them). That is a required part of the work, not an option.
- Destructive and irreversible, hence the master password and a typed confirmation.

**D. Per-value delete.** Same op as C with `scope = {item, field, write id}`; the History view's "Remove from history". Useful for a password that leaked and should not linger. Same rules as C.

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
- The switch off means: stop recording everywhere it is understood, then offer **"Delete existing history"** (C) behind the master password, with the plain limit: copies on devices that have not updated, in Recovery Kit backups and in Keylet Sync segments the server has not expired remain until they update or expire.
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
