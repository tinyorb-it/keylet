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
