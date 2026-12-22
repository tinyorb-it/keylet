# ADR 0014 — Restore a replaced vault (roadmap 1.3)

Status: **Accepted** (2026-12-23), third version after two security reviews (see the end). Builds on ADR 0003 §1 and §10 (device keys, read-only vaults), ADR 0008 (remote wipe) and ADR 0013 (post-quantum seeds).

## 1. Goals
When an iPhone joins another vault in place of its own (`VaultService.replaceByJoining`), the old database is moved to `previous-vaults/<UUID>/vault.keyletdb`, still encrypted under its own master password. Nothing in the app can bring it back. This ADR adds:
- a list of the kept vaults, with dates;
- a restore, with that vault's own master password;
- the guarantee that a failed restore leaves the current vault's contents as they were, and that the restore itself never deletes the current vault. Only a remote wipe deletes vaults (§6).

Non-goals: deleting kept vaults, merging one into the current vault, restoring on Windows, Linux, Android or the Mac (none of them replaces a vault today), any change to the core or the file format.

## 2. The list
`VaultService.previousVaults()` returns every folder of `previous-vaults/` whose name is a UUID and which holds `vault.keyletdb`, newest first. The date is the folder's creation date: when that vault was set aside. Nothing else is shown, because nothing else is known without the password. An entry is addressed by its UUID, never by a path.

## 3. The restore
Needs the current vault unlocked. All steps run inside the `VaultService` actor without an `await`, so no sync step, lock or second restore can interleave. Nothing is copied: two copies of one vault must never both be used.

1. **Unlock it where it lies.** The current vault stays open and untouched. Open the kept database in its slot and compare its vault id with the current one; the same id is refused (an older copy of the vault in use: going back would undo changes and reuse this device's sequence numbers). Give it the **real key store** for its own id and a **restore-scoped wipe executor** (§6), then unlock it with the typed password and the device keys for its id, by the same `keys(for:)` as any unlock: stored keys, or fresh ones that are saved first. Steps 1 and 4 must use the same keys. This does everything a normal unlock does: migrations, opening pending upgrade invites, finding a wipe order. So whatever can go wrong with this vault goes wrong here. On any error stop, with the current vault still open. If the handle then says it was wiped (`isWiped()`), whatever the error was, finish deleting that slot and report "the kept vault was erased", never `deviceRemoved`: that would show the app's "removed" screen for a vault that is fine.
2. **Close both.** Lock and drop the kept vault; lock the current one, drop its handle and bump `generation`, which ends a running sync round. Then open and close each file once more, which folds its WAL. If either still has a non-empty `-wal` or `-journal`, stop: nothing was moved. Remove empty side files and `-shm`.
3. **Swap** the two database files with one `renamex_np(…, RENAME_SWAP)`. On APFS it is atomic: a crash leaves the old state or the new one, never no vault. If it fails, stop: nothing was moved. The vault that was in use now has the kept slot, whose date is set to now (best effort; a failure here is not a failed restore).
4. **Unlock** the restored vault, still with the restore-scoped executor; put in the real executor only after that succeeded. If it fails, ask `isWiped()` first, not the error type: a wipe whose key cleanup failed reports that failure instead of `DeviceRemoved`.
   - wiped (step 1 should have caught it): the core deleted the restored database only. Remove what is left of its files, move the previous vault back from its slot, and report "the kept vault was erased". If the move fails, that vault stays whole in its slot and the message says so. Deleting the keys is best effort here.
   - anything else: lock, drop, open and close the live file as in step 2. If no WAL is left, swap back. If one is left, **don't**: a WAL beside the wrong database can corrupt it. Then the restored vault stays in place, locked, the other stays in its slot, and the message says so.

A failure in step 1 leaves the current vault open. After a failure in steps 2-4 it is in place and locked, except for the case just named, where it is safe in its slot. After a crash behind step 3 the app starts on the restored vault, locked.

One window remains: the app dies in step 4 between a wipe that step 1 missed and the move back. Then there is no vault in use and the other one lies in its slot. The app does not put it back at launch, because it can't tell this from a real wipe that was interrupted.

The vault that was in use keeps everything, including items not yet synced, and can be restored the same way.

## 4. Password guesses
The app's unlock back-off is one in-memory counter that any correct password clears. Someone who knows one vault's password could clear it between guesses at another. So restore keeps **one counter per kept vault**, by vault id (by slot if the file can't be read), with the same delays, cleared only by a successful restore of that vault. Like the existing one it is in memory, so restarting the app resets it; each guess still costs one Argon2id run.

## 5. Keys
Device keys and post-quantum seeds are stored by vault id and survive a replace, so the restored vault is normally the same device as before: editable and syncing. If they are gone, it opens read-only, as ADR 0003 §10 says.

**`join` changes.** It saves over the device keys and deletes the seeds stored under the id it joins, and deletes both if the join fails. With kept vaults those keys may still be needed. It now reads what is stored first and puts it back on any failure, after deleting the failed join's own keys and seeds (the seed store refuses duplicates). If the old keys can't be read, the join stops before changing anything. After a *successful* re-join the id has the new membership's keys, and an older kept copy of that vault opens read-only for good. A crash in the middle of a re-join has the same effect.

To the vault's other devices the restore looks like a device that was offline since the replace. The sync server is an app-wide setting and stays as it is.

## 6. Remote wipe
- A wipe that runs on the vault in use deletes all of `previous-vaults/`, as `DeviceWipe.swift` already does: a wipe means the device is lost, and nothing should stay on it. **After a restore this includes the vault that was swapped out**, with anything in it that never synced. The sheet says so before the user confirms. This is a default the owner can change later in the executor alone.
- New: that wipe also deletes the device keys and seeds of every kept vault. The ids are read from the files before the folder is deleted; an unreadable file doesn't stop the wipe. The folder goes even if some keys can't be deleted (keys without a vault file open nothing); the wipe then reports a failure, and a retry in the same run still knows which keys are left. Known limit: if a kept file can't be read during the wipe (damaged, or an I/O error), its keys can't be named, so they stay in the key store without a report. The file they belong to is gone, so they open nothing on this device.
- The **restore-scoped executor** is for a wipe order found during a restore. The core deletes that vault's database; the executor deletes the keys, seeds and quick-unlock files of that id, unless another slot holds the same id. It never touches the current vault, other slots, the icon cache or the pairing files. The empty slot is removed.

## 7. App
iOS only. Devices shows "Restore a previous vault" when at least one is kept. The sheet lists dates and times, asks for "that vault's master password" and says that the current vault is kept in its place, and that if another device removed this one from that vault, restoring it can permanently erase both vaults from this device, including anything not synced to another device ("can": an order already stored in the kept vault erases only that one). On success the app reopens on the restored vault and drops everything it had in memory from the other one, by the path a replace already uses. That path must not stop silently at the ordinary back-off or a busy flag: the service is already unlocked, so the app takes over that state instead of unlocking again.

## 8. Threats
| Threat | Answer |
|---|---|
| Someone holds the unlocked phone | They need the kept vault's password. Guesses are slowed (§4). |
| They know an old vault's password | They can swap vaults, and swap back is possible. Nothing is revealed that the password did not already open. If the old vault has a wipe order waiting on its server, its first sync erases the device, the other vault included (§6). |
| A planted or damaged file in `previous-vaults/` | Parsed by the core like any vault file; fails in step 1. Needs write access to the app's container. |
| Crash or full disk at any point | Nothing moves before both files are closed and whole; the swap is atomic. |
| Restore used to dodge a wipe | Orders arrive by sync and still apply; an order already stored in the kept vault erases that vault instead of restoring it. |
| Rollback of the vault in use | Same id is refused. |
| Password in memory | Same handling as unlock and replace. |

## 9. Tests
Replace, restore, unlock and back again; edits work after a restore. Wrong password, damaged file, same vault id, unknown id, locked current vault, wipe order, wipe order with a failing executor, leftover WAL, failed swap, failed unlock after the swap: the current vault's contents are the same and the kept vault is still listed. Lost device keys: opens read-only. A guess counter is not cleared by an ordinary unlock or by restoring another vault. A failed re-join leaves the kept vault's keys as they were. A wipe deletes the kept vaults' keys.

## Security review (2026-12-23, independent, before code)
First version: approved with required changes. It checked the kept vault on a copy without its key store.
- **B1** An order inside a pending upgrade invite would only have shown after the swap and erased both vaults. → Step 1 now unlocks in the slot with the real key store; the scoped executor stays until the end.
- **B2** Swapping back could leave a WAL beside the wrong database. → Step 4.
- **S1** A failed re-join destroyed a kept vault's keys. → §5. **S2** A wipe left kept vaults' keys. → §6. **S3** "Never deletes a vault" was too strong. → §1, §6, §8 and the sheet. **S4** An order in a kept vault should erase it. → §6. **S5** One shared counter could be cleared with a known vault. → §4. **S6** Reopening could silently do nothing. → §7.

Second version: approved with required changes; no owner decision needed first, no further design review.
- **N1** A wipe can end in another error than `DeviceRemoved`. → Steps 1 and 4 ask `isWiped()`. **N2** Same device keys in steps 1 and 4. → Step 1. **N3** No "removed" screen while the current vault survives. → Steps 1 and 4. **N4** One crash window. → §3. **S3** Keeping the wipe rule is a sound default if the sheet says plainly what is lost. → §6, §7.
- Not verified by the review: power loss during the swap, iOS file protection after it.
