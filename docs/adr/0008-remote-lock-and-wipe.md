# ADR 0008 — Lock all devices and remote wipe (round 8 #39, #40)

Status: **Proposed** (2026-12-05). Needs an Opus security review before code. Builds on ADR 0003 §5 (admin-signed device ops) and §12 (VK rotation).

## 1. Goals
- **#39 Lock everywhere.** From any unlocked device (menu bar, tray, Android), lock every other device of the vault within seconds when they are online, over LAN, iroh or Keylet Sync.
- **#40 Wipe a device.** Remove one or more devices and make them erase their local vault, device keys and quick-unlock blobs. The current device keeps everything. Removed devices can never read anything written after the removal, even if the wipe never runs (thief keeps it offline).

Non-goal: erasing data a thief already copied off a device. The guarantee is cryptographic for the future (rotation) and best-effort for the past (wipe on next contact). The UI says so in one sentence.

## 2. Lock everywhere (#39)
- New **control message** (not an op-log op, so it never grows the log and never replays after compaction):
  `LockAll := { 0: vault_id, 1: sender device_id, 2: issued_ms, 3: nonce[16], 4: sig_DSK }`, signed with the sender's device signing key, label `keylet/v1/ctl/lock-all`.
- Delivery: broadcast on LAN to known peers, iroh direct to each active device, and a mailbox drop on Keylet Sync with a 24 h TTL. Encrypted to each device like any other mailbox record (ciphertext only on the server).
- Receiver checks: sender is an **active** device in the signed device list, `issued_ms` within ±10 min of local time (or newer than the last unlock if the clock is off), nonce not seen (keep 1 000 recent nonces). Then it locks: drops LUK/VK/kwk from memory, clears the clipboard if it holds a Keylet secret, closes the Pocket, and records "Locked from <device name>".
- **Authority:** any active device may send it, no master password needed. Worst case for a thief holding an unlocked device: they can lock the owner's other devices — a nuisance, not a breach, and it protects the owner. Rate limit: one per device per 30 s.
- "Lock this device too" is a checkbox, default on.

## 3. Remote wipe (#40)
- Reuses `device_remove` (ADR 0003 §5) with a new optional body key `3: wipe = true`. Same rules: needs the master password (admin key), a device can't remove itself, the vault rotates VK in the same transaction (§12). So security holds even if the wipe never executes.
- **On receipt** by the removed device, when it next syncs (it can still read ops up to the cutoff): verify the admin signature, then:
  1. drop keys from memory, close all UI to a "This device was removed from the vault" screen;
  2. delete the vault database, WAL/SHM, device keys (Keychain / DPAPI / Android Keystore / Secret Service), quick-unlock blobs, favicon cache, generator history, extension pairing;
  3. overwrite-before-delete is not relied on (SSDs); deletion of the device keys is what makes leftovers unreadable, because every at-rest secret is wrapped by them;
  4. send a signed `wiped` acknowledgement (control message, like §2) so the sponsor can show "Wiped on <date>".
- A device that is **offline forever** never wipes, but it can't decrypt anything after the rotation and is shown as "Removed — wipe pending" until acknowledged.
- **Wipe every other device:** a multi-select of devices in Devices, one master-password prompt, one transaction with N removes + one rotation.
- The UI requires typing the device name or "wipe" to confirm, shows what will happen, and cannot target the current device.

## 4. Threats
| Threat | Result |
|---|---|
| Thief with an unlocked device, no password | Can send LockAll (nuisance). Cannot remove/wipe (no admin key). |
| Replay of an old LockAll | Rejected by nonce cache and time window. |
| Malicious Keylet Sync server | Sees ciphertext only; can drop or delay messages, not forge them. |
| Removed device kept offline | Keeps the data it already had (stated limit); can't read new data. |

## 5. Work
Core: control-message type + verify, `device_remove.wipe`, wipe executor trait implemented per platform. Apps: "Lock all devices" in menu bar/tray/Pocket; Devices panel multi-select + wipe flow. Tests: property tests for verify/replay; per-platform wipe tests on throwaway vaults.

## 6. Owner decisions (2026-12-05)
- §2 Authority confirmed: Lock all needs nothing extra on an unlocked device (no biometric, no password).
- §3 Offline limit accepted: no self-destruct timer; a device never seen again shows "Removed — wipe pending", and the app states the limit in one sentence.
- Still required before code: the Opus security review of §2–§4.
