// The words of the Devices page and the lock screen for "Lock all devices" and remote wipe (ADR 0008), the same
// sentences as the Mac's `DeviceCopy`. Plain functions, so the rules can be tested without a UI.
import type { DeviceInfo, RemoteLockNotice } from "./api.ts";

export const WIPE_WORD = "wipe";
export const CANT_RECEIVE_LOCK_ALL = "Can't receive Lock all yet";
/** The offline limit, in one sentence (ADR 0008 section 1 and the review: "the next time it is unlocked online"). */
export const WIPE_BODY =
  "They stop getting your changes now, and each one erases its vault, keys and quick unlock the next time it is unlocked online. A device that is never unlocked online again keeps what it already had, protected by your master password.";
export const WIPED_CONFIRMATION = "Removed. Each device erases its copy the next time it's unlocked online.";
export const LOCK_ALL_BODY =
  "Your other devices lock the next time they sync, within a minute when they're online. Unlocking them needs the master password or quick unlock as usual.";

export const deviceName = (d: Pick<DeviceInfo, "name">): string => d.name?.trim() || "Unnamed device";

/** "Remove and wipe Old laptop?" / "Remove and wipe 3 devices?" */
export function wipeTitle(ds: readonly Pick<DeviceInfo, "name">[]): string {
  return ds.length === 1 ? `Remove and wipe ${deviceName(ds[0]!)}?` : `Remove and wipe ${ds.length} devices?`;
}

/** What to type to confirm: the device's name or "wipe" for one device, "wipe" for several. */
export function wipePrompt(ds: readonly Pick<DeviceInfo, "name">[]): string {
  return ds.length === 1 ? `Type “${deviceName(ds[0]!)}” or “${WIPE_WORD}” to confirm` : `Type “${WIPE_WORD}” to confirm`;
}

/** True when `typed` confirms the wipe: "wipe", or the one device's name (case and outer spaces ignored). */
export function wipeConfirmed(typed: string, ds: readonly Pick<DeviceInfo, "name">[]): boolean {
  const t = typed.trim().toLowerCase();
  if (!t || ds.length === 0) return false;
  if (t === WIPE_WORD) return true;
  return ds.length === 1 && t === deviceName(ds[0]!).trim().toLowerCase();
}

const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const clock = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });

/** The line that replaces "Removed" once a wipe was ordered: pending until the device reports. */
export function wipeStatus(d: Pick<DeviceInfo, "wipe">): string | null {
  if (d.wipe.state === "pending") return "Removed — wipe pending";
  if (d.wipe.state === "reported") return `Device reported wiped on ${day(d.wipe.atMs)}`;
  return null;
}

/** A plain note under an active device's row. "Can't receive Lock all yet" only with sync on: without it no device can, and
 * saying so on every row would be noise. */
export function lockAllNote(d: Pick<DeviceInfo, "status" | "thisDevice" | "receivesLockAll">, syncOn: boolean): string | null {
  return syncOn && d.status === "active" && !d.thisDevice && !d.receivesLockAll ? CANT_RECEIVE_LOCK_ALL : null;
}

/** "Locked from Office Mac at 2:02 PM." for the unlock screen; null when no device locked this one. */
export function remoteLockText(n: RemoteLockNotice | null | undefined): string | null {
  if (!n) return null;
  const who = n.deviceName?.trim() ? `Locked from ${n.deviceName.trim()}` : "Locked from another device";
  return `${who} at ${clock(n.atMs)}.`;
}
