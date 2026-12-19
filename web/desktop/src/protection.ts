// Vault protection (ADR 0013 3e): the words and rows of "Upgrade vault protection", "Reset vault keys" and the
// warnings Settings and the vault list show. The same sentences as the Apple apps' `VaultProtectionText`, and the
// same mapping as their `VaultProtectionItem` and `VaultProtectionFlow.rows`. Plain functions, so they can be tested.
import type { ProtectionBlock, ProtectionPreview, ProtectionStatus, UnknownInvitee } from "./api.ts";

export const TEXT = {
  upgradeTitle: "Upgrade vault protection",
  resetTitle: "Reset vault keys",
  upgradeDetail: "Adds post-quantum protection. Your other devices join when they next unlock with the master password.",
  resetDetail: "Makes new vault keys. Removed devices can no longer add devices.",
  needsUpdate: "Needs an update",
  pausedTitle: "Post-quantum protection paused",
  pausedDetail: "Unlock with your master password to resume. If that doesn't help, reset vault keys.",
  newKitTitle: "Make a new Recovery Kit",
  newKitDetail: "Your upgraded vault needs its own Recovery Kit.",
  upgradedDone: "Vault protection upgraded. Your other devices join when they next unlock with the master password.",
  resetDone: "Vault keys reset. Your other devices join when they next unlock with the master password.",
  // 3g (O1): an upgrade invite sealed under the master password used before.
  earlierTitle: "Enter your previous master password",
  earlierDetail: "An upgrade invite for this vault was sealed with the master password you used before. Enter it once to finish the upgrade on this device. It is used only for this invite and is never saved.",
  earlierAction: "Enter…",
  earlierCurrentField: "Current master password",
  earlierPreviousField: "Previous master password",
  earlierSubmit: "Finish upgrade",
  earlierWrong: "One of the passwords is wrong. Check both and try again.",
  earlierDone: "Upgrade finished on this device.",
  // 3g (O3): after a device is removed.
  changeAfterRemoveTitle: "Change your master password",
  changeAfterRemoveDetail: "You removed a device. If it may know your master password, change it now: the new password reaches every remaining device.",
  changeAfterRemoveAction: "Change…",
  notNow: "Not now",
  // F6: the upgrade this device would join invites a device it doesn't know.
  unknownTitle: "Unknown device in this upgrade",
  unknownDetail: "This upgrade invites a device this device doesn't know. Join only if you recognise it.",
  unknownAction: "Review…",
  unknownContinue: "Continue",
  unknownDontJoin: "Don't join",
  // F6b owner answer: mixed answers across devices can split them.
  unknownSameAnswer: "Answer the same way on every device that asks. If one device chooses Don't join and another continues or removes the device, they can stop syncing with each other.",
  unknownJoined: "This device joined the upgrade.",
  unknownRefused: "This device didn't join that upgrade. If you don't recognise the device, change your master password and reset vault keys.",
  // F6b: remove an unknown device from the question (asks for the master password).
  unknownRemove: "Remove this device",
  unknownRemoveDetail: "Enter your master password to remove this device from your vault. It won't receive anything written from now on.",
  unknownRemoveField: "Master password",
  unknownRemoveSubmit: "Remove",
  unknownRemoveCancel: "Cancel",
  unknownRemoved: "The device was removed.",
} as const;

/** F6: an unknown invitee's name, or a stand-in. */
export const unknownName = (d: UnknownInvitee): string => d.name ?? "Unnamed device";
/** F6: "Added by <name>". */
export const unknownAddedBy = (d: UnknownInvitee): string => `Added by ${d.addedByName ?? "an unnamed device"}`;

/** Device names by hex id. */
export type Names = ReadonlyMap<string, string>;

export const nameOf = (id: string, names: Names): string => names.get(id)?.trim() || "Unnamed device";

/** "A", "A and B", "A, B and C". */
export function joinNames(n: readonly string[]): string {
  if (n.length === 0) return "";
  if (n.length === 1) return n[0]!;
  return `${n.slice(0, -1).join(", ")} and ${n[n.length - 1]}`;
}

export const listNames = (ids: readonly string[], names: Names): string => joinNames(ids.map((i) => nameOf(i, names)));

const DAY_MS = 86_400_000;

/** Whole days until `deadlineMs`, rounded up; 0 once it passed. */
export function daysLeft(deadlineMs: number, nowMs: number): number {
  const ms = deadlineMs - nowMs;
  return ms <= 0 ? 0 : Math.ceil(ms / DAY_MS);
}

/** The 90-day countdown line for a device that hasn't joined. */
export function countdown(deadlineMs: number, nowMs: number): string {
  const d = daysLeft(deadlineMs, nowMs);
  if (d === 0) return "Will be removed at the next unlock with the master password";
  return `${d} ${d === 1 ? "day" : "days"} left to join`;
}

/** The "removed automatically" notice. */
export function removedAutomatically(ids: readonly string[], names: Names): string {
  const one = ids.length === 1;
  return `Removed automatically: ${listNames(ids, names)}. ${one ? "It" : "They"} didn't join the upgrade within 90 days. Pair ${one ? "it" : "them"} again to use ${one ? "it" : "them"} with this vault.`;
}

type Warning = NonNullable<ProtectionStatus["adminKeyWarning"]>;

/** O8's title: "Admin key held only by Old laptop". */
export const adminKeyTitle = (w: Warning, names: Names): string => `Admin key held only by ${listNames(w.removedHolders, names)}`;

/** O8's detail, ending with the remedy. */
export function adminKeyDetail(w: Warning, names: Names): string {
  const one = w.removedHolders.length === 1;
  let s = `${one ? "This removed device still holds" : "These removed devices still hold"} the vault's admin key.`;
  if (w.addedByThem.length) {
    const added = w.addedByThem.map((a) => a.name?.trim() || nameOf(a.deviceId, names));
    s += ` Added by ${one ? "it" : "them"}: ${joinNames(added)}.`;
  }
  return `${s} Reset vault keys to end this.`;
}

/** Why the upgrade or reset can't run now. */
export function blockedText(b: ProtectionBlock): string {
  switch (b) {
    case "alreadyUpgraded": return "This vault is already upgraded.";
    case "notUpgraded": return "Upgrade vault protection first.";
    case "joinPending": return "Unlock with your master password to finish joining the upgrade first.";
    case "devicesNeedUpdate": return `Update Keylet on the devices marked “${TEXT.needsUpdate}”, then try again.`;
    case "readOnly": return "This device can't make changes to this vault.";
    case "noKeys": return "This device can't keep post-quantum keys in a secure keystore.";
  }
}

// ---------------------------------------------------------------- the device list to confirm

export type RowNote = "thisDevice" | "joins" | "mustRepair" | "needsUpdate";

export const NOTE_TEXT: Record<RowNote, string> = {
  thisDevice: "This device",
  joins: "Joins at its next unlock",
  mustRepair: "Pair it again afterwards",
  needsUpdate: TEXT.needsUpdate,
};

export interface ProtectionRow { id: string; name: string; note: RowNote; blocks: boolean }

/** This device, then the devices that need an update (so the blocking rows are seen), those that join and those to
 * pair again. Each device once. */
export function previewRows(p: ProtectionPreview, thisDevice: string | null, names: Names): ProtectionRow[] {
  const out: ProtectionRow[] = [];
  const seen = new Set<string>();
  const add = (ids: readonly string[], note: RowNote) => {
    for (const id of ids) {
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({ id, name: nameOf(id, names), note, blocks: note === "needsUpdate" });
    }
  };
  if (thisDevice) add([thisDevice], "thisDevice");
  add(p.needsUpdate, "needsUpdate");
  add(p.invitees, "joins");
  add(p.mustRepair, "mustRepair");
  return out;
}

// ---------------------------------------------------------------- Settings rows and vault-list banners

export type ItemAction =
  | "upgrade" | "reset" | "newKit" | "dismissRemoved"
  // 3g: the previous-password prompt (O1) and the password change after a removal (O3), each with "Not now".
  | "earlierPassword" | "dismissEarlier" | "changePassword" | "dismissPasswordChange"
  // F6: "Unknown device in this upgrade".
  | "unknownInvitees";

export const ACTION_TEXT: Record<ItemAction, string> = {
  upgrade: "Upgrade…",
  reset: "Reset…",
  newKit: "Make Kit…",
  dismissRemoved: "OK",
  earlierPassword: TEXT.earlierAction,
  dismissEarlier: TEXT.notNow,
  changePassword: TEXT.changeAfterRemoveAction,
  dismissPasswordChange: TEXT.notNow,
  unknownInvitees: TEXT.unknownAction,
};

export interface ProtectionItem {
  id: string;
  icon: string;
  title: string;
  detail: string | null;
  /** A warning: also shown at the top of the vault list. */
  warn: boolean;
  action: ItemAction | null;
  /** A second, quieter button ("Not now"). */
  secondary: ItemAction | null;
}

/** What this session showed or put off (3g). */
export interface SessionFlags {
  /** The previous-password prompt was answered or put off (O1); it comes back at the next password unlock. */
  earlierDismissed?: boolean;
  /** A device was removed this session and no password change followed (O3). */
  changeSuggested?: boolean;
}

/** The vault-protection rows, in order. Empty while locked (`s` null). */
export function protectionItems(
  s: ProtectionStatus | null, names: Names, nowMs: number, removedDismissed: boolean, flags: SessionFlags = {},
): ProtectionItem[] {
  if (!s) return [];
  const out: ProtectionItem[] = [];
  const item = (id: string, icon: string, title: string, detail: string | null, warn = false, action: ItemAction | null = null,
    secondary: ItemAction | null = null) =>
    out.push({ id, icon, title, detail, warn, action, secondary });
  switch (s.phase) {
    case "notStarted":
      if (s.upgradeAvailable || s.needsUpdate.length) item("upgrade", "shield", TEXT.upgradeTitle, TEXT.upgradeDetail, false, "upgrade");
      break;
    case "joinPending":
      item("join", "hourglass", "Finish the upgrade", "Lock Keylet, then unlock it with your master password to join the upgraded vault.", true);
      break;
    case "upgraded":
      item("on", "shield-check", "Post-quantum protection on", null);
      break;
    case "paused":
      item("paused", "alert", TEXT.pausedTitle, TEXT.pausedDetail, true, s.hasAdminKey ? "reset" : null);
      break;
    case "removed":
      item("removed", "alert", "Removed from the upgraded vault", "Another device removed this one. Pair it again to keep using this vault.", true);
      break;
    case "unreadable":
      item("unreadable", "alert", "Upgrade off on this device", "Its upgrade data can't be read. Your items are safe.", true);
      break;
  }
  if (s.unknownInvitees) {
    item("unknown-invitees", "alert", TEXT.unknownTitle, TEXT.unknownDetail, true, "unknownInvitees");
  }
  if ((s.earlierPasswordInvites ?? []).length && !flags.earlierDismissed) {
    item("earlier-password", "key", TEXT.earlierTitle, TEXT.earlierDetail, true, "earlierPassword", "dismissEarlier");
  }
  if (s.adminKeyWarning) {
    item("admin-key", "alert", adminKeyTitle(s.adminKeyWarning, names), adminKeyDetail(s.adminKeyWarning, names), true, s.hasAdminKey ? "reset" : null);
  }
  if (s.needsNewRecoveryKit && s.phase === "upgraded") item("new-kit", "lifebuoy", TEXT.newKitTitle, TEXT.newKitDetail, true, "newKit");
  if (s.expiredRemoved.length && !removedDismissed) {
    item("removed-auto", "minus", "Removed automatically", removedAutomatically(s.expiredRemoved, names), false, "dismissRemoved");
  }
  if (flags.changeSuggested) {
    item("change-password", "key", TEXT.changeAfterRemoveTitle, TEXT.changeAfterRemoveDetail, true, "changePassword", "dismissPasswordChange");
  }
  for (const p of [...s.pending].sort((a, b) => a.deadlineMs - b.deadlineMs)) {
    item(`pending-${p.deviceId}`, "clock", nameOf(p.deviceId, names), countdown(p.deadlineMs, nowMs));
  }
  if (s.phase === "upgraded" && s.hasAdminKey && !s.adminKeyWarning) item("reset", "refresh", TEXT.resetTitle, TEXT.resetDetail, false, "reset");
  return out;
}

/** The names this device knows, from the device list and the post-quantum list (the latter wins). */
export function namesFrom(...lists: readonly (readonly { id: string; name: string | null }[])[]): Map<string, string> {
  const m = new Map<string, string>();
  for (const l of lists) for (const d of l) if (d.name?.trim()) m.set(d.id, d.name.trim());
  return m;
}
