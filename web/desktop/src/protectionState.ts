// The vault-protection status the window shares (ADR 0013 3e): Settings and the vault list read it, and both ask for
// the same actions. Cleared on lock (the window that holds it goes away).
import { writable } from "svelte/store";
import { chainDevices, cutoverStatus, devices, type ProtectionStatus } from "./api.ts";
import { namesFrom, type ItemAction } from "./protection.ts";

export interface Protection {
  status: ProtectionStatus;
  names: Map<string, string>;
  /** This device's hex id, if known. */
  thisDevice: string | null;
}

export const protection = writable<Protection | null>(null);
/** The "removed automatically" notice was dismissed this session. */
export const removedDismissed = writable(false);
/** The upgrade or reset flow to show. */
export const protectionFlow = writable<"upgrade" | "reset" | null>(null);
/** "Make a new Recovery Kit" for the upgraded vault was asked for; the window opens it and clears this. */
export const chainKitAsk = writable(false);

let seq = 0;
/** Reads the status and the names again. A failure keeps what is shown. */
export async function refreshProtection(): Promise<void> {
  const mine = ++seq;
  try {
    const [status, chain, devs] = await Promise.all([cutoverStatus(), chainDevices().catch(() => []), devices().catch(() => [])]);
    if (mine !== seq) return;
    const thisDevice = devs.find((d) => d.thisDevice)?.id ?? chain.find((d) => d.thisDevice)?.id ?? null;
    protection.set({ status, names: namesFrom(devs, chain), thisDevice });
  } catch {
    /* locked, or an older backend: nothing to show */
  }
}

export function clearProtection(): void {
  seq++;
  protection.set(null);
  removedDismissed.set(false);
  protectionFlow.set(null);
  chainKitAsk.set(false);
}

/** What a vault-protection row's button does. */
export function performProtection(a: ItemAction): void {
  if (a === "upgrade" || a === "reset") protectionFlow.set(a);
  else if (a === "newKit") chainKitAsk.set(true);
  else removedDismissed.set(true);
}
