import { writable } from "svelte/store";
import { adminSheet, ApiError, siteIcon, vaultStatus, type SiteIcon, type PairRequest, type PasskeyChoose, type PasskeyConfirm, type AgentPrompt, type VaultStatus } from "./api.ts";

export const status = writable<VaultStatus | null>(null);
/** True from "Create vault" until the Recovery Kit is acknowledged. `create_vault` unlocks the
 * vault (and emits `vault-unlocked`) before the kit is shown, so `Main` must keep onboarding up. */
export const onboarding = writable(false);
export const pairRequest = writable<PairRequest | null>(null);
export const passkeyConfirm = writable<PasskeyConfirm | null>(null);
export const passkeyChoose = writable<PasskeyChoose | null>(null);
/** Agent Bridge questions waiting for the person, oldest first (ADR 0009). The window answers the first. */
export const agentPrompts = writable<AgentPrompt[]>([]);
export const addAgentPrompt = (p: AgentPrompt) => agentPrompts.update((l) => (l.some((x) => x.id === p.id) ? l : [...l, p]));
export const endAgentPrompt = (id: string) => agentPrompts.update((l) => l.filter((x) => x.id !== id));
/** The tray's "Lock all devices…" asks the main window to show its question; the window clears it once it has. */
export const lockAllAsk = writable(false);
/** Bumped when history was deleted (ADR 0010 C/D): an open History card reads the vault again. */
export const historyRevision = writable(0);

let adminOpen = 0;
/** A sheet that asks for the master password is open (remove, wipe, change password): a remote lock waits while one is
 * (ADR 0008, review S3). Returns what to call when it closes. Overlapping sheets are counted. */
export function holdAdminSheet(): () => void {
  if (adminOpen++ === 0) void adminSheet(true).catch(() => {});
  let done = false;
  return () => {
    if (done) return;
    done = true;
    if (--adminOpen === 0) void adminSheet(false).catch(() => {});
  };
}

export async function refreshStatus(): Promise<VaultStatus | null> {
  try {
    const s = await vaultStatus();
    status.set(s);
    return s;
  } catch {
    return null;
  }
}

const MESSAGES: Record<string, string> = {
  wrong_password: "That password isn't right. Try again.",
  rate_limited: "Too many tries. Wait a moment, then try again.",
  locked: "Keylet is locked.",
  not_found: "That login isn't in Keylet anymore.",
  bad_recovery_key: "That Recovery Key doesn't look right. Check it and try again.",
  vault_exists: "A vault already exists on this computer.",
  unsupported: "That isn't available on this computer.",
  archive_wrong_password: "That password doesn't open this file, or the file is damaged.",
  archive_password_required: "Enter the password this file was exported with.",
  network: "Couldn't reach the sync server. Check the address and your connection.",
  pair_failed: "Pairing didn't work. Start again with a new code.",
  io: "Couldn't read or write the vault. Check the disk and try again.",
  password_required: "Enter your master password to continue.",
  device_removed: "This device was removed from the vault.",
  ssh_passphrase_required: "This key is protected. Enter its passphrase.",
  ssh_wrong_passphrase: "That passphrase doesn't open the key.",
};
export function friendly(e: unknown): string {
  // bad_request messages are written for people (the core never puts a secret in one).
  if (e instanceof ApiError && (e.code === "bad_request" || e.code === "unsupported") && e.message) return e.message;
  if (e instanceof ApiError) return MESSAGES[e.code] ?? "Something went wrong. Try again.";
  return "Something went wrong. Try again.";
}

export function initial(title: string): string {
  const m = title.trim().match(/[\p{L}\p{N}]/u);
  return (m ? m[0] : "•").toUpperCase();
}
const HUES = ["rose", "orange", "amber", "green", "teal", "blue", "indigo", "purple"];
/** The Mac's MonogramHash: FNV-1a 32-bit over the UTF-16 units of the lowercased key (site, else title). */
export function hue(key: string): string {
  let h = 2166136261;
  const k = key.toLowerCase();
  for (let i = 0; i < k.length; i++) {
    h ^= k.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return `var(--keylet-mono-${HUES[h % HUES.length]})`;
}
/** Site icons by host, fetched once per run (the app also caches them on disk). */
const icons = new Map<string, Promise<SiteIcon | null>>();
export function iconFor(host: string): Promise<SiteIcon | null> {
  let p = icons.get(host);
  if (!p) {
    p = siteIcon(host).catch(() => null);
    icons.set(host, p);
  }
  return p;
}
/** Settings › Show website icons changed: ask again. */
export const iconsEpoch = writable(0);
export function resetIcons() {
  icons.clear();
  iconsEpoch.update((n) => n + 1);
}
export function groupCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function applyTheme(t: "system" | "light" | "dark"): void {
  if (t === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
}
