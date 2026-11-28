import { writable } from "svelte/store";
import { ApiError, vaultStatus, type PairRequest, type PasskeyChoose, type PasskeyConfirm, type VaultStatus } from "./api.ts";

export const status = writable<VaultStatus | null>(null);
/** True from "Create vault" until the Recovery Kit is acknowledged. `create_vault` unlocks the
 * vault (and emits `vault-unlocked`) before the kit is shown, so `Main` must keep onboarding up. */
export const onboarding = writable(false);
export const pairRequest = writable<PairRequest | null>(null);
export const passkeyConfirm = writable<PasskeyConfirm | null>(null);
export const passkeyChoose = writable<PasskeyChoose | null>(null);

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
export function hue(title: string): string {
  let h = 0;
  for (const c of title.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return `var(--tuck-mono-${HUES[h % HUES.length]})`;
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
