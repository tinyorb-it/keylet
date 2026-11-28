// Typed wrapper over Tauri's invoke/listen. This file is the contract for the Rust backend (see ../API.md).
// Secrets rule: no command returns a password except `reveal_field`; copying is done in Rust by `copy_field`.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// ---------------------------------------------------------------- errors
export type ErrorCode =
  | "locked" | "wrong_password" | "no_vault" | "vault_exists" | "not_found" | "bad_request"
  | "bad_recovery_key" | "rate_limited" | "unsupported" | "cancelled" | "io" | "internal";

export class ApiError extends Error {
  constructor(readonly code: ErrorCode, message: string) {
    super(message);
  }
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    const o = (e ?? {}) as { code?: string; message?: string };
    throw new ApiError((o.code ?? "internal") as ErrorCode, o.message ?? String(e));
  }
}

// ---------------------------------------------------------------- DTOs
export type QuickMethodId = "hello" | "session" | "keyring" | "polkit";
export type Field = "username" | "password" | "totp" | "url" | "notes";
export type ItemKind = "login" | "note";

export interface VaultStatus {
  state: "none" | "locked" | "unlocked";
  vaultId: string | null;
  /** Quick-unlock methods that are enabled for this vault (shown as buttons on the unlock screen). */
  quick: QuickMethodId[];
}
export interface RecoveryKit { key: string; vaultId: string; createdAt: string }
export interface ItemSummary {
  id: string; title: string; subtitle: string; kind: ItemKind;
  hasTotp: boolean; hasPasskey: boolean; updatedAt: number;
}
export interface ItemDetail extends ItemSummary {
  username: string; urls: string[]; notes: string; hasPassword: boolean;
}
/** Input for add/update. `password`/`totpSecret`: omitted = keep (update) / none (add); "" = clear. */
export interface ItemDraft {
  title: string; username?: string; urls?: string[]; notes?: string; password?: string; totpSecret?: string;
}
export interface Page<T> { items: T[]; next: string | null }
export interface TotpCode { itemId: string; title: string; code: string; remaining: number; period: number }
export interface PasswordOptions { length?: number; lower?: boolean; upper?: boolean; digits?: boolean; symbols?: boolean; avoidAmbiguous?: boolean }
export interface PassphraseOptions { words?: number; separator?: string; capitalize?: boolean; includeNumber?: boolean }
export interface Strength { score: 0 | 1 | 2 | 3 | 4; label: string; crackTime: string }
export interface ImportPreview { importId: string; source: string; count: number; duplicates: number; warnings: string[] }
export interface ImportResult { added: number; skipped: number }
export interface QuickMethodInfo { method: QuickMethodId; label: string; description: string; available: boolean; enabled: boolean }
export interface ExtDevice { id: string; name: string; pairedAt: number; lastSeen: number | null }
export interface NmBrowser { browser: string; installed: boolean; detail: string | null }
export interface Settings {
  autoLockMinutes: number; lockOnScreenLock: boolean; clipboardClearSeconds: number;
  shortcut: string; openAtLogin: boolean; theme: "system" | "light" | "dark";
}

// ---------------------------------------------------------------- vault
export const vaultStatus = () => call<VaultStatus>("vault_status");
export const createVault = (password: string) => call<RecoveryKit>("create_vault", { password });
export const unlock = (password: string) => call<VaultStatus>("unlock", { password });
export const unlockQuick = (method: QuickMethodId) => call<VaultStatus>("unlock_quick", { method });
export const lock = () => call<void>("lock");
export const recover = (recoveryKey: string, newPassword: string) => call<VaultStatus>("recover", { recoveryKey, newPassword });
export const changePassword = (current: string, next: string) => call<void>("change_password", { current, next });
export const recoveryKit = (password: string) => call<RecoveryKit>("recovery_kit", { password });
export const verifyPassword = (password: string) => call<boolean>("verify_password", { password });

// ---------------------------------------------------------------- items (never contain passwords)
export const list = (opts: { trashed?: boolean; cursor?: string; limit?: number } = {}) => call<Page<ItemSummary>>("list", { ...opts });
export const search = (query: string, limit?: number) => call<ItemSummary[]>("search", { query, limit });
export const getItem = (itemId: string) => call<ItemDetail>("get_item", { itemId });
export const addItem = (draft: ItemDraft) => call<ItemDetail>("add_item", { draft });
export const updateItem = (itemId: string, draft: ItemDraft) => call<ItemDetail>("update_item", { itemId, draft });
export const trash = (itemId: string) => call<void>("trash", { itemId });
export const restore = (itemId: string) => call<void>("restore", { itemId });
export const deleteForever = (itemId: string) => call<void>("delete_forever", { itemId });
export const emptyTrash = () => call<number>("empty_trash");

/** Copies in Rust (clipboard excluded from history, auto-cleared). The value never reaches JS. */
export const copyField = (itemId: string, field: Field) => call<void>("copy_field", { itemId, field });
/** The only command that returns a password (or other secret field) to JS. Use for an explicit "Show". */
export const revealField = (itemId: string, field: Field) => call<string>("reveal_field", { itemId, field });
/** Current codes. No ids = every item that has a code. Codes are short-lived, not vault secrets. */
export const totpCodes = (itemIds?: string[]) => call<TotpCode[]>("totp_codes", { itemIds });
export const generatePassword = (opts: PasswordOptions = {}) => call<string>("generate_password", { opts });
export const generatePassphrase = (opts: PassphraseOptions = {}) => call<string>("generate_passphrase", { opts });
export const estimateStrength = (password: string) => call<Strength>("estimate_strength", { password });

// ---------------------------------------------------------------- import / export
export const importBegin = (path: string) => call<ImportPreview>("import_begin", { path });
export const importCommit = (importId: string) => call<ImportResult>("import_commit", { importId });
export const exportVault = (path: string, password: string) => call<number>("export", { path, password });

// ---------------------------------------------------------------- quick unlock
export const quickMethods = () => call<QuickMethodInfo[]>("quick_methods");
export const quickEnable = (method: QuickMethodId, password: string) => call<QuickMethodInfo[]>("quick_enable", { method, password });
export const quickDisable = (method?: QuickMethodId) => call<QuickMethodInfo[]>("quick_disable", { method });

// ---------------------------------------------------------------- extension + browser manifests
export const extList = () => call<ExtDevice[]>("ext_list");
export const extRemove = (id: string) => call<void>("ext_remove", { id });
export const nmInstallStatus = () => call<NmBrowser[]>("nm_install_status");
export const nmInstall = () => call<NmBrowser[]>("nm_install");

// ---------------------------------------------------------------- settings
export const settingsGet = () => call<Settings>("settings_get");
export const settingsSet = (patch: Partial<Settings>) => call<Settings>("settings_set", { patch });

// ---------------------------------------------------------------- additions beyond the Step 3 list (window plumbing)
/** Answers a `pair-request` event. */
export const extPairRespond = (id: string, accept: boolean) => call<void>("ext_pair_respond", { id, accept });
/** Hides the Pocket window (Esc, after copy). */
export const hidePocket = () => call<void>("hide_pocket");
/** Shows and focuses the full window, optionally on a route such as "#/main". */
export const openMain = () => call<void>("open_main");

// ---------------------------------------------------------------- events
export interface PairRequest { name: string; sas: string; id: string }
export const onVaultLocked = (fn: () => void): Promise<UnlistenFn> => listen("vault-locked", () => fn());
export const onVaultUnlocked = (fn: () => void): Promise<UnlistenFn> => listen("vault-unlocked", () => fn());
export const onPairRequest = (fn: (r: PairRequest) => void): Promise<UnlistenFn> => listen<PairRequest>("pair-request", (e) => fn(e.payload));
export const onPocketShown = (fn: () => void): Promise<UnlistenFn> => listen("pocket-shown", () => fn());
