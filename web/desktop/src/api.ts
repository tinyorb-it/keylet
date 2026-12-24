// Typed wrapper over Tauri's invoke/listen. This file is the contract for the Rust backend (see ../API.md).
// Secrets rule: no command returns a password except `reveal_field`; copying is done in Rust by `copy_field`.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

// ---------------------------------------------------------------- errors
export type ErrorCode =
  | "locked" | "wrong_password" | "no_vault" | "vault_exists" | "not_found" | "bad_request"
  | "bad_recovery_key" | "rate_limited" | "unsupported" | "cancelled" | "io" | "internal"
  | "archive_password_required" | "archive_wrong_password" | "network" | "sync_failed" | "pair_failed"
  /** `sshPrivateCopy` with no password: Windows Hello isn't available, ask for the master password. */
  | "password_required"
  /** Another device removed this one and it erased its copy (ADR 0008): show the removed screen. */
  | "device_removed"
  /** `sshKeyImport`: the key is protected, ask for its passphrase / the passphrase was wrong. */
  | "ssh_passphrase_required" | "ssh_wrong_passphrase";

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
export type Field = "username" | "password" | "totp" | "url" | "notes"
  /** A secure note's text. */
  | "body"
  /** The secrets of the other kinds. `copyField` and `revealField` are the only ways to reach them. */
  | "cardnumber" | "cardcode" | "nationalid" | "passport" | "license";
/** ADR 0011: the five kinds of item. */
export type ItemKind = "login" | "note" | "card" | "identity" | "sshKey";

/** "Locked from <device> at <time>" (ADR 0008): another device locked this one. */
export interface RemoteLockNotice {
  /** The sender's name as this device knew it; null if it had none. */
  deviceName: string | null;
  /** Unix ms, this device's clock. */
  atMs: number;
}
export interface VaultStatus {
  /** `removed`: another device removed this one and it erased its copy (ADR 0008 section 3). */
  state: "none" | "locked" | "unlocked" | "removed";
  vaultId: string | null;
  /** Quick-unlock methods that are enabled for this vault (shown as buttons on the unlock screen). */
  quick: QuickMethodId[];
  /** Quick unlock is on but waits for the master password: the PC restarted and "Password after
   * restart" is on (ADR 0005 section 8). `quick` is empty until the password has been typed once. */
  quickNeedsPassword: boolean;
  /** Linux with no keyring: device keys are in a private file (Settings shows a warning). */
  keyringWarning: boolean;
  /** Another device locked this one (state `locked`); null once unlocked. */
  remoteLock: RemoteLockNotice | null;
}
export interface RecoveryKit { key: string; vaultId: string; createdAt: string }
export interface ItemSummary {
  id: string; title: string; subtitle: string; kind: ItemKind;
  hasTotp: boolean; hasPasskey: boolean; favorite: boolean; /** Unix ms. */ updatedAt: number;
  /** The first website's host ("mail.example.com"), for the site icon. */
  host: string | null;
  /** Ids of the collections the item is in, in sidebar order. */
  collections: string[];
  trashed: boolean;
}
/** A card, without its number and code: `hasNumber` / `hasCode` say they exist. */
export interface CardView {
  holder: string; brand: string;
  /** The brand to show: the stored one, or the one the number implies. */
  brandShown: string;
  lastFour: string; expiryMonth: number | null; expiryYear: number | null; hasNumber: boolean; hasCode: boolean;
}
export interface IdentityView {
  nameTitle: string; firstName: string; middleName: string; lastName: string;
  address1: string; address2: string; address3: string; city: string; region: string; postalCode: string; country: string;
  email: string; phone: string; company: string; username: string;
  hasNationalId: boolean; hasPassport: boolean; hasLicense: boolean;
}
export interface SshView { keyType: string; publicKey: string; fingerprint: string; comment: string }
/** A login keeps its fields at the top; a secure note's text is `notes`; the other kinds add a view. */
export interface ItemDetail extends ItemSummary {
  username: string; urls: string[]; notes: string; hasPassword: boolean;
  card?: CardView; identity?: IdentityView; ssh?: SshView;
}
/** Input for add/update. `password`/`totpSecret`: omitted = keep (update) / none (add); "" = clear. */
export interface ItemDraft {
  title: string; username?: string; urls?: string[]; notes?: string; password?: string; totpSecret?: string;
  /** Omitted = keep (update) / not a favorite (add). */
  favorite?: boolean;
}
/** Input for `addOther` / `updateOther`. A text field left out keeps its value on an update; a secret ("number",
 * "code", "nationalId", "passport", "license") set to "" is cleared. A card's expiry is always taken as sent. */
export type OtherDraft =
  | { kind: "note"; title: string; body?: string; favorite?: boolean }
  | { kind: "card"; title: string; holder?: string; brand?: string; number?: string; expiryMonth?: number | null; expiryYear?: number | null; code?: string; notes?: string; favorite?: boolean }
  | {
    kind: "identity"; title: string; nameTitle?: string; firstName?: string; middleName?: string; lastName?: string;
    address1?: string; address2?: string; address3?: string; city?: string; region?: string; postalCode?: string; country?: string;
    email?: string; phone?: string; company?: string; username?: string; nationalId?: string; passport?: string; license?: string;
    notes?: string; favorite?: boolean;
  }
  | { kind: "sshKey"; title: string; notes?: string; comment?: string; favorite?: boolean };
export interface CollectionInfo {
  /** The collection's item id. */
  id: string; name: string;
  /** A key of the fixed Keylet set (see kinds.ts). */
  icon: string; color: string;
  /** Live items in it. */
  itemCount: number; trashed: boolean;
}
export interface Counts { all: number; login: number; note: number; card: number; identity: number; sshKey: number; codes: number; trash: number }
export interface Scopes { counts: Counts; collections: CollectionInfo[] }
/** The one-time notice about other devices (ADR 0011 section 7). */
export interface NewTypesNotice { title: string; message: string }
/** A login field that keeps history (round 8 #35). */
export type HistoryField = "title" | "username" | "password" | "urls" | "notes" | "totp";
/** One earlier value. A secret's `value` is always "": ask `historyReveal` / `historyCopy` by `key`. */
export interface HistoryRow {
  key: string; field: HistoryField; secret: boolean; empty: boolean; value: string;
  /** Unix ms. */ atMs: number; deviceName: string | null; thisDevice: boolean;
}
export interface ItemHistory {
  /** The vault-wide "Save account history" setting. */
  enabled: boolean;
  /** This device can write, so a value can be restored. */
  canRestore: boolean;
  /** Grouped by field in reading order, newest first inside a field. */
  rows: HistoryRow[];
}
export type GeneratorKind = "password" | "passphrase";
/** One remembered generated value (round 8 #26). The value itself stays in Rust: `generatorReveal`, `generatorCopy`. */
export interface GeneratorRow { /** Unix ms; names the value. */ atMs: number; kind: GeneratorKind }
export interface Page<T> { items: T[]; next: string | null }
export interface TotpCode { itemId: string; title: string; host: string | null; code: string; remaining: number; period: number }
export interface PasswordOptions { length?: number; lower?: boolean; upper?: boolean; digits?: boolean; symbols?: boolean; avoidAmbiguous?: boolean }
export interface PassphraseOptions { words?: number; separator?: string; capitalize?: boolean; includeNumber?: boolean }
export interface Strength { score: 0 | 1 | 2 | 3 | 4; label: string; crackTime: string }
/** What a file holds, or a transfer moved, by kind. */
export interface TransferCounts { logins: number; passkeys: number; notes: number; cards: number; identities: number; sshKeys: number; collections: number }
/** `count`: logins in the file. `counts`: every kind. `summary`: "12 logins, 3 secure notes and 4 collections". */
export interface ImportPreview { importId: string; source: string; count: number; duplicates: number; warnings: string[]; counts: TransferCounts; summary: string }
/** `added`: logins; `otherAdded`: notes, cards, identities and SSH keys. `skipped`: entries Keylet doesn't import.
 * `duplicates`: logins already in Keylet, exactly. `summary`: "Added 12 logins and 3 secure notes."; `notes`: plain sentences. */
export interface ImportResult { added: number; skipped: number; duplicates: number; otherAdded: number; collectionsAdded: number; summary: string; notes: string[] }
/** `leftOut`: one sentence for what the format couldn't hold, or null. */
export interface ExportReport { count: number; summary: string; leftOut: string | null }
export interface QuickMethodInfo { method: QuickMethodId; label: string; description: string; available: boolean; enabled: boolean }
/** `pairedAt`, `lastSeen`: Unix ms. `needsUpdate`: the app refused an old (v1) handshake from it since its last v2 session. */
export interface ExtDevice { id: string; name: string; pairedAt: number; lastSeen: number | null; needsUpdate: boolean }
export interface NmBrowser { browser: string; installed: boolean; detail: string | null }
export type BrowserId = "chrome" | "edge" | "brave" | "chromium" | "vivaldi";
/** One supported browser (Settings > Browser). */
export interface BrowserRow {
  id: BrowserId; name: string;
  /** The browser is installed on this computer. */
  detected: boolean;
  /** Keylet's helper (keylet-nm) is registered for it, so the extension can reach this app. */
  helperInstalled: boolean;
  /** An extension from this browser is paired. */
  connected: boolean;
  detail: string | null;
}
export interface SyncStatus {
  configured: boolean; server: string | null; syncing: boolean;
  /** Unix ms of the last round that finished. */
  lastSyncedAt: number | null;
  /** Short, secret-free reason the last round failed; null after a good round. */
  lastError: string | null;
  recordsReceived: number; segmentsUploaded: number;
}
export type DeviceState = "active" | "removed" | "lost";
/** A removed device's remote wipe (ADR 0008 section 3); times are Unix ms. `reported` is a report, not proof. */
export type WipeInfo = { state: "none" } | { state: "pending"; sinceMs: number } | { state: "reported"; atMs: number };
export interface DeviceInfo {
  /** 16-byte device id, hex. */
  id: string; thisDevice: boolean; status: DeviceState; trusted: boolean;
  name: string | null; platform: string | null; model: string | null;
  clockDrift: boolean; equivocation: boolean; upToDate: boolean;
  wipe: WipeInfo;
  /** False shows "Can't receive Lock all yet" (an older version, or not confirmed yet). */
  receivesLockAll: boolean;
}
/** What "Lock all devices" did. */
export interface LockAllOutcome {
  /** One sentence for the line under the button. */
  message: string;
  /** This device locked too. */
  lockedSelf: boolean;
  recipients: number; unconfirmed: number;
  /** A sync round carried the request out. */
  sent: boolean;
}
export interface PairProgress {
  role: "sponsor" | "joiner"; phase: "waiting" | "confirm" | "done" | "failed";
  /** The four emoji, once both devices have them (phase "confirm"). */
  sas: string[] | null; peer: string | null; error: string | null;
}
/** The pairing QR as `size` rows of `size` characters, `1` = dark. It carries a secret: show it, never keep it. */
export interface PairQr { size: number; squares: string }
/** How long one unlock lasts: while the PC is in use, or a fixed time after the unlock. */
export type StayUnlocked = "session" | "1h" | "4h" | "8h";
export interface Settings {
  autoLockMinutes: number; lockOnScreenLock: boolean; clipboardClearSeconds: number;
  stayUnlocked: StayUnlocked;
  /** The one-time "Keylet stays in the tray" hint was read. */
  trayHintShown: boolean;
  shortcut: string; openAtLogin: boolean; theme: "system" | "light" | "dark";
  /** Windows only: Keylet is a passkey provider in Windows. Turning it on can reject `unsupported` (not installed, not Windows 11). */
  windowsPasskeys: boolean;
  /** Show each website's own icon in the lists (fetched from that website). */
  siteIcons: boolean;
  /** After a restart, Windows Hello and Windows sign-in wait until the master password has been typed once. */
  requireMasterAfterRestart: boolean;
  /** Websites where the extension shows no icon, no list and no save offer. Normalised domains; each
   * covers its subdomains. Read-only here: change them with `blockedSiteAdd` and `blockedSiteRemove`. */
  blockedSites: string[];
  /** The extension opens its list when a login field is focused. */
  showListOnFocus: boolean;
  /** The one-time "other devices may not show this yet" notice was shown. Set by `newTypesNotice`. */
  newTypesNoticeShown: boolean;
}

// ---------------------------------------------------------------- vault
export const vaultStatus = () => call<VaultStatus>("vault_status");
export const createVault = (password: string) => call<RecoveryKit>("create_vault", { password });
export const unlock = (password: string) => call<VaultStatus>("unlock", { password });
export const unlockQuick = (method: QuickMethodId) => call<VaultStatus>("unlock_quick", { method });
export const lock = () => call<void>("lock");
export const recover = (recoveryKey: string, newPassword: string) => call<VaultStatus>("recover", { recoveryKey, newPassword });
export const changePassword = (current: string, next: string) => call<void>("change_password", { current, next });
/** The vault has a Recovery Key (a vault from before recovery existed has none). */
export const hasRecovery = () => call<boolean>("has_recovery");
/** "Make a new Recovery Kit", step 1 (needs the master password): a new key, held in memory only and
 * returned once for the screen. The old kit keeps working until `recoveryCommit`. Never stored. */
export const recoveryBegin = (password: string) => call<RecoveryKit>("recovery_begin", { password });
/** Step 2, after the person saved the new key: the old kit stops working. */
export const recoveryCommit = () => call<void>("recovery_commit");
/** Drops the pending key (cancel, close): the old kit is untouched. Safe with nothing pending. */
export const recoveryCancel = () => call<void>("recovery_cancel");
export const verifyPassword = (password: string) => call<boolean>("verify_password", { password });

// ---------------------------------------------------------------- items (never contain passwords)
/** `kind` and `collection` narrow the list; the Trash (`trashed`) lists every kind. */
export const list = (opts: { trashed?: boolean; kind?: ItemKind; collection?: string; cursor?: string; limit?: number } = {}) => call<Page<ItemSummary>>("list", { ...opts });
/** The core searches titles, sites and usernames, and the text of secure notes; never a secret. */
export const search = (query: string, opts: { kind?: ItemKind; collection?: string; limit?: number } = {}) => call<ItemSummary[]>("search", { query, ...opts });
export const getItem = (itemId: string) => call<ItemDetail>("get_item", { itemId });
export const addItem = (draft: ItemDraft) => call<ItemDetail>("add_item", { draft });
export const updateItem = (itemId: string, draft: ItemDraft) => call<ItemDetail>("update_item", { itemId, draft });
// ---- the other kinds (ADR 0011)
export const addOther = (draft: OtherDraft) => call<ItemDetail>("add_other", { draft });
export const updateOther = (itemId: string, draft: OtherDraft) => call<ItemDetail>("update_other", { itemId, draft });
/** Makes an ed25519 key in the core. The private key never reaches the page. */
export const sshKeyGenerate = (title: string, comment?: string) => call<ItemDetail>("ssh_key_generate", { title, comment });
/** Imports an OpenSSH private key the person pasted or picked. A protected one rejects `ssh_passphrase_required`, then
 * `ssh_wrong_passphrase` for a wrong passphrase. */
export const sshKeyImport = (title: string, privateKey: string, passphrase?: string, comment?: string) =>
  call<ItemDetail>("ssh_key_import", { title, privateKey, passphrase, comment });
/** "Copy private key": copies in Rust, after a fresh check. With no `password` it asks Windows Hello; when Hello isn't
 * available it rejects `password_required` (ask for the master password and call again with it). Hello cancelled
 * rejects `cancelled`. The key is never returned and never shown. */
export const sshPrivateCopy = (itemId: string, password?: string) => call<void>("ssh_private_copy", { itemId, password });
// ---- collections
export const scopes = () => call<Scopes>("scopes");
export const collectionCreate = (name: string, icon: string, color: string) => call<CollectionInfo>("collection_create", { name, icon, color });
export const collectionUpdate = (id: string, name: string, icon: string, color: string) => call<CollectionInfo>("collection_update", { id, name, icon, color });
/** Moves a collection to just after `after`, or to the top when `after` is null. */
export const collectionMove = (id: string, after: string | null) => call<void>("collection_move", { id, after });
/** Trashing a collection leaves its items alone. */
export const collectionTrash = (id: string) => call<void>("collection_trash", { id });
export const collectionRestore = (id: string) => call<void>("collection_restore", { id });
export const collectionDeleteForever = (id: string) => call<void>("collection_delete_forever", { id });
/** "Add to…", the chips and a drop on a collection: adds each item to each collection of `add` and takes it out of each
 * one of `remove`. Resolves to how many items changed. */
export const setCollections = (itemIds: string[], add: string[], remove: string[]) => call<number>("set_collections", { itemIds, add, remove });
/** The one-time notice that other devices may not show the new kinds yet. Null: nothing to say (no other device, or shown). */
export const newTypesNotice = () => call<NewTypesNotice | null>("new_types_notice");
export const trash = (itemId: string) => call<void>("trash", { itemId });
/** Bulk selection: moves each item to the Trash. Resolves to how many moved. */
export const trashMany = (itemIds: string[]) => call<number>("trash_many", { itemIds });
/** Stars (`on`) or un-stars each item, of any kind. Resolves to how many were handled. */
export const favoriteMany = (itemIds: string[], on: boolean) => call<number>("favorite_many", { itemIds, on });
export const restore = (itemId: string) => call<void>("restore", { itemId });
/** Needs the master password (ADR 0010 R2); a wrong one is `wrong_password`. */
export const deleteForever = (itemId: string, password: string) => call<void>("delete_forever", { itemId, password });
/** Items in the Trash need the master password; a Trash of only collections does not. */
export const emptyTrash = (password?: string) => call<number>("empty_trash", { password: password ?? null });

/** Copies in Rust (clipboard excluded from history, auto-cleared). The value never reaches JS. */
export const copyField = (itemId: string, field: Field) => call<void>("copy_field", { itemId, field });
/** The only command that returns a password (or other secret field) to JS. Use for an explicit "Show". */
export const revealField = (itemId: string, field: Field) => call<string>("reveal_field", { itemId, field });

// ---- account history (#35)
export const itemHistory = (itemId: string) => call<ItemHistory>("item_history", { itemId });
/** An earlier value in clear, for an explicit "Show". */
export const historyReveal = (itemId: string, key: string) => call<string>("history_reveal", { itemId, key });
/** Copies an earlier value in Rust (protected clipboard). */
export const historyCopy = (itemId: string, key: string) => call<void>("history_copy", { itemId, key });
/** Writes the earlier value back as the current one: a normal edit, so the value it replaces joins the history. */
export const historyRestore = (itemId: string, key: string) => call<ItemDetail>("history_restore", { itemId, key });
/** "Delete existing history…" (ADR 0010 C): every replaced value of every login goes; current values stay. Needs the
 * master password: a wrong one is `wrong_password` and counts toward the unlock back-off (`rate_limited`). */
export const historyDeleteAll = (password: string) => call<void>("history_delete_all", { password });
/** "Remove this and older values" (ADR 0010 D): the earlier value `key` names and every older value of that field. Needs the master password. */
export const historyRemoveOlder = (itemId: string, key: string, password: string) => call<void>("history_remove_older", { itemId, key, password });
// ---- generator history (#26): local to this device, never synced, 50 at most (the core enforces it)
export const generatorHistory = () => call<GeneratorRow[]>("generator_history");
export const generatorReveal = (atMs: number) => call<string>("generator_reveal", { atMs });
export const generatorCopy = (atMs: number) => call<void>("generator_copy", { atMs });
/** Remembers a value the person copied or saved. Never call it for a slider tick or a new roll. */
export const generatorRecord = (value: string, kind: GeneratorKind) => call<void>("generator_record", { value, kind });
export const generatorClear = () => call<void>("generator_clear");

/** Current codes. No ids = every item that has a code. Codes are short-lived, not vault secrets. */
export const totpCodes = (itemIds?: string[]) => call<TotpCode[]>("totp_codes", { itemIds });
/** Copies a value the page holds (generated password, Recovery Key) through the protected
 * clipboard: excluded from history and cloud sync, cleared after the timeout. */
export const copySecret = (value: string) => call<void>("copy_secret", { value });
/** A website's own icon as a data: URL (null: none, not a public site, or the setting is off). */
export interface SiteIcon { dataUrl: string; /** Full-bleed tile (apple-touch-icon) rather than a small logo. */ full: boolean }
export const siteIcon = (host: string) => call<SiteIcon | null>("site_icon", { host });
export const generatePassword = (opts: PasswordOptions = {}) => call<string>("generate_password", { opts });
export const generatePassphrase = (opts: PassphraseOptions = {}) => call<string>("generate_passphrase", { opts });
export const estimateStrength = (password: string) => call<Strength>("estimate_strength", { password });

// ---------------------------------------------------------------- import / export
/** `password` opens an encrypted `.keylet` / protected Bitwarden file. A wrong one rejects `archive_wrong_password` (never `wrong_password`). */
export const importBegin = (path: string, password?: string) => call<ImportPreview>("import_begin", { path, password });
export const importCommit = (importId: string) => call<ImportResult>("import_commit", { importId });
/** The extension of `path` picks the format: .csv (logins and notes), .json (Bitwarden, every kind), .keylet (encrypted). */
export const exportVault = (path: string, password: string) => call<ExportReport>("export", { path, password });

// ---------------------------------------------------------------- quick unlock
export const quickMethods = () => call<QuickMethodInfo[]>("quick_methods");
export const quickEnable = (method: QuickMethodId, password: string) => call<QuickMethodInfo[]>("quick_enable", { method, password });
export const quickDisable = (method?: QuickMethodId) => call<QuickMethodInfo[]>("quick_disable", { method });

// ---------------------------------------------------------------- extension + browser manifests
export const extList = () => call<ExtDevice[]>("ext_list");
export const extRemove = (id: string) => call<void>("ext_remove", { id });
export const nmInstallStatus = () => call<NmBrowser[]>("nm_install_status");
export const nmInstall = () => call<NmBrowser[]>("nm_install");
export const browsers = () => call<BrowserRow[]>("browsers");
/** Registers Keylet's helper for one browser; returns the new rows. */
export const browserInstall = (id: BrowserId) => call<BrowserRow[]>("browser_install", { id });
/** Opens the extension's store page, or the browser's own extensions page, in that browser. */
export const browserOpen = (id: BrowserId, target: "store" | "extensions") => call<void>("browser_open", { id, target });

// ---------------------------------------------------------------- vault protection (ADR 0013 3e)
/** Where this device is in the move to post-quantum protection. `paused` is O9; `unreadable`: the upgrade is off here. */
export type ProtectionPhase = "notStarted" | "joinPending" | "upgraded" | "paused" | "removed" | "unreadable";
/** Everything the vault-protection rows show. Device ids are hex; times are Unix ms. */
/** F6: a device the upgrade invites that this device doesn't know. */
export interface UnknownInvitee {
  deviceId: string;
  name: string | null;
  /** The device that added or invited it. */
  addedBy: string;
  addedByName: string | null;
}

/** F6: the upgrade (chain id) this device would join and the devices it invites that this device doesn't know. */
export interface UnknownInvitees {
  chainId: string;
  devices: UnknownInvitee[];
  /** F6b: show "Remove this device" for each device (`removeUnknownInvitee`). */
  canRemove: boolean;
}

export interface ProtectionStatus {
  phase: ProtectionPhase;
  chainId: string | null;
  /** Offer "Upgrade vault protection". */
  upgradeAvailable: boolean;
  /** Active devices on an older Keylet ("Needs an update"). */
  needsUpdate: string[];
  /** Invitees that haven't joined yet, with the end of their 90 days. */
  pending: { deviceId: string; deadlineMs: number }[];
  /** Past their 90 days: removed at the next master-password unlock. */
  dueForRemoval: string[];
  /** Removed at this device's last password unlock ("Removed automatically"). */
  expiredRemoved: string[];
  /** 3g (O1): upgrade invites (chain ids) the current master password didn't open: ask once for the previous one. */
  earlierPasswordInvites: string[];
  /** F6: "Unknown device in this upgrade": answer with `answerUnknownInvitees` before this device joins. */
  unknownInvitees: UnknownInvitees | null;
  /** "Make a new Recovery Kit": the upgraded vault has none yet. */
  needsNewRecoveryKit: boolean;
  /** O8: removed devices still hold the admin key. */
  adminKeyWarning: { removedHolders: string[]; addedByThem: { deviceId: string; sponsor: string; atMs: number; name: string | null }[] } | null;
  /** This device can add and remove devices on the upgraded vault (and reset its keys). */
  hasAdminKey: boolean;
  protectionPaused: boolean;
  /** This device's post-quantum keys are in its keystore. */
  hasDeviceKeys: boolean;
}
export type ProtectionBlock = "alreadyUpgraded" | "notUpgraded" | "joinPending" | "devicesNeedUpdate" | "readOnly" | "noKeys";
/** What the upgrade (or the reset) would do. Pass `invitees` back as `confirmed`. */
export interface ProtectionPreview { blocked: ProtectionBlock | null; invitees: string[]; mustRepair: string[]; needsUpdate: string[] }
/** One row of the post-quantum device list. */
export interface ChainDevice {
  id: string; thisDevice: boolean; name: string | null; platform: string | null; model: string | null;
  status: DeviceState;
  /** False: invited, not joined yet. */
  joined: boolean;
  chain: "here" | "elsewhere" | "unknown";
  addedBy: string | null; addedAtMs: number | null;
  wipe: WipeInfo;
}

// ---------------------------------------------------------------- sync + devices
export const syncStatus = () => call<SyncStatus>("sync_status");
/** `null` or "" clears it. Only https, or http on the user's own network, is accepted (`bad_request`). */
export const syncSetServer = (url: string | null) => call<SyncStatus>("sync_set_server", { url });
export const syncNow = () => call<SyncStatus>("sync_now");
export const devices = () => call<DeviceInfo[]>("devices");
/** Re-authenticates with the master password in the core (`wrong_password`). `lost` marks the device lost. */
export const deviceRemove = (id: string, password: string, lost: boolean) => call<void>("device_remove", { id, password, lost });
/** "Remove and wipe": removes the devices, orders each to erase itself and rotates the vault key, in one transaction
 * (ADR 0008 section 3). Needs the master password (`wrong_password`). This device can't be among `ids` (`bad_request`). */
export const deviceWipe = (ids: string[], password: string) => call<void>("device_wipe", { ids, password });
/** "Lock all devices" (ADR 0008 section 2): no password; at most one per 30 seconds (the message says so). With `includeSelf`
 * this device locks when the round that carries the request ends. */
export const lockAllDevices = (includeSelf: boolean) => call<LockAllOutcome>("lock_all_devices", { includeSelf });
/** A sheet that asks for the master password (remove, wipe, change password) opened or closed: a remote lock waits while one
 * is open. Use `holdAdminSheet` in store.ts, which counts overlapping sheets. */
export const adminSheet = (open: boolean) => call<void>("admin_sheet", { open });
/** The removed screen's button: on to setting Keylet up again (state becomes `none`). */
export const removalAck = () => call<void>("removal_ack");
/** Sponsor: returns the 6-word code to show. Progress arrives as `pair-progress` events. */
export const pairStart = () => call<string>("pair_start");
/** Sponsor: the QR to show above the words, or null when there is none. It changes; ask again on each `waiting` event. */
export const pairQr = () => call<PairQr | null>("pair_qr");
/** Joiner (no vault yet): looks for the sponsor showing `code`. */
export const pairJoin = (code: string) => call<void>("pair_join", { code });
/** "They match" (accept) with the master password, or "They don't match". `wrong_password` leaves the pairing open. */
export const pairConfirm = (accept: boolean, password: string) => call<void>("pair_confirm", { accept, password });
export const pairCancel = () => call<void>("pair_cancel");

// ---------------------------------------------------------------- settings
export const settingsGet = () => call<Settings>("settings_get");
export const settingsSet = (patch: Partial<Omit<Settings, "blockedSites">>) => call<Settings>("settings_set", { patch });
/** Adds an address or a domain to the blocked websites. Rejects `bad_request` with a sentence for people
 * ("Enter a website, like example.com.", "Already blocked.", "That's the most Keylet can hold."). */
export const blockedSiteAdd = (input: string) => call<Settings>("blocked_site_add", { input });
export const blockedSiteRemove = (site: string) => call<Settings>("blocked_site_remove", { site });
/** "Save account history" (ADR 0010 B): one setting for the whole vault, synced to every device. */
export const accountHistoryGet = () => call<boolean>("account_history_get");
export const accountHistorySet = (on: boolean) => call<boolean>("account_history_set", { on });

// ---------------------------------------------------------------- additions beyond the Step 3 list (window plumbing)
/** Answers a `pair-request` event. */
export const extPairRespond = (id: string, accept: boolean) => call<void>("ext_pair_respond", { id, accept });
/** Prompt events still waiting for an answer. A window is created when first shown, so it may load
 * after its prompt was sent: it replays these once its listeners are in place. */
export const pendingPrompts = () => call<{ event: string; payload: unknown }[]>("pending_prompts");
/** Answers a `passkey-confirm` event (the Windows passkey plugin asks before using a passkey). */
export const passkeyConfirmRespond = (id: string, accept: boolean) => call<void>("passkey_confirm_respond", { id, accept });
/** Answers a `passkey-choose` event with one option's `credentialId`, or `null` to cancel. */
export const passkeyChooseRespond = (id: string, credentialId: string | null) => call<void>("passkey_choose_respond", { id, credentialId });
/** Hides the Pocket window (Esc, after copy). */
export const hidePocket = () => call<void>("hide_pocket");
/** Shows and focuses the full window, optionally on a route such as "#/main". */
export const openMain = () => call<void>("open_main");
/** The "Keylet stays in the tray" hint was read: remembers that and hides the window. */
export const trayHintDone = () => call<void>("tray_hint_done");
/** True when the main window has a Mica backdrop (Windows 11) for the sidebar to show. */
export const windowMaterial = () => call<boolean>("window_material");

// ---------------------------------------------------------------- agents (ADR 0009)
export type AgentClientId = "claude_code" | "claude_desktop" | "cursor" | "other";
export interface AgentInfo { id: string; label: string; client: AgentClientId; createdMs: number; mayListAll: boolean; paused: boolean; connected: boolean }
export type AgentScopeId = "one_use" | "fifteen_minutes" | "session";
export interface AgentGrant {
  id: string; agentId: string; agentLabel: string; itemTitle: string; origin: string; scope: AgentScopeId;
  createdMs: number; expiresMs: number | null; password: boolean; totp: boolean;
}
export interface AgentsOverview { agents: AgentInfo[]; grants: AgentGrant[]; running: boolean; promise: string; strictPromise: string }
export interface AgentAudit { atMs: number; agentLabel: string; action: string; itemTitle: string; origin: string; detail: string }
/** What Connect shows: the exact config, and where it goes. Nothing is written until `agentConfigWrite`. */
export interface AgentConnect {
  agent: AgentInfo; clientName: string; snippet: string; claudeCommand: string | null; configPath: string; helper: string;
}
export interface AgentWritten { name: string; path: string }
/** The approval prompt. `purpose` and `clientName` are what the agent wrote: show them quoted, below the trusted fields. */
export interface AgentAccessPrompt {
  kind: "access"; id: string; agentLabel: string; clientName: string; itemTitle: string; username: string; origins: string[];
  purpose: string; wantsTotp: boolean; hasTotp: boolean; notices: Record<string, string>; deadlineMs: number;
}
export interface AgentConsentPrompt { kind: "consent"; id: string; agentLabel: string; clientName: string; deadlineMs: number }
/** Strict mode: the browser runs under automation, so every agent fill asks again. */
export interface AgentPresencePrompt { kind: "presence"; id: string; agentLabel: string; itemTitle: string; origin: string; strictPromise: string; deadlineMs: number }
export type AgentPrompt = AgentAccessPrompt | AgentConsentPrompt | AgentPresencePrompt;
export const agentsOverview = () => call<AgentsOverview>("agents_overview");
/** The encrypted activity log, newest first. */
export const agentsAudit = () => call<AgentAudit[]>("agents_audit");
export const agentConnect = (label: string, client: Exclude<AgentClientId, "other">) => call<AgentConnect>("agent_connect", { label, client });
export const agentConnectInfo = (agentId: string, client: Exclude<AgentClientId, "other">) => call<AgentConnect>("agent_connect_info", { agentId, client });
/** Adds the entry to the config file the person picked in the save dialog; the rest of the file is kept. */
export const agentConfigWrite = (agentId: string, client: Exclude<AgentClientId, "other">, path: string) => call<AgentWritten>("agent_config_write", { agentId, client, path });
export const agentDisconnect = (agentId: string) => call<void>("agent_disconnect", { agentId });
export const agentSetMayListAll = (agentId: string, allow: boolean) => call<void>("agent_set_may_list_all", { agentId, allow });
export const agentResume = (agentId: string) => call<void>("agent_resume", { agentId });
export const agentRevoke = (grantId: string) => call<void>("agent_revoke", { grantId });
export const agentClearLog = () => call<void>("agent_clear_log");
/** Answers an `agent-prompt`. An allow is confirmed with Windows Hello; `password_required` means ask for the master password
 * and send it as `password`. `wrong_password` leaves the prompt open. */
export const agentPromptRespond = (id: string, allow: boolean, choice: { origin?: string; scope?: AgentScopeId; totp?: boolean; password?: string } = {}) =>
  call<void>("agent_prompt_respond", { id, allow, ...choice });

// ---------------------------------------------------------------- events
export interface PairRequest { name: string; sas: string; id: string }
export interface PasskeyConfirm { id: string; rpId: string; userName: string }
export interface PasskeyChoose { id: string; rpId: string; options: { credentialId: string; userName: string }[] }
export const onPasskeyConfirm = (fn: (r: PasskeyConfirm) => void): Promise<UnlistenFn> => listen<PasskeyConfirm>("passkey-confirm", (e) => fn(e.payload));
export const onPasskeyChoose = (fn: (r: PasskeyChoose) => void): Promise<UnlistenFn> => listen<PasskeyChoose>("passkey-choose", (e) => fn(e.payload));
export const onVaultLocked = (fn: () => void): Promise<UnlistenFn> => listen("vault-locked", () => fn());
export const onVaultUnlocked = (fn: () => void): Promise<UnlistenFn> => listen("vault-unlocked", () => fn());
/** This device was removed from the vault and erased itself (ADR 0008). */
export const onVaultRemoved = (fn: () => void): Promise<UnlistenFn> => listen("vault-removed", () => fn());
/** The tray's "Lock all devices…" was chosen: ask the question. */
export const onLockAllRequest = (fn: () => void): Promise<UnlistenFn> => listen("lock-all-request", () => fn());
export const onPairRequest = (fn: (r: PairRequest) => void): Promise<UnlistenFn> => listen<PairRequest>("pair-request", (e) => fn(e.payload));
export const onSyncStatus = (fn: (s: SyncStatus) => void): Promise<UnlistenFn> => listen<SyncStatus>("sync-status", (e) => fn(e.payload));
/** A sync round brought in changes: reload the lists. */
export const onSyncChanged = (fn: () => void): Promise<UnlistenFn> => listen("sync-changed", () => fn());
/** The browser extension added or changed a login or passkey: reload the lists. */
export const onItemsChanged = (fn: () => void): Promise<UnlistenFn> => listen("items-changed", () => fn());
export const onPairProgress = (fn: (p: PairProgress) => void): Promise<UnlistenFn> => listen<PairProgress>("pair-progress", (e) => fn(e.payload));
/** The person closed the main window for the first time: show the hint, then call trayHintDone. */
export const onTrayHint = (fn: () => void): Promise<UnlistenFn> => listen("tray-hint", () => fn());
export const onPocketShown = (fn: () => void): Promise<UnlistenFn> => listen("pocket-shown", () => fn());
/** An agent asks the person (ADR 0009). The window that shows it answers with `agentPromptRespond`. */
export const onAgentPrompt = (fn: (p: AgentPrompt) => void): Promise<UnlistenFn> => listen<AgentPrompt>("agent-prompt", (e) => fn(e.payload));
/** A prompt went away without the person: answered elsewhere, timed out, the agent left or Keylet locked. */
export const onAgentPromptEnd = (fn: (id: string) => void): Promise<UnlistenFn> => listen<{ id: string }>("agent-prompt-end", (e) => fn(e.payload.id));
/** Agents, grants, connections or the activity log changed. */
export const onAgentsChanged = (fn: () => void): Promise<UnlistenFn> => listen("agents-changed", () => fn());

// ---------------------------------------------------------------- vault protection (ADR 0013 3e)
export const cutoverStatus = () => call<ProtectionStatus>("cutover_status");
/** The post-quantum device list (empty before the upgrade). */
export const chainDevices = () => call<ChainDevice[]>("chain_devices");
export const upgradePreview = () => call<ProtectionPreview>("upgrade_preview");
export const resetPreview = () => call<ProtectionPreview>("reset_preview");
/** Starts the upgrade for the confirmed devices (the preview's `invitees`). A list that changed meanwhile is `bad_request` with
 * a sentence to show (reload the preview); a wrong password is `wrong_password`. */
export const upgradeStart = (password: string, confirmed: string[]) => call<void>("upgrade_start", { password, confirmed });
/** "Reset vault keys": as `upgradeStart`. */
export const resetStart = (password: string, confirmed: string[]) => call<void>("reset_start", { password, confirmed });
/** 3g (O1): opens the waiting upgrade invite with the master password used before (`password` is the current one).
 * `wrong_password` when either is wrong. Neither is kept. */
export const openInviteEarlier = (password: string, earlier: string) => call<void>("open_invite_earlier", { password, earlier });
/** F6: "Continue" (`join` true) or "Don't join" (for good on this device). No password. `bad_request` when nothing waits. */
export const answerUnknownInvitees = (join: boolean) => call<void>("answer_unknown_invitees", { join });
/** F6b: "Remove this device" on the question (master password; `wrong_password`). `bad_request` when not offered. */
export const removeUnknownInvitee = (deviceId: string, password: string) =>
  call<void>("remove_unknown_invitee", { deviceId, password });
/** "Make a new Recovery Kit" for the upgraded vault, step 1 (checks the master password): the kit, once, for the screen. */
export const chainKitBegin = (password: string) => call<RecoveryKit>("chain_kit_begin", { password });
/** Step 2, after the person saved it: it becomes the upgraded vault's kit. */
export const chainKitCommit = () => call<void>("chain_kit_commit");
/** Cancel or close: nothing is stored. */
export const chainKitCancel = () => call<void>("chain_kit_cancel");
