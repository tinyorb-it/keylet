import type { Outcome } from "./passkey/wire.ts";

// Shared types: UI state, the internal message API (extension pages <-> background), and app result shapes.

/** What the UI shows. "pairing" carries the 6-digit code ("123 456"). */
export type Phase = "noapp" | "unpaired" | "pairing" | "locked" | "ready";

export interface UiState {
  phase: Phase;
  /** Only while phase === "pairing" and after pair2 arrived. */
  sas?: string;
  /** Last pairing failure: "denied" | "busy" | "timeout" | "noapp" | "error". Cleared on the next pair. */
  pairError?: string;
  appVersion?: string;
  /** Label sent to the app's paired-browsers list. */
  browserName: string;
}

export interface MatchItem {
  id: string;
  title: string;
  username: string;
  has_totp: boolean;
  /** Only if the app's item ops expose it. */
  has_passkey?: boolean;
}
export interface ListItem {
  id: string;
  title: string;
  has_passkey?: boolean;
}
export interface ItemInfo {
  id: string;
  title: string;
  username: string;
  urls: string[];
  has_totp: boolean;
  has_passkey?: boolean;
}
/** A passkey Keylet can sign in with on this site (ADR 0006 §7). */
export interface PasskeyRow {
  item_id: string;
  title: string;
  user_name: string;
}
export interface TotpInfo {
  code: string;
  period: number;
  remaining: number;
}
export type CopyField = "username" | "password" | "totp";

export interface ActiveTabMatches {
  /** null when the tab is not http(s). */
  origin: string | null;
  secure: boolean;
  items: MatchItem[];
}

// ---- Requests from extension pages (popup) ----
export type PageRequest =
  | { type: "getState" }
  | { type: "pair" }
  | { type: "launchApp" }
  | { type: "unlock" }
  | { type: "list"; query?: string; cursor?: string }
  | { type: "item"; id: string }
  | { type: "copy"; id: string; field: CopyField }
  | { type: "totp"; id: string }
  | { type: "generate" }
  | { type: "matchesForActiveTab" }
  | { type: "fillActiveTab"; id: string; force?: boolean };

// ---- Requests from the inline menu iframe ----
export type MenuRequest =
  | { type: "menuMatches"; token: string }
  | { type: "menuFill"; token: string; id: string }
  | { type: "menuPasskey"; token: string; id: string }
  | { type: "menuUnlock"; token: string }
  | { type: "menuLaunch"; token: string };

// ---- Requests from content scripts ----
export type ContentRequest =
  | { type: "prefs" }
  | { type: "openMenu" }
  | { type: "saveOffer"; username: string; password: string; signup?: boolean }
  | { type: "rememberUser"; username: string }
  | { type: "recallUser" }
  | { type: "passkeyCreate" | "passkeyGet"; rid: string; options: unknown; mediation: string }
  | { type: "passkeyAbort"; rid: string };

// ---- Requests from the passkey prompt iframe ----
export type PasskeyPromptRequest =
  | { type: "pkInfo"; token: string }
  | { type: "pkChoose"; token: string; id?: string }
  | { type: "pkOther"; token: string }
  | { type: "pkCancel"; token: string }
  | { type: "pkUnlock"; token: string }
  | { type: "pkLaunch"; token: string };

/** What the prompt shows. */
export interface PasskeyInfo {
  kind: "create" | "get";
  view: "ready" | "locked" | "noapp" | "empty";
  /** RP ID. */
  host: string;
  rpName?: string;
  userName?: string;
  candidates: PasskeyRow[];
}

// ---- Requests from the save bar iframe ----
export type SaveBarRequest =
  | { type: "saveInfo"; token: string }
  | { type: "saveCommit"; token: string; /** The name as the user left it in the bar. */ username?: string }
  | { type: "saveDismiss"; token: string };

export type AnyRequest = PageRequest | MenuRequest | ContentRequest | SaveBarRequest | PasskeyPromptRequest;

export type Response<T> = { ok: true; data: T } | { ok: false; err: string };

/** Broadcast by the background to extension pages. */
export interface StateChanged {
  type: "stateChanged";
  state: UiState;
}

/** Background -> content script. */
export type ToContent =
  | { type: "fill"; origin: string; username: string; password: string; totp?: string }
  | { type: "showSavebar"; token: string }
  | { type: "showPasskey"; token: string }
  | { type: "closePasskey"; token: string }
  | { type: "passkeyDone"; rid: string; outcome: Outcome };

export interface SaveInfo {
  state: "new" | "changed";
  /** A new account: the bar says "Save new login". */
  signup?: boolean;
  username: string;
  host: string;
}
