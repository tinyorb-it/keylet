// Thin typed client for extension pages (popup, inline menu, save bar).
import type {
  ActiveTabMatches, AnyRequest, CopyField, ItemInfo, ListItem, MatchItem, PasskeyInfo, PasskeyRow, Response, SaveInfo, StateChanged, TotpInfo,
  UiState,
} from "./types.ts";

export class ClientError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

async function call<T>(req: AnyRequest): Promise<T> {
  const res = (await chrome.runtime.sendMessage(req)) as Response<T> | undefined;
  if (!res) throw new ClientError("no_response");
  if (!res.ok) throw new ClientError(res.err);
  return res.data;
}

/** Subscribes to state broadcasts. Returns an unsubscribe function. */
export function onState(cb: (state: UiState) => void): () => void {
  if (override) return override.onState(cb);
  const listener = (msg: unknown) => {
    if (msg && typeof msg === "object" && (msg as StateChanged).type === "stateChanged") cb((msg as StateChanged).state);
  };
  chrome.runtime.onMessage.addListener(listener);
  return () => chrome.runtime.onMessage.removeListener(listener);
}

const realPopup = {
  getState: () => call<UiState>({ type: "getState" }),
  pair: () => call<UiState>({ type: "pair" }),
  launchApp: () => call<UiState>({ type: "launchApp" }),
  unlock: () => call<Record<string, never>>({ type: "unlock" }),
  list: (query?: string, cursor?: string) =>
    call<{ items: ListItem[]; next?: string }>({ type: "list", query, cursor }),
  item: (id: string) => call<ItemInfo>({ type: "item", id }),
  copy: (id: string, field: CopyField) => call<Record<string, never>>({ type: "copy", id, field }),
  totp: (id: string) => call<TotpInfo>({ type: "totp", id }),
  generate: () => call<{ password: string }>({ type: "generate" }),
  matchesForActiveTab: () => call<ActiveTabMatches>({ type: "matchesForActiveTab" }),
  fillActiveTab: (id: string, force = false) => call<Record<string, never>>({ type: "fillActiveTab", id, force }),
};

export type PopupApi = typeof realPopup;
export interface TestClient {
  popup: PopupApi;
  onState: (cb: (state: UiState) => void) => () => void;
}
let override: TestClient | null = null;
/** Used only by the dev harness bundle: swaps the background for a mock. */
export function setClientForTests(c: TestClient | null): void {
  override = c;
}
function through<K extends keyof PopupApi>(k: K): PopupApi[K] {
  return ((...args: unknown[]) => ((override?.popup ?? realPopup)[k] as (...a: unknown[]) => unknown)(...args)) as PopupApi[K];
}
export const popup: PopupApi = {
  getState: through("getState"),
  pair: through("pair"),
  launchApp: through("launchApp"),
  unlock: through("unlock"),
  list: through("list"),
  item: through("item"),
  copy: through("copy"),
  totp: through("totp"),
  generate: through("generate"),
  matchesForActiveTab: through("matchesForActiveTab"),
  fillActiveTab: through("fillActiveTab"),
};

export const menu = {
  token: () => new URLSearchParams(location.search).get("t") ?? "",
  matches: (token: string) => call<{ items: MatchItem[]; passkeys?: PasskeyRow[] }>({ type: "menuMatches", token }),
  passkey: (token: string, id: string) => call<Record<string, never>>({ type: "menuPasskey", token, id }),
  fill: (token: string, id: string) => call<Record<string, never>>({ type: "menuFill", token, id }),
  unlock: (token: string) => call<Record<string, never>>({ type: "menuUnlock", token }),
  launch: (token: string) => call<Record<string, never>>({ type: "menuLaunch", token }),
};

export const passkey = {
  token: () => new URLSearchParams(location.search).get("t") ?? "",
  info: (token: string) => call<PasskeyInfo>({ type: "pkInfo", token }),
  choose: (token: string, id?: string) => call<Record<string, never>>({ type: "pkChoose", token, id }),
  other: (token: string) => call<Record<string, never>>({ type: "pkOther", token }),
  cancel: (token: string) => call<Record<string, never>>({ type: "pkCancel", token }),
  unlock: (token: string) => call<Record<string, never>>({ type: "pkUnlock", token }),
  launch: (token: string) => call<Record<string, never>>({ type: "pkLaunch", token }),
};

export const savebar = {
  token: () => new URLSearchParams(location.search).get("t") ?? "",
  info: (token: string) => call<SaveInfo>({ type: "saveInfo", token }),
  commit: (token: string, username?: string) => call<{ id: string }>({ type: "saveCommit", token, username }),
  dismiss: (token: string) => call<Record<string, never>>({ type: "saveDismiss", token }),
};

/** Used by content scripts. */
export const content = {
  openMenu: () => call<{ token: string }>({ type: "openMenu" }),
  saveOffer: (username: string, password: string, signup?: boolean) =>
    call<Record<string, never>>({ type: "saveOffer", username, password, signup }),
};
