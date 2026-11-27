// Thin typed client for extension pages (popup, inline menu, save bar).
import type {
  ActiveTabMatches, AnyRequest, CopyField, ItemInfo, ListItem, MatchItem, Response, SaveInfo, StateChanged, TotpInfo,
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
  const listener = (msg: unknown) => {
    if (msg && typeof msg === "object" && (msg as StateChanged).type === "stateChanged") cb((msg as StateChanged).state);
  };
  chrome.runtime.onMessage.addListener(listener);
  return () => chrome.runtime.onMessage.removeListener(listener);
}

export const popup = {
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

export const menu = {
  token: () => new URLSearchParams(location.search).get("t") ?? "",
  matches: (token: string) => call<{ items: MatchItem[] }>({ type: "menuMatches", token }),
  fill: (token: string, id: string) => call<Record<string, never>>({ type: "menuFill", token, id }),
};

export const savebar = {
  token: () => new URLSearchParams(location.search).get("t") ?? "",
  info: (token: string) => call<SaveInfo>({ type: "saveInfo", token }),
  commit: (token: string) => call<{ id: string }>({ type: "saveCommit", token }),
  dismiss: (token: string) => call<Record<string, never>>({ type: "saveDismiss", token }),
};

/** Used by content scripts. */
export const content = {
  openMenu: () => call<{ token: string }>({ type: "openMenu" }),
  saveOffer: (username: string, password: string) =>
    call<Record<string, never>>({ type: "saveOffer", username, password }),
};
