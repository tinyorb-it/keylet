// MV3 service worker. Owns the native port, pairing, the sealed session (ADR 0006) and the internal message API.
// Secrets: only the fill/save paths touch them, in memory, and never log them.
import {
  Handshake, SessionError, b64u, beginHandshake, formatSas, loadStaticKey, openFrame, pairSas, randomBytes, sealFrame,
  unb64u,
} from "./crypto.ts";
import type { Session, StaticKey } from "./crypto.ts";
import { PkError, createPasskeyBg } from "./passkey-bg.ts";
import { createActiveSiteReporter, siteTitle } from "./activesite.ts";
import type { Site } from "./activesite.ts";
import { sameSite } from "./site.ts";
import { DEFAULT_PREFS, pagePrefs, parsePrefs } from "./prefs.ts";
import type { Prefs } from "./prefs.ts";
import { createStepUsers } from "./userstep.ts";
import { createAgentBg, inspectPage, judge } from "./agent-bg.ts";
import type {
  ActiveTabMatches, AnyRequest, CopyField, ListItem, MatchItem, Phase, Response, SaveInfo, StateChanged, ToContent,
  UiState, ItemInfo, TotpInfo,
} from "./types.ts";

const HOST = "app.keylet.nm";
const REQ_TIMEOUT = 10_000;
const PAIR_TIMEOUT = 120_000;
const TOKEN_TTL = 5 * 60_000;
const APP_PK_KEY = "appPk";

class BgError extends Error {
  constructor(
    readonly code: string,
    readonly security = false,
  ) {
    super(code);
  }
}

// ---------------------------------------------------------------- state
let port: chrome.runtime.Port | null = null;
let hostMissing = false;
let appUp: boolean | null = null;
let session: Session | null = null;
let sessionPromise: Promise<Session> | null = null;
let locked: boolean | null = null;
let appVersion: string | undefined;
let appPkCache: string | null | undefined; // undefined = not loaded
let pairing = false;
let pairSasText: string | undefined;
let pairError: string | undefined;
let lastBroadcast = "";

function browserName(): string {
  const brands = (navigator as unknown as { userAgentData?: { brands?: { brand: string }[] } }).userAgentData?.brands;
  let name = "Browser";
  if (Array.isArray(brands)) {
    const real = brands.map((b) => b.brand).filter((b) => b && !/not.?a.?brand/i.test(b));
    const specific = real.find((b) => !/^(chromium|google chrome)$/i.test(b));
    name = specific ?? (real.includes("Google Chrome") ? "Chrome" : "Browser");
  }
  // eslint-disable-next-line no-control-regex
  name = name.replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim().slice(0, 40);
  return name || "Browser";
}

function phase(): Phase {
  if (hostMissing || appUp === false || (appUp === null && locked === null && !pairing)) return "noapp";
  if (pairing) return "pairing";
  if (!appPkCache) return "unpaired";
  return locked === false ? "ready" : "locked";
}
function uiState(): UiState {
  const s: UiState = { phase: phase(), browserName: browserName() };
  if (pairing && pairSasText) s.sas = pairSasText;
  if (pairError) s.pairError = pairError;
  if (appVersion) s.appVersion = appVersion;
  return s;
}
function broadcast(): void {
  const state = uiState();
  const key = JSON.stringify(state);
  if (key === lastBroadcast) return;
  lastBroadcast = key;
  const msg: StateChanged = { type: "stateChanged", state };
  chrome.runtime.sendMessage(msg).catch(() => {}); // no listener open is normal
}

async function getAppPk(): Promise<string | null> {
  if (appPkCache === undefined) {
    const r = await chrome.storage.local.get(APP_PK_KEY);
    appPkCache = typeof r[APP_PK_KEY] === "string" ? (r[APP_PK_KEY] as string) : null;
  }
  return appPkCache;
}
async function setAppPk(pk: string | null): Promise<void> {
  appPkCache = pk;
  if (pk) await chrome.storage.local.set({ [APP_PK_KEY]: pk });
  else await chrome.storage.local.remove(APP_PK_KEY);
}

// ---------------------------------------------------------------- native port
interface HostMsg {
  t?: string;
  [k: string]: unknown;
}
interface Waiter {
  types: string[];
  resolve: (m: HostMsg) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}
const waiters: Waiter[] = [];
const pendingReq = new Map<number, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }>();
let nextId = 1;

function failAll(err: BgError): void {
  for (const w of waiters.splice(0)) {
    clearTimeout(w.timer);
    w.reject(err);
  }
  for (const [id, p] of pendingReq) {
    clearTimeout(p.timer);
    p.reject(err);
    pendingReq.delete(id);
  }
}

function expect(types: string[], ms: number): Promise<HostMsg> {
  return new Promise((resolve, reject) => {
    const w: Waiter = {
      types,
      resolve,
      reject,
      timer: setTimeout(() => {
        const i = waiters.indexOf(w);
        if (i >= 0) waiters.splice(i, 1);
        reject(new BgError("timeout"));
      }, ms),
    };
    waiters.push(w);
  });
}

function dropConnection(): void {
  const p = port;
  port = null;
  session = null;
  sessionPromise = null;
  appUp = null;
  try {
    p?.disconnect();
  } catch {
    /* already gone */
  }
}

function ensurePort(): chrome.runtime.Port {
  if (port) return port;
  const p = chrome.runtime.connectNative(HOST);
  port = p;
  hostMissing = false;
  p.onMessage.addListener((m: unknown) => onHostMessage(p, m));
  p.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError?.message ?? "";
    if (port !== p) return;
    const hadSession = session !== null;
    port = null;
    session = null;
    sessionPromise = null;
    appUp = null;
    if (/not found|forbidden|not allowed/i.test(err)) hostMissing = true;
    failAll(new BgError(hostMissing ? "noapp" : "disconnected"));
    broadcast();
    // The app closes sessions when it locks (and when it quits): reconnect once to learn which.
    if (hadSession && !hostMissing) setTimeout(() => void refresh(), 500);
  });
  return p;
}

function send(msg: object): void {
  ensurePort().postMessage(msg);
}

function onHostMessage(p: chrome.runtime.Port, raw: unknown): void {
  if (p !== port || !raw || typeof raw !== "object") return;
  const m = raw as HostMsg;
  switch (m.t) {
    case "noapp":
      appUp = false;
      session = null;
      sessionPromise = null;
      failAll(new BgError("noapp"));
      broadcast();
      return;
    case "closed":
      // The app ended the connection (lock, quit, restart). Drop the session and look again: a restarted app
      // needs a fresh handshake, a quit one answers noapp.
      session = null;
      sessionPromise = null;
      failAll(new BgError("disconnected"));
      setTimeout(() => void refresh(), 300);
      return;
    case "m":
      void onFrame(m as unknown as { t: "m"; d: string });
      return;
    case "pong":
    case "launched":
    case "pair2":
    case "pair3":
    case "busy":
    case "open2":
    case "unpaired": {
      const i = waiters.findIndex((w) => w.types.includes(m.t as string));
      if (i >= 0) {
        const [w] = waiters.splice(i, 1);
        clearTimeout(w!.timer);
        w!.resolve(m);
      }
      return;
    }
    default:
      // Unknown t closes the connection (ADR 3).
      dropConnection();
      failAll(new BgError("disconnected"));
      broadcast();
  }
}

async function onFrame(frame: { t: "m"; d: string }): Promise<void> {
  const s = session;
  if (!s) return;
  let msg: unknown;
  try {
    msg = await openFrame(s, frame);
  } catch {
    if (session === s) {
      dropConnection();
      failAll(new BgError("session"));
      broadcast();
    }
    return;
  }
  if (!msg || typeof msg !== "object") return;
  const o = msg as Record<string, unknown>;
  if (typeof o.ev === "string") {
    if (o.ev === "locked") locked = true;
    else if (o.ev === "unlocked") locked = false;
    else if (o.ev === "prefs") {
      void fetchPrefs().catch(() => {});
      return;
    } else if (o.ev === "fill") {
      if (typeof o.item_id === "string" && typeof o.origin === "string") void onFillEvent(o.item_id, o.origin);
      return;
    } else if (o.ev === "agent") {
      agentBg.onEvent(o);
      return;
    }
    broadcast();
    return;
  }
  if (typeof o.id === "number") {
    const p = pendingReq.get(o.id);
    if (!p) return;
    pendingReq.delete(o.id);
    clearTimeout(p.timer);
    if (o.ok === true) p.resolve(o);
    else p.reject(new BgError(typeof o.err === "string" ? o.err : "error", o.security === true));
  }
}

// ---------------------------------------------------------------- owner preferences (blocked sites, inline list)
const PREFS_KEY = "prefs";
const PREFS_RETRY_MS = 60_000;
let prefs: Prefs | null = null;
let prefsFailedAt = 0;
let prefsLoading: Promise<void> | null = null;

/** Asks the app for Settings › Autofill. `prefs` works while the vault is locked. Needs an open session. */
async function fetchPrefs(): Promise<void> {
  prefs = parsePrefs(await sendRequest("prefs", {}, REQ_TIMEOUT));
  // Memory only (cleared when the browser closes), so a service-worker restart keeps them. Not secrets.
  chrome.storage.session.set({ [PREFS_KEY]: prefs }).catch(() => {});
}

/** What the owner chose: from memory, else from `storage.session`, else from the app (once a minute at most). */
async function currentPrefs(): Promise<Prefs> {
  if (prefs) return prefs;
  try {
    const kept = (await chrome.storage.session.get(PREFS_KEY))[PREFS_KEY];
    if (kept) return (prefs = parsePrefs(kept));
  } catch {
    /* no session storage: ask the app */
  }
  if (Date.now() - prefsFailedAt > PREFS_RETRY_MS) {
    // Every frame of every page asks at once; they share one question.
    prefsLoading ??= ensureSession()
      .then(() => undefined)
      .catch(() => {
        prefsFailedAt = Date.now();
      })
      .finally(() => {
        prefsLoading = null;
      });
    await prefsLoading;
  }
  return prefs ?? DEFAULT_PREFS;
}

/** What a page may show: no icon, list or save offer on a blocked site (the frame's host or the tab's). */
async function pageSettings(frameOrigin: string, topOrigin: string): Promise<{ off: boolean; list: boolean }> {
  return pagePrefs(await currentPrefs(), [new URL(frameOrigin).hostname, new URL(topOrigin).hostname]);
}

// ---------------------------------------------------------------- app reachability, pairing, session
async function ensureApp(): Promise<void> {
  if (port && appUp === true) return;
  ensurePort();
  const reply = expect(["pong"], REQ_TIMEOUT);
  send({ t: "ping" });
  const m = await reply;
  appUp = m.app === true;
  broadcast();
  if (!appUp) throw new BgError("noapp");
}

async function launchApp(): Promise<void> {
  ensurePort();
  const reply = expect(["launched"], REQ_TIMEOUT);
  send({ t: "launch" });
  await reply;
  for (let i = 0; i < 20; i++) {
    appUp = null;
    try {
      await ensureApp();
      return;
    } catch (e) {
      if (!(e instanceof BgError) || (e.code !== "noapp" && e.code !== "timeout")) throw e;
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

async function startPairing(): Promise<void> {
  if (pairing) return;
  pairError = undefined;
  try {
    await ensureApp();
  } catch {
    pairError = "noapp";
    broadcast();
    return;
  }
  pairing = true;
  pairSasText = undefined;
  broadcast();
  void (async () => {
    try {
      const key: StaticKey = await loadStaticKey();
      const nE = randomBytes(16);
      const r2 = expect(["pair2", "busy"], REQ_TIMEOUT);
      send({ t: "pair1", v: 1, ext_pk: b64u(key.publicRaw), n_e: b64u(nE), name: browserName() });
      const m2 = await r2;
      if (m2.t === "busy") throw new BgError("busy");
      if (typeof m2.app_pk !== "string" || typeof m2.n_a !== "string") throw new BgError("error");
      const aPk = unb64u(m2.app_pk);
      const nA = unb64u(m2.n_a);
      if (aPk.length !== 32 || nA.length !== 16) throw new BgError("error");
      const sas = await pairSas(key.privateKey, key.publicRaw, aPk, nE, nA);
      pairSasText = formatSas(sas);
      broadcast();
      const m3 = await expect(["pair3"], PAIR_TIMEOUT);
      if (m3.ok !== true) throw new BgError("denied");
      await setAppPk(m2.app_pk);
      locked = null;
    } catch (e) {
      pairError = e instanceof BgError && e.code !== "disconnected" ? e.code : "error";
    } finally {
      pairing = false;
      pairSasText = undefined;
      broadcast();
    }
    if (!pairError) void refresh();
  })();
}

function ensureSession(): Promise<Session> {
  if (session && !session.poisoned) return Promise.resolve(session);
  if (sessionPromise) return sessionPromise;
  const p = (async () => {
    await ensureApp();
    const pk = await getAppPk();
    if (!pk) {
      broadcast();
      throw new BgError("unpaired");
    }
    const key = await loadStaticKey();
    const hs: Handshake = await beginHandshake(key, unb64u(pk));
    const reply = expect(["open2", "unpaired"], REQ_TIMEOUT);
    send(hs.message);
    const m = await reply;
    if (m.t === "unpaired") {
      await setAppPk(null);
      dropConnection();
      broadcast();
      throw new BgError("unpaired");
    }
    let s: Session;
    try {
      s = await hs.finish(m as unknown as { t: "open2"; eph: string; conf: string });
    } catch (e) {
      dropConnection();
      throw new BgError(e instanceof SessionError ? "session" : "error");
    }
    session = s;
    // First sealed message (counter 0) proves we hold e_s; ask for status.
    const st = await sendRequest("status", {}, REQ_TIMEOUT);
    locked = st.locked === true;
    if (typeof st.app_version === "string") appVersion = st.app_version;
    await fetchPrefs().catch(() => {}); // an older app has no `prefs`: keep what we have
    broadcast();
    siteReporter.resend(); // the app knows nothing of the current tab yet (ADR 0006 §8)
    return s;
  })();
  sessionPromise = p;
  const clear = () => {
    if (sessionPromise === p) sessionPromise = null;
  };
  p.then(clear, clear);
  return p;
}

async function sendRequest(op: string, args: Record<string, unknown>, timeout: number): Promise<Record<string, unknown>> {
  const s = session;
  if (!s) throw new BgError("disconnected");
  const id = nextId++;
  const result = new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingReq.delete(id);
      reject(new BgError("timeout"));
    }, timeout);
    pendingReq.set(id, { resolve, reject, timer });
  });
  result.catch(() => {});
  try {
    send({ ...(await sealFrame(s, { id, op, ...args })) });
  } catch {
    const p = pendingReq.get(id);
    if (p) clearTimeout(p.timer);
    pendingReq.delete(id);
    dropConnection();
    throw new BgError("session");
  }
  try {
    return await result;
  } catch (e) {
    if (e instanceof BgError && e.code === "locked") {
      locked = true;
      broadcast();
    }
    throw e;
  }
}

async function request(op: string, args: Record<string, unknown> = {}, timeout = REQ_TIMEOUT): Promise<Record<string, unknown>> {
  await ensureSession();
  return sendRequest(op, args, timeout);
}

let refreshing: Promise<void> | null = null;
function refresh(): Promise<void> {
  refreshing ??= (async () => {
    try {
      await ensureSession();
    } catch {
      /* the state says why */
    }
    broadcast();
  })().finally(() => {
    refreshing = null;
  });
  return refreshing;
}

// ---------------------------------------------------------------- origins and senders
function originOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : null;
  } catch {
    return null;
  }
}
/** Extension pages are classified by sender id + scheme, never by a static host (use_dynamic_url gives per-load hosts). */
function extPath(sender: chrome.runtime.MessageSender): string | null {
  if (sender.id !== chrome.runtime.id || !sender.url) return null;
  try {
    const u = new URL(sender.url);
    return u.protocol === "chrome-extension:" ? u.pathname : null;
  } catch {
    return null;
  }
}
type Kind = "page" | "menu" | "savebar" | "passkey" | "content" | null;
function senderKind(sender: chrome.runtime.MessageSender): Kind {
  if (sender.id !== chrome.runtime.id) return null;
  const path = extPath(sender);
  if (path !== null) {
    if (sender.tab) {
      if (path === "/menu.html") return "menu";
      if (path === "/savebar.html") return "savebar";
      if (path === "/passkey.html") return "passkey";
      // The popup opened as its own tab (not web-accessible, so no site can frame it): a page, top frame only.
      if (path === "/popup.html" && sender.frameId === 0 && sender.tab.url && extPath({ ...sender, url: sender.tab.url }) === "/popup.html")
        return "page";
      return null;
    }
    return "page";
  }
  if (sender.tab && typeof sender.tab.id === "number" && sender.url && originOf(sender.url)) return "content";
  return null;
}

async function activeTab(): Promise<{ id: number; origin: string | null }> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || typeof tab.id !== "number") throw new BgError("no_tab");
  return { id: tab.id, origin: originOf(tab.url) };
}

function str(v: unknown, max = 4096): string {
  if (typeof v !== "string" || v.length > max) throw new BgError("bad_request");
  return v;
}

// ---------------------------------------------------------------- fill
async function fillRequest(id: string, origin: string, frameOrigin: string, force: boolean): Promise<ToContent> {
  const r = await request("fill", { item_id: id, origin, frame_origin: frameOrigin, ...(force ? { force: true } : {}) });
  const out: ToContent = { type: "fill", origin: frameOrigin, username: String(r.username ?? ""), password: String(r.password ?? "") };
  if (typeof r.totp === "string") out.totp = r.totp;
  return out;
}
async function deliverFill(tabId: number, frameId: number, msg: ToContent): Promise<void> {
  try {
    await chrome.tabs.sendMessage(tabId, msg, { frameId });
  } catch {
    throw new BgError("no_page");
  }
}

// ---------------------------------------------------------------- passkeys (ADR 0006 §7)
const passkeys_ = createPasskeyBg({
  request: (op, args, timeout) => request(op, args, timeout),
  phase,
  refresh,
  newToken,
  sendToFrame: (tabId, frameId, msg) => chrome.tabs.sendMessage(tabId, msg, { frameId }).then(() => {}),
  launchApp,
});
// A navigation or a closed tab ends every passkey request of the old page.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === "loading" && info.url) passkeys_.clearTab(tabId);
});
// Usernames typed on a login's first step, kept per tab and site (memory only, see userstep.ts).
const stepUsers = createStepUsers(sameSite);
chrome.tabs.onRemoved.addListener((tabId) => {
  passkeys_.clearTab(tabId);
  stepUsers.forget(tabId);
});
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.url) stepUsers.navigated(tabId, originOf(info.url));
});

// ---------------------------------------------------------------- active site (ADR 0006 §8)
async function currentSite(): Promise<Site> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const win = await chrome.windows.getLastFocused().catch(() => null);
  const focused = win?.focused === true;
  // Private windows and non-web pages report no origin (and no title).
  const origin = !tab || tab.incognito ? null : originOf(tab.url);
  return { origin, focused, title: siteTitle(tab?.title, origin) };
}
const siteReporter = createActiveSiteReporter({
  compute: currentSite,
  send: async (site) => {
    if (!session) return false;
    try {
      await sendRequest("active_site", { origin: site.origin, focused: site.focused, title: site.title }, REQ_TIMEOUT);
    } catch {
      /* an older app without the op, or locked: the next change retries */
    }
    return true;
  },
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
});
chrome.tabs.onActivated.addListener(() => siteReporter.schedule());
chrome.tabs.onUpdated.addListener((_id, info, tab) => {
  if (tab.active && (info.url !== undefined || info.title !== undefined || info.status === "complete")) siteReporter.schedule();
});
chrome.windows.onFocusChanged.addListener(() => siteReporter.schedule()); // WINDOW_ID_NONE reads back as focused:false

/** The app asked to fill this login on the site it reported (menu bar "Fill in {browser}"). */
async function onFillEvent(itemId: string, origin: string): Promise<void> {
  try {
    const site = await currentSite();
    if (!site.focused || !site.origin || site.origin !== origin) return; // the tab moved on: ignore
    const tab = await activeTab();
    if (tab.origin !== origin) return;
    const msg = await fillRequest(itemId, origin, origin, false);
    await deliverFill(tab.id, 0, msg);
  } catch {
    /* nothing to fill into */
  }
}

// ---------------------------------------------------------------- Agent Bridge fills (ADR 0009, agent-bg.ts)
const agentBg = createAgentBg({
  request: (op, args) => sendRequest(op, args, REQ_TIMEOUT),
  async tabsOn(origin) {
    const tabs = await chrome.tabs.query({ active: true });
    const win = await chrome.windows.getLastFocused().catch(() => null);
    return tabs
      .filter((t) => typeof t.id === "number" && !t.incognito && originOf(t.url) === origin)
      .sort((a, b) => Number(b.windowId === win?.id) - Number(a.windowId === win?.id))
      .map((t) => t.id!);
  },
  async inspect(tabId, origin, kind) {
    const [r] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, func: inspectPage, args: [kind] });
    if (!r || !r.result || typeof r.documentId !== "string") return null;
    return { ...judge(origin, r.result), documentId: r.documentId };
  },
  async deliver(tabId, documentId, msg) {
    const r = (await chrome.tabs.sendMessage(tabId, msg, { documentId })) as { ok?: boolean } | undefined;
    return r?.ok === true;
  },
});

// ---------------------------------------------------------------- tokens
interface MenuToken {
  tabId: number;
  frameId: number;
  frameOrigin: string;
  topOrigin: string;
  expires: number;
}
interface SaveToken {
  tabId: number;
  origin: string;
  username: string;
  password: string;
  state: "new" | "changed";
  signup: boolean;
  id?: string;
  expires: number;
  /** The sign-in usually navigates away: re-show the bar when the next page on the same origin loads (until this time). */
  reshowUntil: number;
}
const menuTokens = new Map<string, MenuToken>();
const saveTokens = new Map<string, SaveToken>();

function sweep(): void {
  const now = Date.now();
  for (const [k, v] of menuTokens) if (v.expires < now) menuTokens.delete(k);
  for (const [k, v] of saveTokens) if (v.expires < now) dropSave(k);
}
/** Overwrites the held password before the token goes away. */
function dropSave(k: string): void {
  const v = saveTokens.get(k);
  if (v) v.password = "";
  saveTokens.delete(k);
}
const SAVE_RESHOW_MS = 20_000;
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status !== "complete") return;
  const origin = originOf(tab.url);
  const now = Date.now();
  for (const [k, v] of saveTokens) {
    if (v.tabId !== tabId || now > v.reshowUntil) continue;
    if (!origin || !sameSite(origin, v.origin)) {
      dropSave(k); // left the site: no offer on another origin
      continue;
    }
    const msg: ToContent = { type: "showSavebar", token: k };
    const send = () => chrome.tabs.sendMessage(tabId, msg, { frameId: 0 });
    void send().catch(() => setTimeout(() => void send().catch(() => {}), 700)); // content.js may not be in yet
  }
});
function newToken(): string {
  return b64u(randomBytes(16));
}
function menuToken(token: string, sender: chrome.runtime.MessageSender): MenuToken {
  sweep();
  const t = menuTokens.get(str(token, 64));
  if (!t || sender.tab?.id !== t.tabId) throw new BgError("denied");
  return t;
}
function saveToken(token: string, sender: chrome.runtime.MessageSender): SaveToken {
  sweep();
  const t = saveTokens.get(str(token, 64));
  if (!t || sender.tab?.id !== t.tabId) throw new BgError("denied");
  return t;
}

// ---------------------------------------------------------------- handlers
const FIELDS: CopyField[] = ["username", "password", "totp"];

async function handlePage(req: AnyRequest): Promise<unknown> {
  switch (req.type) {
    case "getState":
      await refresh();
      return uiState();
    case "pair":
      await startPairing();
      return uiState();
    case "launchApp":
      await launchApp().catch(() => {});
      await refresh();
      return uiState();
    case "unlock":
      await request("unlock");
      return {};
    case "list": {
      const args: Record<string, unknown> = {};
      if (req.query !== undefined) args.query = str(req.query, 256);
      if (req.cursor !== undefined) args.cursor = str(req.cursor, 256);
      const r = await request("list", args);
      return { items: r.items as ListItem[], next: r.next as string | undefined };
    }
    case "item": {
      const r = await request("item", { item_id: str(req.id, 128) });
      const { id: _i, ok: _o, item_id: _x, ...rest } = r;
      return { id: req.id, ...rest } as unknown as ItemInfo;
    }
    case "copy": {
      if (!FIELDS.includes(req.field)) throw new BgError("bad_request");
      await request("copy", { item_id: str(req.id, 128), field: req.field });
      return {};
    }
    case "totp": {
      const r = await request("totp", { item_id: str(req.id, 128) });
      return { code: r.code, period: r.period, remaining: r.remaining } as TotpInfo;
    }
    case "generate": {
      const r = await request("generate");
      return { password: r.password as string };
    }
    case "matchesForActiveTab": {
      const tab = await activeTab();
      if (!tab.origin) return { origin: null, secure: false, items: [] } satisfies ActiveTabMatches;
      const r = await request("matches", { origin: tab.origin });
      return { origin: tab.origin, secure: tab.origin.startsWith("https:"), items: r.items as MatchItem[] } satisfies ActiveTabMatches;
    }
    case "fillActiveTab": {
      const tab = await activeTab();
      if (!tab.origin) throw new BgError("bad_request");
      const force = req.force === true && tab.origin.startsWith("https:"); // http is never forced
      const msg = await fillRequest(str(req.id, 128), tab.origin, tab.origin, force);
      await deliverFill(tab.id, 0, msg);
      return {};
    }
    default:
      throw new BgError("bad_request");
  }
}

async function handleMenu(req: AnyRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (req.type) {
    case "menuMatches": {
      const t = menuToken(req.token, sender);
      const [r, passkeys] = await Promise.all([request("matches", { origin: t.frameOrigin }), passkeys_.menuPasskeys(t.tabId, t.frameId)]);
      return { items: r.items as MatchItem[], passkeys };
    }
    case "menuPasskey": {
      const t = menuToken(req.token, sender);
      await passkeys_.menuChoose(t.tabId, t.frameId, str(req.id, 128));
      menuTokens.delete(req.token);
      return {};
    }
    case "menuFill": {
      const t = menuToken(req.token, sender);
      const msg = await fillRequest(str(req.id, 128), t.topOrigin, t.frameOrigin, false);
      await deliverFill(t.tabId, t.frameId, msg);
      menuTokens.delete(req.token);
      return {};
    }
    case "menuUnlock": {
      menuToken(req.token, sender);
      await request("unlock");
      return {};
    }
    case "menuLaunch": {
      menuToken(req.token, sender);
      await launchApp().catch(() => {});
      await refresh();
      return {};
    }
    default:
      throw new BgError("bad_request");
  }
}

async function handleContent(req: AnyRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const tab = sender.tab!;
  const topOrigin = originOf(tab.url);
  const frameOrigin = originOf(sender.origin ?? sender.url);
  if (!topOrigin || !frameOrigin) throw new BgError("bad_request");
  switch (req.type) {
    case "prefs":
      return pageSettings(frameOrigin, topOrigin);
    case "openMenu": {
      if ((await pageSettings(frameOrigin, topOrigin)).off) throw new BgError("denied");
      sweep();
      const token = newToken();
      menuTokens.set(token, {
        tabId: tab.id!,
        frameId: sender.frameId ?? 0,
        frameOrigin,
        topOrigin,
        expires: Date.now() + TOKEN_TTL,
      });
      return { token };
    }
    case "rememberUser": {
      if (!sameSite(frameOrigin, topOrigin)) throw new BgError("denied");
      stepUsers.remember(tab.id!, frameOrigin, str(req.username, 1024));
      return {};
    }
    case "recallUser": {
      if (!sameSite(frameOrigin, topOrigin)) throw new BgError("denied");
      return { username: stepUsers.recall(tab.id!, frameOrigin) };
    }
    case "saveOffer": {
      if (!sameSite(frameOrigin, topOrigin)) throw new BgError("denied"); // the top frame or a same-site frame only
      const username = str(req.username, 1024);
      const password = str(req.password, 4096);
      if (!password) throw new BgError("bad_request");
      if ((await pageSettings(frameOrigin, topOrigin)).off) return {}; // blocked site: never offer to save
      if (phase() !== "ready") return {};
      const r = await request("save_check", { origin: frameOrigin, username, password });
      const state = r.state;
      if (state !== "new" && state !== "changed") return {};
      sweep();
      for (const [k, v] of saveTokens) if (v.tabId === tab.id) dropSave(k); // one offer per tab
      const token = newToken();
      saveTokens.set(token, {
        tabId: tab.id!,
        origin: frameOrigin,
        username,
        password,
        state,
        signup: req.signup === true,
        id: typeof r.item_id === "string" ? r.item_id : undefined,
        expires: Date.now() + TOKEN_TTL,
        reshowUntil: Date.now() + SAVE_RESHOW_MS,
      });
      setTimeout(() => dropSave(token), TOKEN_TTL + 50);
      const msg: ToContent = { type: "showSavebar", token };
      // A failure here is normal while the page navigates after the submit; the onUpdated listener re-shows it.
      await chrome.tabs.sendMessage(tab.id!, msg, { frameId: 0 }).catch(() => {});
      return {};
    }
    case "passkeyCreate":
    case "passkeyGet":
    case "passkeyAbort":
      return passkeys_.content(req, tab.id!, sender.frameId ?? 0, frameOrigin, topOrigin);
    default:
      throw new BgError("bad_request");
  }
}

async function handlePasskey(req: AnyRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (req.type) {
    case "pkInfo":
      return passkeys_.info(passkeys_.prompt(req.token, sender.tab?.id, sender.frameId));
    case "pkChoose":
      return passkeys_.choose(passkeys_.prompt(req.token, sender.tab?.id, sender.frameId), req.id);
    case "pkOther":
      return passkeys_.other(passkeys_.prompt(req.token, sender.tab?.id, sender.frameId));
    case "pkCancel":
      return passkeys_.cancel(passkeys_.prompt(req.token, sender.tab?.id, sender.frameId));
    case "pkUnlock":
      passkeys_.prompt(req.token, sender.tab?.id, sender.frameId);
      return passkeys_.unlock();
    case "pkLaunch":
      passkeys_.prompt(req.token, sender.tab?.id, sender.frameId);
      return passkeys_.launch();
    default:
      throw new BgError("bad_request");
  }
}

async function handleSaveBar(req: AnyRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (req.type) {
    case "saveInfo": {
      const t = saveToken(req.token, sender);
      return { state: t.state, signup: t.signup, username: t.username, host: new URL(t.origin).host } satisfies SaveInfo;
    }
    case "saveCommit": {
      const t = saveToken(req.token, sender);
      saveTokens.delete(req.token);
      let username = t.username;
      let state = t.state;
      let id = t.id;
      // The user may have corrected the username in the bar: ask the app again what saving it means.
      const edited = typeof req.username === "string" ? str(req.username, 1024).trim() : username;
      if (edited !== username) {
        username = edited;
        const c = await request("save_check", { origin: t.origin, username, password: t.password });
        if (c.state === "same") {
          t.password = "";
          return { id: typeof c.item_id === "string" ? c.item_id : "" };
        }
        if (c.state !== "new" && c.state !== "changed") throw new BgError("bad_request");
        state = c.state;
        id = typeof c.item_id === "string" ? c.item_id : undefined;
      }
      const args: Record<string, unknown> = { origin: t.origin, username, password: t.password };
      if (state === "changed" && id) args.item_id = id;
      const r = await request("save_commit", args);
      t.password = "";
      stepUsers.forget(t.tabId);
      return { id: r.item_id as string };
    }
    case "saveDismiss": {
      const t = saveToken(req.token, sender);
      t.password = "";
      saveTokens.delete(req.token);
      return {};
    }
    default:
      throw new BgError("bad_request");
  }
}

const PAGE_TYPES = new Set(["getState", "pair", "launchApp", "unlock", "list", "item", "copy", "totp", "generate", "matchesForActiveTab", "fillActiveTab"]);
const MENU_TYPES = new Set(["menuMatches", "menuFill", "menuPasskey", "menuUnlock", "menuLaunch"]);
const CONTENT_TYPES = new Set(["prefs", "openMenu", "rememberUser", "recallUser", "saveOffer", "passkeyCreate", "passkeyGet", "passkeyAbort"]);
const PASSKEY_TYPES = new Set(["pkInfo", "pkChoose", "pkOther", "pkCancel", "pkUnlock", "pkLaunch"]);
const SAVEBAR_TYPES = new Set(["saveInfo", "saveCommit", "saveDismiss"]);

chrome.runtime.onMessage.addListener((raw: unknown, sender, sendResponse: (r: Response<unknown>) => void) => {
  if (!raw || typeof raw !== "object" || typeof (raw as { type?: unknown }).type !== "string") return false;
  const req = raw as AnyRequest;
  const kind = senderKind(sender);
  let run: Promise<unknown> | null = null;
  if (kind === "page" && PAGE_TYPES.has(req.type)) run = handlePage(req);
  else if (kind === "menu" && MENU_TYPES.has(req.type)) run = handleMenu(req, sender);
  else if (kind === "content" && CONTENT_TYPES.has(req.type)) run = handleContent(req, sender);
  else if (kind === "savebar" && SAVEBAR_TYPES.has(req.type)) run = handleSaveBar(req, sender);
  else if (kind === "passkey" && PASSKEY_TYPES.has(req.type)) run = handlePasskey(req, sender);
  else if (req.type === ("stateChanged" as string)) return false; // our own broadcast
  if (!run) {
    sendResponse({ ok: false, err: "denied" });
    return false;
  }
  run.then(
    (data) => sendResponse({ ok: true, data }),
    (e) => sendResponse({ ok: false, err: e instanceof BgError || e instanceof PkError ? e.code : "error" }),
  );
  return true;
});

// ---------------------------------------------------------------- commands
async function badge(text: string): Promise<void> {
  await chrome.action.setBadgeText({ text });
  setTimeout(() => void chrome.action.setBadgeText({ text: "" }), 1500);
}
chrome.commands.onCommand.addListener((command) => {
  if (command !== "fill") return;
  void (async () => {
    try {
      const tab = await activeTab();
      if (!tab.origin) return;
      const r = await request("matches", { origin: tab.origin });
      const items = r.items as MatchItem[];
      const first = items[0];
      if (!first) return await badge("0");
      const msg = await fillRequest(first.id, tab.origin, tab.origin, false);
      await deliverFill(tab.id, 0, msg);
    } catch {
      await badge("!");
    }
  })();
});

chrome.runtime.onInstalled.addListener(() => void refresh());
