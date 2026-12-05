// Content script (one per frame). Detects login fields, shows the Keylet icon, fills on request from the
// background (frame-targeted), and offers to save submitted logins. It never reads a password back to the
// background except for a save offer from a top-frame or same-origin form, and never logs values.
import type { ToContent } from "./types.ts";
import { iconTargets, scan } from "./content/detect.ts";
import type { Detection } from "./content/detect.ts";
import { fillPage, shouldAcceptFill } from "./content/fill.ts";
import { createOffers, looksLikeSubmit } from "./content/offer.ts";
import { createUi } from "./content/ui.ts";
import { sameSite } from "./site.ts";

/**
 * Fill, icon and save offer run in the top frame and in frames on the same site as it (Apple's sign-in frame on
 * idmsa.apple.com inside account.apple.com). Every ancestor must be on that site too. The app re-checks the
 * frame against the real public suffix list before any fill (ADR 0006 §4).
 */
function sameSiteAsTop(): boolean {
  if (window === window.top) return true;
  try {
    if (window.top!.location.origin === location.origin) return true;
  } catch {
    /* cross-origin: use the ancestor list */
  }
  const anc = location.ancestorOrigins;
  if (!anc || anc.length === 0) return false;
  for (let i = 0; i < anc.length; i++) if (!sameSite(anc[i]!, location.origin)) return false;
  return true;
}

const ask = <T>(type: string): Promise<{ ok: boolean; data?: T } | undefined> => chrome.runtime.sendMessage({ type });

/** Asks the background what the owner chose for this site (Settings › Autofill): off = blocked, list = open on focus. */
function main(): void {
  if (!sameSiteAsTop() || !/^https?:$/.test(location.protocol)) return;
  ask<{ off?: boolean; list?: boolean }>("prefs").then((r) => void (r?.data?.off || start(r?.data?.list !== false)), () => start(true));
}

function start(auto: boolean): void {
  const isTop = window === window.top;
  const ui = createUi();
  let detection: Detection = { forms: [], otps: [] };

  // A salted, non-reversible fingerprint of the last password Keylet filled (crypto.subtle is absent on http).
  const seed = crypto.getRandomValues(new Uint32Array(2));
  const fp = (s: string): string => {
    let h1 = 0xdeadbeef ^ (seed[0] ?? 0);
    let h2 = 0x41c6ce57 ^ (seed[1] ?? 0);
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 2654435761);
      h2 = Math.imul(h2 ^ c, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return `${h1 >>> 0}:${h2 >>> 0}`;
  };
  let filledFp = "";

  const tell = (m: object): void => void chrome.runtime.sendMessage(m).catch(() => {});
  const offers = createOffers(
    () => detection,
    (c) => tell({ type: "saveOffer", username: c.username, password: c.password, signup: c.signup === true }),
    (pw) => Promise.resolve(filledFp !== "" && fp(pw) === filledFp),
    {
      // Two-step logins: the name typed on the first step waits in the background (memory only, ~5 min).
      remember: (username) => tell({ type: "rememberUser", username }),
      recall: async () => {
        const res = await ask<{ username?: unknown }>("recallUser");
        return res?.ok && typeof res.data?.username === "string" ? res.data.username : "";
      },
    },
  );

  const onIcon = (field: HTMLInputElement, focus = true): void => {
    void (async () => {
      try {
        const res = await ask<{ token: string }>("openMenu");
        if (res?.ok && res.data?.token) ui.openMenu(field, res.data.token, focus);
      } catch {
        /* extension reloaded: the page keeps working */
      }
    })();
  };

  let href = location.href;
  const navigated = (): void => {
    if (location.href === href) return;
    href = location.href;
    offers.onNavigate();
  };
  const rescan = (): void => {
    navigated(); // SPA route changes always touch the DOM, so this catches history.pushState too
    detection = scan(document);
    ui.syncIcons(iconTargets(detection), onIcon);
    offers.onRescan();
    const f = document.activeElement;
    if (!iconTargets(detection).some((t) => t === f)) autoed = null;
    else if (auto && f !== autoed) onIcon((autoed = f) as HTMLInputElement, false);
  };

  // The focused login field the list already opened for by itself (reset when focus leaves the login fields).
  let autoed: Element | null = null;
  let timer = 0;
  let first = 0;
  const schedule = (delay = 60): void => {
    first ||= Date.now();
    clearTimeout(timer);
    const wait = Date.now() - first > 1000 ? 0 : delay; // never starve under constant mutation
    timer = window.setTimeout(() => {
      first = 0;
      rescan();
    }, wait);
  };

  new MutationObserver((records) => {
    for (const r of records) {
      const t = r.target as Node;
      if (r.type === "attributes" && !(t as Element).querySelector?.("input") && (t as Element).localName !== "input") continue;
      schedule();
      return;
    }
  }).observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["type", "hidden", "disabled", "style", "class", "aria-hidden", "autocomplete"],
  });
  addEventListener("focusin", () => schedule(60), true);
  addEventListener("pageshow", () => schedule(0));
  addEventListener("pagehide", () => offers.onPageHide());
  addEventListener("popstate", navigated);
  addEventListener("hashchange", navigated);
  // Chromium's Navigation API also sees history.pushState/replaceState calls made by the page.
  (window as unknown as { navigation?: EventTarget }).navigation?.addEventListener("navigatesuccess", navigated);

  const origin = (e: Event): Element | null => {
    const t = e.composedPath()[0];
    return t instanceof Element ? t : null;
  };
  addEventListener("input", (e) => {
    const t = origin(e);
    if (t) offers.onInput(t);
  }, true);
  addEventListener("submit", (e) => {
    const t = origin(e);
    if (t) offers.onSubmitLike(t, e.isTrusted);
  }, true);
  addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || !e.isTrusted) return;
    const t = origin(e);
    if (t) offers.onActivate(t, e.isTrusted);
    if (t?.localName === "input") offers.onSubmitLike(t, e.isTrusted);
  }, true);
  addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const t = origin(e);
    if (t) offers.onActivate(t, e.isTrusted);
    const btn = t && looksLikeSubmit(t);
    if (btn) offers.onSubmitLike(btn, e.isTrusted);
  }, true);

  chrome.runtime.onMessage.addListener((msg: ToContent, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || sender.tab || !msg || typeof msg !== "object") return false;
    if (msg.type === "fill") {
      if (!shouldAcceptFill(msg, location.origin)) {
        sendResponse({ ok: false });
        return false;
      }
      const data = { username: String(msg.username ?? ""), password: String(msg.password ?? ""), totp: typeof msg.totp === "string" ? msg.totp : undefined };
      const ok = fillPage(document, data);
      if (ok && data.password) filledFp = fp(data.password);
      // Drop every reference we hold to the secrets (strings are immutable; this just lets them go).
      data.password = "";
      data.totp = undefined;
      msg.password = "";
      msg.totp = undefined;
      ui.closeMenu();
      sendResponse({ ok });
      return false;
    }
    if (msg.type === "showSavebar" && isTop && typeof msg.token === "string") {
      ui.showSavebar(msg.token);
      sendResponse({ ok: true });
    }
    if (msg.type === "showPasskey" && isTop && typeof msg.token === "string") {
      ui.showPasskey(msg.token);
      sendResponse({ ok: true });
    } else if (msg.type === "closePasskey" && isTop && typeof msg.token === "string") {
      ui.closePasskey(msg.token);
    }
    return false;
  });

  rescan();
}

main();
