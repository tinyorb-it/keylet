// Runs the real content script (src/content.ts) against a happy-dom page with a scripted `chrome.runtime`.
// Node runs each *.test.mjs file in its own process, so a file loads the script once.
import { Window } from "happy-dom";
import { readFileSync } from "node:fs";

/**
 * @param {{ html: string, prefs: object | "fail", url?: string }} opts
 * `prefs` is the background's reply data for the content script's `prefs` request (or "fail" for a rejected call).
 */
export async function runContent({ html, prefs, url = "https://example.com/login" }) {
  const win = new Window({ url });
  win.document.body.innerHTML = html;
  const sent = [];
  const chrome = {
    runtime: {
      id: "test-ext",
      getURL: (p) => `chrome-extension://test-ext/${p}`,
      onMessage: { addListener() {} },
      async sendMessage(msg) {
        sent.push(msg.type);
        if (msg.type === "prefs") {
          if (prefs === "fail") throw new Error("no background");
          return { ok: true, data: prefs };
        }
        if (msg.type === "openMenu") return { ok: true, data: { token: "tok" } };
        return { ok: true, data: {} };
      },
    },
  };
  const names = [
    "window", "document", "location", "navigator", "Element", "HTMLElement", "HTMLInputElement", "ShadowRoot", "Node",
    "MutationObserver", "Event", "KeyboardEvent", "MessageEvent", "getComputedStyle", "requestAnimationFrame",
    "cancelAnimationFrame", "addEventListener", "removeEventListener", "dispatchEvent", "CSS", "innerWidth", "innerHeight",
  ];
  for (const k of names) {
    const v = win[k];
    Object.defineProperty(globalThis, k, {
      value: typeof v === "function" && !/^[A-Z]/.test(k) ? v.bind(win) : v,
      configurable: true, writable: true,
    });
  }
  globalThis.window = win;
  Object.defineProperty(win, "top", { value: win, configurable: true });
  globalThis.chrome = chrome;
  win.setTimeout = setTimeout;
  win.clearTimeout = clearTimeout;
  // The icon poll must not keep the test process alive.
  win.setInterval = (fn, ms) => setInterval(fn, ms).unref();
  win.clearInterval = clearInterval;
  // A field the page just focused. Layout isn't computed under happy-dom, so give the fields a box.
  const stub = (el) => {
    const r = { left: 10, top: 10, width: 200, height: 30, right: 210, bottom: 40, x: 10, y: 10 };
    el.getBoundingClientRect = () => r;
  };
  win.document.querySelectorAll("input").forEach(stub);
  await import("../src/content.ts");
  const settle = (ms = 200) => new Promise((r) => setTimeout(r, ms));
  await settle();
  return { win, doc: win.document, sent, settle, hosts: () => [...win.document.documentElement.children].filter((e) => e.localName === "div") };
}

export const SIMPLE = readFileSync(new URL("./fixtures/simple.html", import.meta.url), "utf8");
