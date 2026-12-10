// Agent Bridge fills in the background (ADR 0009, S4/S5): the page check, routing by origin and documentId, and that the
// secret is asked for only after every check passed.
import test from "node:test";
import assert from "node:assert/strict";
import { Window } from "happy-dom";
import { createAgentBg, inspectPage, judge } from "../src/agent-bg.ts";

/** Runs inspectPage against `html` at `url`, with the page's globals in place as executeScript would have them. */
function inspect(url, html, kind = "login") {
  const win = new Window({ url });
  win.document.body.innerHTML = html;
  const keys = ["location", "document", "HTMLButtonElement", "HTMLInputElement"];
  const saved = keys.map((k) => Object.getOwnPropertyDescriptor(globalThis, k));
  for (const k of keys) Object.defineProperty(globalThis, k, { value: win[k], configurable: true, writable: true });
  try {
    return inspectPage(kind);
  } finally {
    keys.forEach((k, i) => (saved[i] ? Object.defineProperty(globalThis, k, saved[i]) : delete globalThis[k]));
  }
}
const O = "https://example.com";
const page = (form) => judge(O, inspect(`${O}/login`, form));

test("a normal POST login form passes", () => {
  assert.equal(page(`<form method="post" action="/session"><input name="u"><input type="password"><button>Go</button></form>`).refuse, null);
  // No action: the page's own URL. Same site (another subdomain) is fine.
  assert.equal(page(`<form method="post"><input type="password"><button>Go</button></form>`).refuse, null);
  assert.equal(page(`<form method="post" action="https://auth.example.com/x"><input type="password"></form>`).refuse, null);
  // Fields without a form: nothing is submitted by the browser, so nothing to check.
  assert.equal(page(`<input type="password">`).refuse, null);
});

test("GET, dialog, other windows and http are refused (S5)", () => {
  const bad = [
    `<form><input type="password"></form>`, // the default method is GET
    `<form method="get" action="/s"><input type="password"></form>`,
    `<form method="dialog"><input type="password"></form>`,
    `<form method="post" action="http://example.com/s"><input type="password"></form>`,
    `<form method="post" target="_blank"><input type="password"></form>`,
    // The submit button overrides the form: each way to submit counts.
    `<form method="post"><input type="password"><button formmethod="get">Go</button></form>`,
    `<form method="post"><input type="password"><input type="submit" formaction="http://example.com/x"></form>`,
    `<form method="post"><input type="password"><button formtarget="other">Go</button></form>`,
  ];
  for (const html of bad) assert.equal(page(html).refuse, "form_refused", html);
  // A base target applies when the form has none.
  assert.equal(page(`<base target="_top"><form method="post"><input type="password"></form>`).refuse, "form_refused");
  // A harmless GET search form next to the login is not the login's form.
  assert.equal(page(`<form><input name="q"></form><form method="post"><input type="password"></form>`).refuse, null);
});

test("submit targets are passed to the app, which decides same-site with the real public suffix list", () => {
  // The extension has no list of its own: it refuses nothing by site, and reports each distinct https target.
  const targets = (form, at = `${O}/login`, granted = O) => judge(granted, inspect(at, form));
  const r = targets(`<form method="post" action="https://evil.test/s"><input type="password"><button>Go</button><button formaction="/x">B</button><button formaction="https://evil.test/t">C</button></form>`);
  assert.equal(r.refuse, null);
  assert.deepEqual(r.actions, ["https://evil.test", O]);
  // Shared hosts, multi-label suffixes, IP literals, localhost: all just reported, never guessed here.
  const gh = "https://a.github.io";
  assert.deepEqual(targets(`<form method="post" action="https://b.github.io/s"><input type="password"></form>`, `${gh}/`, gh).actions, ["https://b.github.io"]);
  const uk = "https://login.example.co.uk";
  assert.deepEqual(targets(`<form method="post" action="https://www.example.co.uk/s"><input type="password"></form>`, `${uk}/`, uk).actions, ["https://www.example.co.uk"]);
  assert.deepEqual(targets(`<form method="post" action="https://127.0.0.1:8443/s"><input type="password"></form>`, "https://localhost:8443/", "https://localhost:8443").actions, ["https://127.0.0.1:8443"]);
  // A refused page reports no targets.
  assert.deepEqual(targets(`<form><input type="password"></form>`).actions, []);
});

test("http pages and another origin are refused", () => {
  assert.equal(judge("http://example.com", inspect("http://example.com/", `<input type="password">`)).refuse, "not_https");
  assert.equal(judge(O, inspect("https://www.example.com/", `<input type="password">`)).refuse, "no_tab");
});

test("totp checks the code field's form", () => {
  const code = (form) => judge(O, inspect(`${O}/2fa`, form, "totp")).refuse;
  assert.equal(code(`<form method="post"><input autocomplete="one-time-code"></form>`), null);
  assert.equal(code(`<form method="get"><input name="otp"></form>`), "form_refused");
});

function rig({ tabs = [7], check = { origin: O, refuse: null, actions: [], documentId: "doc-1" }, secret = { username: "u", password: "pw", totp: "" }, filled = true } = {}) {
  const calls = [];
  const deliveries = [];
  const bg = createAgentBg({
    async request(op, args) {
      calls.push([op, args]);
      if (op === "agent_fill") {
        if (secret instanceof Error) throw secret;
        return { ...secret };
      }
      return {};
    },
    tabsOn: async (origin) => (origin === O ? tabs : []),
    inspect: async () => check,
    async deliver(tabId, documentId, msg) {
      deliveries.push({ tabId, documentId, msg: { ...msg } });
      return filled;
    },
  });
  const settle = () => new Promise((r) => setTimeout(r, 10));
  return { bg, calls, deliveries, settle };
}

test("a login fill: checks, then the secret, then that one document, then the result", async () => {
  const r = rig();
  r.bg.onEvent({ ev: "agent", call: "fill", call_id: "c1", origin: O, kind: "login" });
  await r.settle();
  assert.deepEqual(r.calls.map((c) => c[0]), ["agent_fill", "agent_result"]);
  assert.deepEqual(r.calls[0][1], { call_id: "c1", origin: O, actions: [], tab_id: 7 });
  assert.deepEqual(r.deliveries, [{ tabId: 7, documentId: "doc-1", msg: { type: "fill", origin: O, username: "u", password: "pw" } }]);
  assert.deepEqual(r.calls[1][1], { call_id: "c1", filled: true, reason: "" });
});

test("the form's submit targets go to the app with the request, and the app's refusal delivers nothing", async () => {
  const actions = ["https://b.github.io", "https://a.github.io"];
  const r = rig({ check: { origin: O, refuse: null, actions, documentId: "doc-1" }, secret: new Error("form_refused") });
  r.bg.onEvent({ ev: "agent", call: "fill", call_id: "g1", origin: O, kind: "login" });
  await r.settle();
  assert.deepEqual(r.calls, [["agent_fill", { call_id: "g1", origin: O, actions, tab_id: 7 }]]);
  assert.equal(r.deliveries.length, 0);
});

test("a totp fill carries only the code", async () => {
  const r = rig({ secret: { username: "", password: "", totp: "123456" } });
  r.bg.onEvent({ ev: "agent", call: "fill", call_id: "c2", origin: O, kind: "totp" });
  await r.settle();
  assert.deepEqual(r.deliveries[0].msg, { type: "fill", origin: O, username: "", password: "", totp: "123456" });
});

test("no secret is asked for when a check fails", async () => {
  for (const [opts, reason] of [
    [{ tabs: [] }, "no_tab"],
    [{ check: null }, "no_tab"],
    [{ check: { origin: O, refuse: "form_refused", actions: [], documentId: "d" } }, "form_refused"],
  ]) {
    const r = rig(opts);
    r.bg.onEvent({ ev: "agent", call: "fill", call_id: "c3", origin: O, kind: "login" });
    await r.settle();
    assert.deepEqual(r.calls, [["agent_result", { call_id: "c3", filled: false, reason }]]);
    assert.equal(r.deliveries.length, 0);
  }
  // The app refusing the secret: nothing delivered, nothing more to say.
  const r = rig({ secret: new Error("rate_limited") });
  r.bg.onEvent({ ev: "agent", call: "fill", call_id: "c4", origin: O, kind: "login" });
  await r.settle();
  assert.deepEqual(r.calls.map((c) => c[0]), ["agent_fill"]);
  assert.equal(r.deliveries.length, 0);
});

test("nothing filled is reported, malformed events are ignored", async () => {
  const r = rig({ filled: false });
  r.bg.onEvent({ ev: "agent", call: "fill", call_id: "c5", origin: O, kind: "login" });
  await r.settle();
  assert.deepEqual(r.calls.at(-1), ["agent_result", { call_id: "c5", filled: false, reason: "not_filled" }]);
  const q = rig();
  for (const e of [{ call: "run" }, { call: "fill", call_id: 1, origin: O, kind: "login" }, { call: "fill", call_id: "x", origin: O, kind: "password" }])
    q.bg.onEvent({ ev: "agent", ...e });
  await q.settle();
  assert.equal(q.calls.length, 0);
});
