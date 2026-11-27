// Debounced active_site reporting (ADR 0006 §8): only on change, only with a session, 250 ms.
import test from "node:test";
import assert from "node:assert/strict";
import { createActiveSiteReporter, siteTitle } from "../src/activesite.ts";

function setup() {
  let now = { origin: "https://a.example", focused: true, title: "A" };
  let open = true;
  let timers = [];
  const sent = [];
  const r = createActiveSiteReporter({
    compute: () => now,
    send: (s) => (open ? (sent.push(s), true) : false),
    setTimer: (fn, ms) => { const t = { fn, ms }; timers.push(t); return t; },
    clearTimer: (t) => { timers = timers.filter((x) => x !== t); },
  });
  const fire = async () => { const ts = timers; timers = []; for (const t of ts) t.fn(); await new Promise((res) => setImmediate(res)); };
  return { r, sent, fire, set: (s) => (now = s), session: (v) => (open = v), pending: () => timers.length, timers: () => timers };
}

test("bursts collapse into one report after 250 ms", async () => {
  const s = setup();
  s.r.schedule(); s.r.schedule(); s.r.schedule();
  assert.equal(s.pending(), 1);
  assert.equal(s.timers()[0].ms, 250);
  await s.fire();
  assert.equal(s.sent.length, 1);
});

test("sends only on change", async () => {
  const s = setup();
  s.r.schedule(); await s.fire();
  s.r.schedule(); await s.fire();
  assert.equal(s.sent.length, 1);
  s.set({ origin: "https://a.example", focused: false, title: "A" });
  s.r.schedule(); await s.fire();
  s.set({ origin: null, focused: false, title: "" });
  s.r.schedule(); await s.fire();
  assert.equal(s.sent.length, 3);
  assert.equal(s.sent[2].origin, null);
});

test("nothing is remembered while no session is open; resend() reports again", async () => {
  const s = setup();
  s.session(false);
  s.r.schedule(); await s.fire();
  assert.equal(s.sent.length, 0);
  s.session(true);
  s.r.schedule(); await s.fire();
  assert.equal(s.sent.length, 1);
  s.r.resend(); await s.fire(); // new session: the app forgot
  assert.equal(s.sent.length, 2);
});

test("siteTitle: capped, control characters removed, empty without an origin", () => {
  assert.equal(siteTitle("x".repeat(300), "https://a.example").length, 120);
  assert.equal(siteTitle("a\nb\u0000c", "https://a.example"), "a b c");
  assert.equal(siteTitle("Secret", null), "");
});
