import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DEFAULT_PREFS, isBlocked, pagePrefs, parsePrefs } from "../src/prefs.ts";

const vectors = JSON.parse(readFileSync(new URL("../../../core/vectors/blocked-sites.json", import.meta.url), "utf8"));

test("isBlocked agrees with the shared vector the app tests too", () => {
  for (const [host, want] of vectors.match.cases) assert.equal(isBlocked(host, vectors.match.list), want, host);
});

test("an empty list blocks nothing", () => {
  assert.equal(isBlocked("example.com", []), false);
});

test("parsePrefs takes the app's reply and distrusts anything else", () => {
  assert.deepEqual(parsePrefs({ blocked: ["Bank.com"], show_list: false }), { blocked: ["bank.com"], showList: false });
  // What the background stored in storage.session reads back the same.
  assert.deepEqual(parsePrefs({ blocked: ["bank.com"], showList: false }), { blocked: ["bank.com"], showList: false });
  assert.deepEqual(parsePrefs({ blocked: ["a.com", 7, "", null], show_list: true }), { blocked: ["a.com"], showList: true });
  assert.deepEqual(parsePrefs({ blocked: "a.com" }), { blocked: [], showList: true });
  for (const junk of [null, undefined, 5, "x"]) assert.deepEqual(parsePrefs(junk), DEFAULT_PREFS);
  // An older app without `prefs` means the defaults: show the list, block nothing.
  assert.deepEqual(parsePrefs({}), DEFAULT_PREFS);
});

test("the list is capped so a bad reply can't bloat memory", () => {
  const many = Array.from({ length: 500 }, (_, i) => `s${i}.com`);
  assert.equal(parsePrefs({ blocked: many }).blocked.length, 200);
});

test("pagePrefs turns off a page when its frame or its tab is blocked", () => {
  const prefs = { blocked: ["bank.com"], showList: false };
  assert.deepEqual(pagePrefs(prefs, ["www.bank.com", "www.bank.com"]), { off: true, list: false });
  assert.deepEqual(pagePrefs(prefs, ["login.partner.net", "bank.com"]), { off: true, list: false });
  assert.deepEqual(pagePrefs(prefs, ["example.com", "example.com"]), { off: false, list: false });
  assert.deepEqual(pagePrefs(DEFAULT_PREFS, ["bank.com"]), { off: false, list: true });
});
