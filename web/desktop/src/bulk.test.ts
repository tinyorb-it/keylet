// Run with `pnpm run test:unit`. The same cases as the Mac's BulkSelectionTests.
import assert from "node:assert/strict";
import { test } from "node:test";
import { NONE, exit, extend, prune, selectAll, toggle } from "./bulk.ts";

const order = ["a", "b", "c", "d", "e"];
const set = (...x: string[]) => new Set(x);

test("starts off", () => {
  assert.equal(NONE.active, false);
  assert.equal(NONE.ids.size, 0);
});

test("the first icon click turns the mode on and checks that row", () => {
  const s = toggle(NONE, "c");
  assert.equal(s.active, true);
  assert.deepEqual(s.ids, set("c"));
  assert.equal(s.anchor, "c");
});

test("an icon click flips a row, and the mode stays on when nothing is checked", () => {
  let s = toggle(toggle(NONE, "a"), "b");
  assert.deepEqual(s.ids, set("a", "b"));
  s = toggle(toggle(s, "a"), "b");
  assert.equal(s.active, true);
  assert.equal(s.ids.size, 0);
});

test("toggling never changes the value it was given", () => {
  const s = toggle(NONE, "a");
  toggle(s, "b");
  assert.deepEqual(s.ids, set("a"));
  assert.equal(NONE.ids.size, 0);
});

test("a Shift-click checks the range, in either direction", () => {
  let s = toggle(NONE, "b");
  s = extend(s, "d", order);
  assert.deepEqual(s.ids, set("b", "c", "d"));
  assert.equal(s.anchor, "b");
  s = extend(s, "a", order);
  assert.deepEqual(s.ids, set("a", "b", "c", "d"));
});

test("a Shift-click keeps the earlier checks", () => {
  let s = toggle(toggle(NONE, "a"), "d");
  s = extend(s, "e", order);
  assert.deepEqual(s.ids, set("a", "d", "e"));
});

test("a Shift-click without an anchor is a plain click, also when the anchor left the list", () => {
  let s = extend(NONE, "c", order);
  assert.equal(s.active, true);
  assert.deepEqual(s.ids, set("c"));
  s = prune(s, ["a", "b"]);
  s = extend(s, "b", ["a", "b"]);
  assert.deepEqual(s.ids, set("b"));
});

test("select all needs the mode and checks everything", () => {
  let s = selectAll(NONE, order);
  assert.equal(s.active, false);
  assert.equal(s.ids.size, 0);
  s = selectAll(toggle(NONE, "b"), order);
  assert.deepEqual(s.ids, new Set(order));
  assert.equal(s.anchor, "b");
});

test("exit clears everything", () => {
  assert.deepEqual(exit(), NONE);
});

test("prune drops rows that are gone, and the anchor with them", () => {
  let s = selectAll(toggle(NONE, "a"), order);
  s = prune(s, ["b", "c"]);
  assert.deepEqual(s.ids, set("b", "c"));
  assert.equal(s.anchor, null);
  assert.equal(s.active, true);
});

test("prune hands back the same value when nothing left, so an effect that calls it settles", () => {
  const s = toggle(NONE, "a");
  assert.equal(prune(s, order), s);
  assert.equal(prune(NONE, []), NONE);
});
