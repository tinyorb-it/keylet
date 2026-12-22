// Run with `pnpm run test:unit` (node's own test runner; no UI needed).
import assert from "node:assert/strict";
import { test } from "node:test";
import { DETAIL_MIN, SIDEBAR_DEFAULT, SIDEBAR_MAX, SIDEBAR_MIN, SIDEBAR_SNAP, restoreWidth, sidebarMax, snapWidth } from "./sidebar.ts";

test("within 12 px of the default width snaps to it, on both sides", () => {
  assert.equal(snapWidth(SIDEBAR_DEFAULT + SIDEBAR_SNAP), SIDEBAR_DEFAULT);
  assert.equal(snapWidth(SIDEBAR_DEFAULT - SIDEBAR_SNAP), SIDEBAR_DEFAULT);
  assert.equal(snapWidth(SIDEBAR_DEFAULT + 1), SIDEBAR_DEFAULT);
  assert.equal(snapWidth(SIDEBAR_DEFAULT), SIDEBAR_DEFAULT);
});

test("13 px away does not snap", () => {
  assert.equal(snapWidth(SIDEBAR_DEFAULT + SIDEBAR_SNAP + 1), SIDEBAR_DEFAULT + SIDEBAR_SNAP + 1);
  assert.equal(snapWidth(SIDEBAR_DEFAULT - SIDEBAR_SNAP - 1), SIDEBAR_DEFAULT - SIDEBAR_SNAP - 1);
});

test("widths are limited to the allowed range", () => {
  assert.equal(snapWidth(10), SIDEBAR_MIN);
  assert.equal(snapWidth(5000), SIDEBAR_MAX);
  assert.equal(snapWidth(5000, 300), 300);
  // A narrow window that can't hold the default width never snaps beyond what fits.
  assert.equal(snapWidth(270, 250), 250);
});

test("the detail pane keeps its room", () => {
  assert.equal(sidebarMax(2000), SIDEBAR_MAX);
  assert.equal(sidebarMax(640), 640 - DETAIL_MIN, "the smallest window");
  assert.equal(sidebarMax(500), SIDEBAR_MIN, "never below the minimum");
  assert.equal(sidebarMax(700), 700 - DETAIL_MIN);
});

test("a stored width is used only when sensible", () => {
  assert.equal(restoreWidth("300"), 300);
  assert.equal(restoreWidth(null), SIDEBAR_DEFAULT);
  assert.equal(restoreWidth(""), SIDEBAR_DEFAULT);
  assert.equal(restoreWidth("12"), SIDEBAR_DEFAULT);
  assert.equal(restoreWidth("abc"), SIDEBAR_DEFAULT);
  assert.equal(restoreWidth("9999"), SIDEBAR_DEFAULT);
});
