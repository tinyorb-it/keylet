// Run with `pnpm run test:unit`. The wording of ADR 0008's Devices page and lock screen.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { DeviceInfo } from "./api.ts";
import { WIPE_BODY, lockAllNote, remoteLockText, wipeConfirmed, wipePrompt, wipeStatus, wipeTitle } from "./devices.ts";

const dev = (over: Partial<DeviceInfo> = {}): DeviceInfo => ({
  id: "00", thisDevice: false, status: "active", trusted: true, name: "Old laptop", platform: "Windows", model: "PC",
  clockDrift: false, equivocation: false, upToDate: true, wipe: { state: "none" }, receivesLockAll: true, ...over,
});

test("the title and the prompt name one device, or count several", () => {
  assert.equal(wipeTitle([dev()]), "Remove and wipe Old laptop?");
  assert.equal(wipeTitle([dev(), dev({ name: "Phone" })]), "Remove and wipe 2 devices?");
  assert.equal(wipeTitle([dev({ name: "  " })]), "Remove and wipe Unnamed device?");
  assert.equal(wipePrompt([dev()]), "Type “Old laptop” or “wipe” to confirm");
  assert.equal(wipePrompt([dev(), dev()]), "Type “wipe” to confirm");
});

test("typing the name or wipe confirms, nothing else does", () => {
  const one = [dev()];
  assert.equal(wipeConfirmed("wipe", one), true);
  assert.equal(wipeConfirmed("  WIPE ", one), true);
  assert.equal(wipeConfirmed("old laptop", one), true);
  assert.equal(wipeConfirmed(" Old Laptop  ", one), true);
  assert.equal(wipeConfirmed("", one), false);
  assert.equal(wipeConfirmed("old", one), false);
  assert.equal(wipeConfirmed("wipe", []), false);
  // With several devices only the word counts: a name would confirm the wrong one.
  const many = [dev(), dev({ name: "Phone" })];
  assert.equal(wipeConfirmed("wipe", many), true);
  assert.equal(wipeConfirmed("Phone", many), false);
  assert.equal(wipeConfirmed("Old laptop", many), false);
});

test("a removed device reads pending until it reports", () => {
  assert.equal(wipeStatus(dev()), null);
  assert.equal(wipeStatus(dev({ status: "removed", wipe: { state: "pending", sinceMs: 1 } })), "Removed — wipe pending");
  const at = Date.UTC(2026, 11, 6, 12);
  const s = wipeStatus(dev({ status: "removed", wipe: { state: "reported", atMs: at } }));
  assert.match(s ?? "", /^Device reported wiped on .*2026/);
});

test("only another active device on an older version can't receive Lock all, and only with sync on", () => {
  const old = dev({ receivesLockAll: false });
  assert.equal(lockAllNote(old, true), "Can't receive Lock all yet");
  assert.equal(lockAllNote(old, false), null);
  assert.equal(lockAllNote(dev(), true), null);
  assert.equal(lockAllNote({ ...old, thisDevice: true }, true), null);
  assert.equal(lockAllNote({ ...old, status: "removed" }, true), null);
});

test("the unlock screen says who locked it and when", () => {
  assert.equal(remoteLockText(null), null);
  assert.match(remoteLockText({ deviceName: "Office Mac", atMs: Date.UTC(2026, 11, 6, 14, 2) }) ?? "", /^Locked from Office Mac at .+\.$/);
  assert.match(remoteLockText({ deviceName: null, atMs: 0 }) ?? "", /^Locked from another device at /);
});

test("the offline limit is said in the sheet", () => {
  assert.match(WIPE_BODY, /next time it is unlocked online/);
  assert.match(WIPE_BODY, /protected by your master password/);
});
