// Run with `pnpm run test:unit`. The vault-protection rows and words (ADR 0013 3e), the same as the Apple apps'.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { ProtectionPreview, ProtectionStatus } from "./api.ts";
import {
  adminKeyDetail, adminKeyTitle, blockedText, countdown, daysLeft, namesFrom, previewRows, protectionItems, removedAutomatically, TEXT,
  unknownAddedBy, unknownName,
} from "./protection.ts";

const A = "aa".repeat(16), B = "bb".repeat(16), C = "cc".repeat(16), ME = "11".repeat(16);
const names = new Map([[A, "Old laptop"], [B, "Phone"]]);
const NOW = Date.UTC(2026, 11, 10);
const DAY = 86_400_000;

const status = (over: Partial<ProtectionStatus> = {}): ProtectionStatus => ({
  phase: "notStarted", chainId: null, upgradeAvailable: false, needsUpdate: [], pending: [], dueForRemoval: [], expiredRemoved: [],
  earlierPasswordInvites: [], unknownInvitees: null, needsNewRecoveryKit: false, adminKeyWarning: null, hasAdminKey: false, protectionPaused: false,
  hasDeviceKeys: true, ...over,
});
const ids = (s: ProtectionStatus | null, dismissed = false) => protectionItems(s, names, NOW, dismissed).map((i) => i.id);

test("nothing while locked, the upgrade offer before it", () => {
  assert.deepEqual(protectionItems(null, names, NOW, false), []);
  assert.deepEqual(ids(status()), []);
  const [up] = protectionItems(status({ upgradeAvailable: true }), names, NOW, false);
  assert.equal(up!.title, "Upgrade vault protection");
  assert.equal(up!.action, "upgrade");
  assert.equal(up!.warn, false);
  // A device that needs an update still shows the offer, so the person can see why it is blocked.
  assert.deepEqual(ids(status({ needsUpdate: [A] })), ["upgrade"]);
});

test("each phase has its row", () => {
  assert.deepEqual(ids(status({ phase: "joinPending" })), ["join"]);
  assert.deepEqual(ids(status({ phase: "upgraded" })), ["on"]);
  assert.deepEqual(ids(status({ phase: "upgraded", hasAdminKey: true })), ["on", "reset"]);
  assert.deepEqual(ids(status({ phase: "removed" })), ["removed"]);
  assert.deepEqual(ids(status({ phase: "unreadable" })), ["unreadable"]);
  const paused = protectionItems(status({ phase: "paused", protectionPaused: true, hasAdminKey: true }), names, NOW, false)[0]!;
  assert.equal(paused.title, "Post-quantum protection paused");
  assert.equal(paused.detail, TEXT.pausedDetail);
  assert.equal(paused.action, "reset");
  assert.ok(paused.warn);
  assert.equal(protectionItems(status({ phase: "paused" }), names, NOW, false)[0]!.action, null, "no reset without the admin key");
});

test("the O8 warning names the removed holders and replaces the plain reset", () => {
  const w = { removedHolders: [A], addedByThem: [{ deviceId: C, sponsor: A, atMs: NOW, name: "Tablet" }] };
  const items = protectionItems(status({ phase: "upgraded", hasAdminKey: true, adminKeyWarning: w }), names, NOW, false);
  assert.deepEqual(items.map((i) => i.id), ["on", "admin-key"]);
  assert.equal(items[1]!.title, "Admin key held only by Old laptop");
  assert.equal(items[1]!.detail, "This removed device still holds the vault's admin key. Added by it: Tablet. Reset vault keys to end this.");
  assert.equal(items[1]!.action, "reset");
  const two = { removedHolders: [A, B], addedByThem: [] };
  assert.equal(adminKeyTitle(two, names), "Admin key held only by Old laptop and Phone");
  assert.equal(adminKeyDetail(two, names), "These removed devices still hold the vault's admin key. Reset vault keys to end this.");
});

test("the new kit, the removed notice and the countdown", () => {
  const s = status({
    phase: "upgraded", needsNewRecoveryKit: true, expiredRemoved: [B],
    pending: [{ deviceId: A, deadlineMs: NOW + 37 * DAY }, { deviceId: C, deadlineMs: NOW + 2 * DAY }],
  });
  const items = protectionItems(s, names, NOW, false);
  assert.deepEqual(items.map((i) => i.id), ["on", "new-kit", "removed-auto", `pending-${C}`, `pending-${A}`]);
  assert.equal(items[1]!.title, "Make a new Recovery Kit");
  assert.equal(items[1]!.action, "newKit");
  assert.equal(items[2]!.detail, "Removed automatically: Phone. It didn't join the upgrade within 90 days. Pair it again to use it with this vault.");
  assert.equal(items[3]!.title, "Unnamed device");
  assert.equal(items[4]!.detail, "37 days left to join");
  assert.ok(!ids(s, true).includes("removed-auto"), "dismissed for the session");
  assert.ok(!ids(status({ needsNewRecoveryKit: true })).includes("new-kit"), "only once upgraded");
  assert.equal(removedAutomatically([A, B], names), "Removed automatically: Old laptop and Phone. They didn't join the upgrade within 90 days. Pair them again to use them with this vault.");
});

test("the countdown rounds up and ends at the next unlock", () => {
  assert.equal(daysLeft(NOW + DAY + 1, NOW), 2);
  assert.equal(countdown(NOW + DAY, NOW), "1 day left to join");
  assert.equal(countdown(NOW + 90 * DAY, NOW), "90 days left to join");
  assert.equal(countdown(NOW, NOW), "Will be removed at the next unlock with the master password");
  assert.equal(countdown(NOW - DAY, NOW), "Will be removed at the next unlock with the master password");
});

test("only warnings go to the vault list", () => {
  const s = status({ phase: "upgraded", needsNewRecoveryKit: true, hasAdminKey: true, pending: [{ deviceId: A, deadlineMs: NOW + DAY }] });
  assert.deepEqual(protectionItems(s, names, NOW, false).filter((i) => i.warn).map((i) => i.id), ["new-kit"]);
});

test("the device list: this device, then the blocking rows, the invitees and the ones to pair again", () => {
  const p: ProtectionPreview = { blocked: "devicesNeedUpdate", invitees: [A, B], mustRepair: [C], needsUpdate: [B] };
  const rows = previewRows(p, ME, names);
  assert.deepEqual(rows.map((r) => [r.name, r.note]), [
    ["Unnamed device", "thisDevice"], ["Phone", "needsUpdate"], ["Old laptop", "joins"], ["Unnamed device", "mustRepair"],
  ]);
  assert.deepEqual(rows.map((r) => r.blocks), [false, true, false, false]);
  assert.deepEqual(previewRows({ blocked: null, invitees: [], mustRepair: [], needsUpdate: [] }, null, names), []);
});

test("blocked sentences", () => {
  assert.equal(blockedText("devicesNeedUpdate"), "Update Keylet on the devices marked “Needs an update”, then try again.");
  assert.equal(blockedText("noKeys"), "This device can't keep post-quantum keys in a secure keystore.");
  assert.equal(blockedText("alreadyUpgraded"), "This vault is already upgraded.");
});

test("names come from both lists, ignoring blanks", () => {
  const m = namesFrom([{ id: A, name: "Laptop" }, { id: B, name: "  " }], [{ id: A, name: "Old laptop" }, { id: C, name: null }]);
  assert.deepEqual([...m], [[A, "Old laptop"]]);
});

test("3g O1: an invite under the previous password asks once, with Not now", () => {
  const s = status({ phase: "joinPending", earlierPasswordInvites: ["dd".repeat(32)] });
  const items = protectionItems(s, names, NOW, false);
  assert.deepEqual(items.map((i) => i.id), ["join", "earlier-password"]);
  const e = items[1]!;
  assert.equal(e.title, "Enter your previous master password");
  assert.equal(e.detail, TEXT.earlierDetail);
  assert.equal(e.warn, true);
  assert.equal(e.action, "earlierPassword");
  assert.equal(e.secondary, "dismissEarlier");
  assert.deepEqual(protectionItems(s, names, NOW, false, { earlierDismissed: true }).map((i) => i.id), ["join"]);
});

test("3g O3: a password change is suggested after a removal until changed or put off", () => {
  assert.deepEqual(ids(status({ phase: "upgraded" })), ["on"]);
  const items = protectionItems(status({ phase: "upgraded" }), names, NOW, false, { changeSuggested: true });
  assert.deepEqual(items.map((i) => i.id), ["on", "change-password"]);
  const c = items[1]!;
  assert.equal(c.title, "Change your master password");
  assert.equal(c.detail, TEXT.changeAfterRemoveDetail);
  assert.equal(c.action, "changePassword");
  assert.equal(c.secondary, "dismissPasswordChange");
  // Before the upgrade too: removals happen on every vault.
  assert.deepEqual(protectionItems(status(), names, NOW, false, { changeSuggested: true }).map((i) => i.id), ["change-password"]);
});

test("F6: an unknown invitee is asked about before joining, with Continue and Don't join", () => {
  const d = { deviceId: C, name: null, addedBy: A, addedByName: "Old laptop" };
  const s = status({ phase: "joinPending", unknownInvitees: { chainId: "dd".repeat(32), devices: [d], canRemove: false } });
  const items = protectionItems(s, names, NOW, false);
  assert.deepEqual(items.map((i) => i.id), ["join", "unknown-invitees"]);
  const it = items[1]!;
  assert.equal(it.title, "Unknown device in this upgrade");
  assert.equal(it.detail, "This upgrade invites a device this device doesn't know. Join only if you recognise it.");
  assert.equal(it.warn, true);
  assert.equal(it.action, "unknownInvitees");
  assert.equal(it.secondary, null, "no Not now: the owner must answer");
  assert.equal(unknownName(d), "Unnamed device");
  assert.equal(unknownAddedBy(d), "Added by Old laptop");
  assert.equal(TEXT.unknownContinue, "Continue");
  assert.equal(TEXT.unknownDontJoin, "Don't join");
  assert.ok(TEXT.unknownSameAnswer.startsWith("Answer the same way on every device"));
});

test("F6b: Remove this device on the question, then the password-change row as after any removal", () => {
  assert.equal(TEXT.unknownRemove, "Remove this device");
  assert.equal(TEXT.unknownRemoveSubmit, "Remove");
  assert.equal(TEXT.unknownRemoveField, "Master password");
  assert.equal(TEXT.unknownRemoved, "The device was removed.");
  const d = { deviceId: C, name: "Phone", addedBy: A, addedByName: null };
  const s = status({ phase: "upgraded", unknownInvitees: { chainId: "dd".repeat(32), devices: [d], canRemove: true } });
  assert.ok(protectionItems(s, names, NOW, false).some((i) => i.id === "unknown-invitees"));
  const after = protectionItems(status({ phase: "upgraded" }), names, NOW, false, { changeSuggested: true });
  assert.equal(after.find((i) => i.id === "change-password")?.title, TEXT.changeAfterRemoveTitle);
});
