// Run with `pnpm run test:unit`. The wording of ADR 0010 C/D: the same sentences as the Mac, and never "all devices".
import assert from "node:assert/strict";
import { test } from "node:test";
import { DELETED_NOTICE, DELETE_ALL_BODY, REMOVE_VALUE_BODY, deleteAllTitle, removeValueTitle } from "./historyText.ts";

test("the notice after a purge is the ADR's wording and never says all devices", () => {
  assert.equal(
    DELETED_NOTICE,
    "Deleted from this device's history. Your other devices delete it when they next sync, if they run this version or later. Until every device has synced, and on removed devices, older copies can remain.",
  );
  for (const t of [DELETED_NOTICE, DELETE_ALL_BODY, REMOVE_VALUE_BODY]) assert.doesNotMatch(t, /all (of your )?devices/i);
});

test("what Delete existing history says goes and what stays", () => {
  assert.match(DELETE_ALL_BODY, /Current values stay\./);
  assert.match(DELETE_ALL_BODY, /can't be undone/);
  assert.match(DELETE_ALL_BODY, /Recovery Kit backups/);
  assert.equal(deleteAllTitle, "Delete existing history?");
});

test("what Remove this and older values says: the field, the restores, what is untouched", () => {
  assert.match(REMOVE_VALUE_BODY, /every older value of this field/);
  assert.match(REMOVE_VALUE_BODY, /restore/);
  assert.match(REMOVE_VALUE_BODY, /current value, aren't touched/);
  assert.equal(removeValueTitle("Password"), "Remove this password and older ones?");
  assert.equal(removeValueTitle("One-time code secret"), "Remove this one-time code secret and older ones?");
});
