// Run by `pnpm test:unit` (node --test, types stripped).
import assert from "node:assert/strict";
import { test } from "node:test";
import type { CollectionInfo, Counts } from "./api.ts";
import {
  SCOPE_ROWS, chipsOf, collectionColor, collectionIcon, countOf, decodeDrag, emptyCopy, encodeDrag, expired, expiryText, listArgs, luhnValid, maskedNumber,
  membership, moveAfter, newKindFor, scopeLabel, scopeOfCollection, selectCopy,
} from "./kinds.ts";

const col = (id: string, name: string, itemCount = 0, trashed = false): CollectionInfo => ({ id, name, icon: "folder", color: "graphite", itemCount, trashed });
const cs = [col("a", "Work", 2), col("b", "Home", 1), col("c", "Travel", 0), col("t", "Old", 5, true)];
const counts: Counts = { all: 9, login: 4, note: 2, card: 1, identity: 1, sshKey: 1, codes: 3, trash: 2 };

test("the sidebar rows are the ones the Mac has, in its order", () => {
  assert.deepEqual(SCOPE_ROWS.map((r) => r.label), ["All Items", "Logins", "Secure Notes", "Cards", "Identities", "SSH Keys", "Codes"]);
});

test("a scope says what to list", () => {
  assert.deepEqual(listArgs("all"), { trashed: false });
  assert.deepEqual(listArgs("note"), { trashed: false, kind: "note" });
  assert.deepEqual(listArgs("sshKey"), { trashed: false, kind: "sshKey" });
  assert.deepEqual(listArgs(scopeOfCollection("a")), { trashed: false, collection: "a" });
  assert.deepEqual(listArgs("trash"), { trashed: true });
  assert.deepEqual(listArgs("codes"), { trashed: false });
});

test("counts follow the scope", () => {
  assert.equal(countOf(counts, "all"), 9);
  assert.equal(countOf(counts, "sshKey"), 1);
  assert.equal(countOf(counts, "codes"), 3);
  assert.equal(countOf(counts, "trash"), 2);
  assert.equal(countOf(counts, scopeOfCollection("b"), cs), 1);
  assert.equal(countOf(null, "all"), 0);
});

test("labels and empty states read as sentences", () => {
  assert.equal(scopeLabel(scopeOfCollection("a"), cs), "Work");
  assert.equal(scopeLabel("trash"), "Trash");
  assert.equal(scopeLabel("identity"), "Identities");
  assert.equal(emptyCopy(scopeOfCollection("a"), "", cs).text, "Drag items here to group them.");
  assert.equal(emptyCopy("card", "", cs).title, "No cards yet");
  assert.equal(emptyCopy("card", "zzz", cs).title, "No matches");
  assert.equal(selectCopy("identity", true, false), "Select an identity");
  assert.equal(selectCopy("note", true, false), "Select a secure note");
  assert.equal(selectCopy("sshKey", true, false), "Select an SSH key");
  assert.equal(selectCopy("trash", true, true), "Nothing to restore");
  assert.equal(selectCopy("all", false, true), " ");
});

test("a new item starts as the kind of the list you are in", () => {
  assert.equal(newKindFor("card"), "card");
  assert.equal(newKindFor("all"), "login");
  assert.equal(newKindFor("trash"), "login");
  assert.equal(newKindFor(scopeOfCollection("a")), "login");
});

test("unknown icon and colour keys show the defaults", () => {
  assert.equal(collectionIcon("nope"), "folder");
  assert.equal(collectionIcon("airplane"), "plane");
  assert.equal(collectionColor("nope"), "graphite");
  assert.equal(collectionColor("teal"), "teal");
});

test("moving a collection up or down among the live ones", () => {
  assert.equal(moveAfter(cs, "a", -1), undefined);
  assert.equal(moveAfter(cs, "b", -1), null, "to the top");
  assert.equal(moveAfter(cs, "c", -1), "a");
  assert.equal(moveAfter(cs, "a", 1), "b");
  assert.equal(moveAfter(cs, "b", 1), "c");
  assert.equal(moveAfter(cs, "c", 1), undefined);
  assert.equal(moveAfter(cs, "t", 1), undefined, "a trashed one doesn't move");
});

test("Add to… shows a check, a dash or nothing", () => {
  const items = [{ collections: ["a"] }, { collections: ["a", "b"] }, { collections: [] }];
  assert.equal(membership(items, "a"), "some");
  assert.equal(membership(items.slice(0, 2), "a"), "all");
  assert.equal(membership(items, "c"), "none");
  assert.equal(membership([], "a"), "none");
});

test("chips list live collections in sidebar order", () => {
  assert.deepEqual(chipsOf({ collections: ["b", "a", "t"] }, cs).map((c) => c.name), ["Work", "Home"]);
});

test("a drag carries ids and nothing else", () => {
  assert.deepEqual(decodeDrag(encodeDrag(["x", "y"])), ["x", "y"]);
  assert.deepEqual(decodeDrag("not json"), []);
  assert.deepEqual(decodeDrag('{"a":1}'), []);
  assert.deepEqual(decodeDrag('[1,"a"]'), ["a"]);
});

test("cards: the mask shows the last four only, the expiry reads MM/YYYY", () => {
  assert.equal(maskedNumber("4242"), "•••• •••• •••• 4242");
  assert.equal(maskedNumber(""), "••••••••••••");
  assert.equal(expiryText(3, 2031), "03/2031");
  assert.equal(expiryText(null, null), "");
  assert.equal(expired(3, 2020, new Date(2026, 5, 1)), true);
  assert.equal(expired(6, 2026, new Date(2026, 5, 1)), false, "valid to the end of its month");
  assert.equal(expired(5, 2026, new Date(2026, 5, 1)), true);
  assert.equal(expired(null, 2020, new Date(2026, 5, 1)), false);
});

test("Luhn is a warning for the editor", () => {
  assert.equal(luhnValid("4242 4242 4242 4242"), true);
  assert.equal(luhnValid("4242-4242-4242-4241"), false);
  assert.equal(luhnValid("12"), false);
});
