// "Show the list" off: the field icon still shows, but focusing a field opens nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { runContent, SIMPLE } from "./content-harness.mjs";

test("list off: the icon shows and focusing a field does not open the list", async () => {
  const page = await runContent({ html: SIMPLE, prefs: { off: false, list: false } });
  page.doc.querySelector("#u").focus();
  await page.settle();
  assert.equal(page.sent.includes("openMenu"), false);
  assert.equal(page.hosts().length >= 1, true, "the icon is there");
});
