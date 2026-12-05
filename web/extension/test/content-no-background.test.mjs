// The background can't answer (service worker gone, extension just reloaded): the page behaves as it did before
// these settings existed, with the icon and the automatic list.
import test from "node:test";
import assert from "node:assert/strict";
import { runContent, SIMPLE } from "./content-harness.mjs";

test("a failed prefs request falls back to icon and list", async () => {
  const page = await runContent({ html: SIMPLE, prefs: "fail" });
  assert.equal(page.hosts().length >= 1, true);
  page.doc.querySelector("#u").focus();
  await page.settle();
  assert.equal(page.sent.filter((t) => t === "openMenu").length, 1);
});
