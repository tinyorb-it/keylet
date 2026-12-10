// A blocked site gets no field icon, no inline list and no save offer from the content script.
import test from "node:test";
import assert from "node:assert/strict";
import { runContent, SIMPLE } from "./content-harness.mjs";

test("blocked site: the content script stays out of the page", async () => {
  const page = await runContent({ html: SIMPLE, prefs: { off: true, list: true } });
  page.doc.querySelector("#u").focus();
  page.doc.querySelector("#u").value = "me@example.com";
  page.doc.querySelector("#u").dispatchEvent(new page.win.Event("input", { bubbles: true }));
  await page.settle();
  assert.deepEqual(page.sent, ["prefs"], "only the question about the owner's choice was asked");
  assert.equal(page.hosts().length, 0, "no icon host was added to the page");
});
