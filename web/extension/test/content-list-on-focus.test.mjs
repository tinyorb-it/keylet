// "Show the list without clicking the icon" (default on): focusing a login field opens the inline list by itself,
// once per focus; the field keeps the keyboard (the menu frame isn't focused).
import test from "node:test";
import assert from "node:assert/strict";
import { runContent, SIMPLE } from "./content-harness.mjs";

test("list on: focusing a login field asks for the menu and adds the icon", async () => {
  const page = await runContent({ html: SIMPLE, prefs: { off: false, list: true } });
  assert.equal(page.hosts().length >= 1, true, "the icon host is on the page");
  assert.equal(page.sent.includes("openMenu"), false, "nothing opens before a field is focused");
  page.doc.querySelector("#u").focus();
  await page.settle();
  assert.equal(page.sent.filter((t) => t === "openMenu").length, 1, "the list opened once");
  // Still focused and rescanned (mutations, a re-focus of the same field): it doesn't open again.
  page.doc.querySelector("#u").dispatchEvent(new page.win.Event("focusin", { bubbles: true }));
  await page.settle();
  assert.equal(page.sent.filter((t) => t === "openMenu").length, 1, "once per focus");
  const frame = page.doc.documentElement.querySelectorAll("div").length;
  assert.ok(frame >= 2, "icon host(s) plus the menu host");
  // Focus leaves the login fields, then comes back: it opens again.
  page.doc.querySelector("#u").blur();
  page.doc.body.dispatchEvent(new page.win.Event("focusin", { bubbles: true }));
  await page.settle();
  page.doc.querySelector("#p").focus();
  await page.settle();
  assert.equal(page.sent.filter((t) => t === "openMenu").length, 2);
});
