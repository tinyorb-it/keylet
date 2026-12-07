// Round 8, wave 6 (Windows): ADR 0010 C/D, "Delete existing history…" and "Remove this and older values", through the
// real window. Runs on its own throwaway vault under %TEMP%\keylet-e2e\vault-t11, made fresh every time. Build first
// (`pnpm build`, then `cargo build` in src-tauri).
//
// It covers: a wrong master password (the same message as unlock, nothing deleted), the unlock back-off (five wrong
// passwords, then "Too many tries" even for the right one, then it works again), "Remove this and older values" (the value
// and every older one of that field go; a newer earlier value, other fields, other logins and the current value stay),
// "Delete existing history…" from Settings (every login's history goes, the open History card reloads and goes, current
// values stay), the ADR's wording after a purge ("Deleted from this device's history. …", never "all devices"), and that the
// value current at the purge becomes history again once it is replaced (the C/D review, fix 1).
//
// What it cannot do: the harness drives ONE app at a time, so there is no second device to receive the purge. Convergence,
// the floors and the other device are covered by the core's own tests (keylet-sync, keylet-vault, keylet-ffi).
import { check, launch, page, results, sleep, shot, watch, SCRATCH } from "./lib.mjs";
import { join } from "node:path";

const PW = "round eight history delete password 42";
const VAULT = join(SCRATCH, "vault-t11");
const NOTICE = "Deleted from this device's history. Your other devices delete it when they next sync, if they run this version or later. Until every device has synced, and on removed devices, older copies can remain.";
const WRONG = "That password isn't right. Try again.";
const TOO_MANY = "Too many tries. Wait a moment, then try again.";
const errs = [];

const { connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const m = await page(browser, "main");
await m.waitForLoadState("domcontentloaded");
watch(m, errs, "main");
await m.setViewportSize({ width: 1100, height: 760 }).catch(() => {});
const invoke = (c, a = {}) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
/** The error a command rejects with (its code), or null when it worked. */
const refused = (c, a = {}) =>
  m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a).then(() => null, (e) => e?.code ?? String(e)), [c, a]);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 8).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const dialog = (name) => m.getByRole("dialog", { name });
/** Every earlier value of one field of a login, in clear (through the same commands the card uses). */
const earlier = async (id, field) => {
  const h = await invoke("item_history", { itemId: id });
  const out = [];
  for (const r of h.rows.filter((r) => r.field === field)) out.push(await invoke("history_reveal", { itemId: id, key: r.key }));
  return out.sort();
};
const draft = (title, username, password) => ({ title, username, urls: ["https://example.org"], password });

// A vault of its own.
await m.getByRole("button", { name: "Create my vault" }).click();
await m.getByLabel("Master password").fill(PW);
await m.getByLabel("Type it again").fill(PW);
await m.getByRole("button", { name: "Create vault" }).click();
await m.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 120000 });
await m.getByLabel("I saved my Recovery Key somewhere safe.").check();
await m.getByRole("button", { name: "Open my vault" }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
await sleep(500);

// Login A: passwords a1..a4 (a4 is current), usernames ann-1, ann-2 (ann-2 is current). Login B: b1..b3.
const tag = Date.now().toString(36);
const TA = `Hist A ${tag}`;
const TB = `Hist B ${tag}`;
let idA, idB;
await step("setup", async () => {
  const a = await invoke("add_item", { draft: draft(TA, "ann-1", "a1-pass") });
  idA = a.id;
  for (const [u, p] of [["ann-2", "a2-pass"], ["ann-2", "a3-pass"], ["ann-2", "a4-pass"]]) {
    await sleep(25);
    await invoke("update_item", { itemId: idA, draft: draft(TA, u, p) });
  }
  const b = await invoke("add_item", { draft: draft(TB, "bob", "b1-pass") });
  idB = b.id;
  for (const p of ["b2-pass", "b3-pass"]) {
    await sleep(25);
    await invoke("update_item", { itemId: idB, draft: draft(TB, "bob", p) });
  }
  check("A has three earlier passwords and one earlier username", (await earlier(idA, "password")).join() === "a1-pass,a2-pass,a3-pass" && (await earlier(idA, "username")).join() === "ann-1");
  check("B has two earlier passwords", (await earlier(idB, "password")).join() === "b1-pass,b2-pass");
});

// ================================================================ Remove this and older values
await step("the History card offers Remove this and older values on every earlier value", async () => {
  await m.getByLabel("Search").first().fill(TA).catch(() => {});
  await sleep(600);
  await m.locator(".sb-list .row-main").first().click();
  const card = m.getByRole("region", { name: "History" });
  await card.waitFor({ timeout: 8000 });
  await card.getByRole("button", { name: /History/ }).first().click();
  await card.locator(".hist-body").waitFor();
  await sleep(300);
  check("four earlier values show four remove buttons", (await card.locator(".hist-row").count()) === 4 && (await card.getByRole("button", { name: /^Remove this .* and older ones$/ }).count()) === 4);
  const one = card.getByRole("button", { name: "Remove this password and older ones" }).first();
  check("the button is called Remove this and older values", (await one.getAttribute("title")) === "Remove this and older values");
  await shot(m, "card-open");
});

let removeDialog;
await step("a wrong master password: the unlock message, nothing deleted", async () => {
  const card = m.getByRole("region", { name: "History" });
  // Newest first: a3, a2, a1. The middle one (a2) goes, with a1; a3 stays.
  await card.getByRole("button", { name: "Remove this password and older ones" }).nth(1).click();
  removeDialog = dialog("Remove this password and older ones?");
  await removeDialog.waitFor({ timeout: 5000 });
  const text = await removeDialog.innerText();
  check("the dialog says what goes and what stays", /removes this value and every older value of this field, including earlier copies of it from a restore/.test(text) && /current value, aren't touched/.test(text) && /can't be undone/.test(text), text.slice(0, 200));
  check("it asks for the master password and nothing else", (await removeDialog.locator("input").count()) === 1 && (await removeDialog.getByLabel("Master password").count()) === 1);
  await shot(m, "remove-dialog");
  await removeDialog.getByLabel("Master password").fill("not the password");
  await removeDialog.getByRole("button", { name: "Remove", exact: true }).click();
  await removeDialog.getByRole("alert").waitFor({ timeout: 20000 });
  check("a wrong password shows the unlock message", (await removeDialog.getByRole("alert").innerText()) === WRONG, await removeDialog.getByRole("alert").innerText());
  check("the dialog stays open", await removeDialog.isVisible());
  check("nothing was deleted", (await earlier(idA, "password")).join() === "a1-pass,a2-pass,a3-pass");
  await shot(m, "remove-wrong");
});

await step("the unlock back-off applies: five wrong passwords, then Too many tries, then it works again", async () => {
  // One wrong password so far (the dialog's). Four more make five; the core counts them across every call that asks.
  const codes = [];
  for (let i = 0; i < 4; i++) codes.push(await refused("history_delete_all", { password: "still wrong" }));
  check("four more wrong passwords are wrong_password", codes.every((c) => c === "wrong_password"), codes.join());
  check("the sixth try is refused as rate_limited, right password or not", (await refused("history_delete_all", { password: PW })) === "rate_limited");
  check("and nothing was deleted by it", (await earlier(idA, "password")).length === 3);
  // The window is one second at the fifth failure. Let it pass, fail once more (two seconds), and try the right one at once.
  await sleep(1300);
  check("after the wait a wrong one is wrong_password again", (await refused("history_delete_all", { password: "wrong again" })) === "wrong_password");
  await removeDialog.getByLabel("Master password").fill(PW);
  await removeDialog.getByRole("button", { name: "Remove", exact: true }).click();
  await removeDialog.getByRole("alert").waitFor({ timeout: 20000 });
  const msg = await removeDialog.getByRole("alert").innerText();
  check("the right password during the back-off says Too many tries", msg === TOO_MANY, msg);
  check("the dialog stays open and nothing was deleted", (await removeDialog.isVisible()) && (await earlier(idA, "password")).length === 3);
  await shot(m, "remove-backoff");
  await sleep(2400);
});

await step("the right password removes this value and the older ones, and shows the ADR's wording", async () => {
  await removeDialog.getByRole("button", { name: "Remove", exact: true }).click();
  await removeDialog.waitFor({ state: "detached", timeout: 30000 });
  const card = m.getByRole("region", { name: "History" });
  await sleep(600);
  check("a2 and a1 are gone, a3 stays", (await earlier(idA, "password")).join() === "a3-pass", (await earlier(idA, "password")).join());
  check("the username history is untouched", (await earlier(idA, "username")).join() === "ann-1");
  check("the other login's history is untouched", (await earlier(idB, "password")).join() === "b1-pass,b2-pass");
  check("the current password is kept", (await invoke("reveal_field", { itemId: idA, field: "password" })) === "a4-pass");
  check("the card shows the smaller history", (await card.locator(".hist-row").count()) === 2, String(await card.locator(".hist-row").count()));
  check("the card says 2 earlier values", /2 earlier values/.test(await card.getByRole("button", { name: /History/ }).first().innerText()));
  const note = await card.locator(".hist-deleted").innerText();
  check("the ADR's wording follows", note === NOTICE, note);
  check("it never says all devices", !/all (of your )?devices/i.test(note));
  await shot(m, "after-remove");
});

// ================================================================ Delete existing history… (Settings)
await step("Settings: Delete existing history… says what goes and what stays", async () => {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(400);
  const row = m.locator(".sx-item", { hasText: "Delete existing history" });
  check("a row named Delete existing history", (await row.count()) === 1);
  await row.getByRole("button", { name: "Delete existing history…" }).click();
  const d = dialog("Delete existing history?");
  await d.waitFor({ timeout: 5000 });
  const text = await d.innerText();
  check("it lists what goes and says current values stay", /every earlier username, password, website, note and one-time-code secret kept for your logins\. Current values stay\. It can't be undone\./.test(text), text.slice(0, 220));
  check("it names the copies that remain", /Recovery Kit backups and in Keylet Sync data the server hasn't expired remain until they update or expire/.test(text));
  await shot(m, "delete-all-dialog");
  await d.getByLabel("Master password").fill("wrong wrong");
  await d.getByRole("button", { name: "Delete history" }).click();
  await d.getByRole("alert").waitFor({ timeout: 20000 });
  check("a wrong password shows the unlock message", (await d.getByRole("alert").innerText()) === WRONG);
  check("nothing was deleted", (await earlier(idA, "password")).length === 1 && (await earlier(idB, "password")).length === 2);
  await d.getByLabel("Master password").fill(PW);
  await d.getByRole("button", { name: "Delete history" }).click();
  await d.waitFor({ state: "detached", timeout: 30000 });
  await sleep(400);
  const note = await m.locator("#s-history-deleted").innerText();
  check("the ADR's wording follows in Settings", note === NOTICE, note);
  await shot(m, "delete-all-done");
  check("every login's history is gone", (await invoke("item_history", { itemId: idA })).rows.length === 0 && (await invoke("item_history", { itemId: idB })).rows.length === 0);
  check("current values stay", (await invoke("reveal_field", { itemId: idA, field: "password" })) === "a4-pass" && (await invoke("reveal_field", { itemId: idB, field: "password" })) === "b3-pass");
  check("the current username stays", (await invoke("get_item", { itemId: idA })).username === "ann-2");
  await m.keyboard.press("Escape");
  await m.locator(".settings .sx-card").first().waitFor({ state: "detached", timeout: 5000 });
});

await step("the open History card reloaded and went", async () => {
  await sleep(500);
  check("the card under Settings has no history to show", (await m.getByRole("region", { name: "History" }).count()) === 0);
  await shot(m, "card-after-delete-all");
});

await step("the value current at the purge becomes history once it is replaced", async () => {
  await invoke("update_item", { itemId: idA, draft: draft(TA, "ann-2", "a5-pass") });
  check("a4 is history now", (await earlier(idA, "password")).join() === "a4-pass", (await earlier(idA, "password")).join());
  check("and the purged values stay gone", !(await earlier(idA, "password")).some((p) => /^a[123]-pass$/.test(p)));
});

await step("no password is in a history list", async () => {
  check("item_history carries no secret", !JSON.stringify(await invoke("item_history", { itemId: idA })).includes("a4-pass"));
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);
