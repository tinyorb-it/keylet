// Round 8, wave 3 (Windows history half): account history (#35), generator history (#26) and the
// Recovery Kit rotation (#37). Runs on the wave 2 throwaway vault (w2lib.mjs). Build first.
import { check, results, sleep, watch, shot } from "./lib.mjs";
import { open, invoke, PW } from "./w2lib.mjs";
import { execSync } from "node:child_process";

const errs = [];
const clip = () => execSync('powershell -NoProfile -Command "Get-Clipboard"', { encoding: "utf8" }).trim();
const { main: m } = await open();
watch(m, errs, "main");
await m.setViewportSize({ width: 1000, height: 760 }).catch(() => {});
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 12).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`); }
};

// A login with two earlier passwords and an earlier username, made through the real commands.
const title = "History probe " + Date.now().toString(36);
let id;
await step("setup", async () => {
  const d = await invoke(m, "add_item", { draft: { title, username: "first-user", urls: ["https://example.org"], password: "first-Pw-1!" } });
  id = d.id;
  await invoke(m, "update_item", { itemId: id, draft: { title, username: "second-user", urls: ["https://example.org"], password: "second-Pw-2!" } });
  await invoke(m, "update_item", { itemId: id, draft: { title, username: "second-user", urls: ["https://example.org"], password: "third-Pw-3!" } });
  const h = await invoke(m, "item_history", { itemId: id });
  check("history has 2 passwords and 1 username", h.rows.filter((r) => r.field === "password").length === 2 && h.rows.filter((r) => r.field === "username").length === 1, JSON.stringify(h.rows.map((r) => r.field)));
  check("no secret leaves Rust in the list", !JSON.stringify(h).includes("first-Pw-1!") && !JSON.stringify(h).includes("second-Pw-2!"));
});

await step("history card", async () => {
  await m.getByLabel("Search").first().fill(title).catch(() => {});
  await sleep(500);
  await m.locator(".sb-list .row-main").first().click();
  const card = m.getByRole("region", { name: "History" });
  await card.waitFor({ timeout: 8000 });
  const head = card.getByRole("button", { name: /History/ });
  check("closed by default", (await head.getAttribute("aria-expanded")) === "false" && (await m.locator(".hist-body").count()) === 0);
  check("summary says 3 earlier values", /3 earlier values/.test(await head.innerText()), await head.innerText());
  await shot(m, "w3-history-closed");
  await head.click();
  await card.locator(".hist-body").waitFor();
  await sleep(300);
  check("values are masked", (await card.locator(".hist-val.pw").first().innerText()).startsWith("•"));
  check("the password mask has a fixed length", new Set(await card.locator(".hist-val.pw").allInnerTexts()).size === 1);
  check("sections in reading order", (await card.locator(".hist-sec").allTextContents()).join() === "Username,Password", (await card.locator(".hist-sec").allTextContents()).join());
  check("a username is shown in clear", /first-user/.test(await card.locator(".hist-list").first().innerText()));
  await shot(m, "w3-history-open");
  // Show
  const show = card.getByRole("button", { name: /^Show earlier password/ }).first();
  await show.click();
  await sleep(200);
  const shown = await card.locator(".hist-val.pw").first().innerText();
  check("Show reveals one earlier password", /-Pw-/.test(shown), shown);
  check("the other stays masked", (await card.locator(".hist-val.pw").last().innerText()).startsWith("•"));
  // Reveals close when the window loses focus
  await m.evaluate(() => window.dispatchEvent(new Event("blur")));
  await sleep(150);
  check("a reveal closes on blur", (await card.locator(".hist-val.pw").first().innerText()).startsWith("•"));
  // Copy
  await card.getByRole("button", { name: /^Copy earlier password/ }).first().click();
  await sleep(300);
  check("Copy puts the earlier password on the clipboard", /-Pw-/.test(clip()) && !/third/.test(clip()), clip());
  // Restore the oldest password
  const restoreBtns = card.getByRole("button", { name: /^Restore password/ });
  check("Restore is offered", (await restoreBtns.count()) === 2);
  await restoreBtns.last().click();
  await sleep(900);
  const now = await invoke(m, "reveal_field", { itemId: id, field: "password" });
  check("Restore made an earlier password the current one", now === "first-Pw-1!" || now === "second-Pw-2!", now);
  const h2 = await invoke(m, "item_history", { itemId: id });
  const all = [];
  for (const r of h2.rows.filter((r) => r.field === "password")) all.push(await invoke(m, "history_reveal", { itemId: id, key: r.key }));
  check("the value it replaced joined the history", all.includes("third-Pw-3!"), all.join());
  await shot(m, "w3-history-after-restore");
  // Keyboard: the header toggles
  await card.getByRole("button", { name: /History/ }).focus();
  await m.keyboard.press("Enter");
  await sleep(250);
  check("Enter toggles the card", (await m.locator(".hist-body").count()) === 0 || (await card.getByRole("button", { name: /History/ }).getAttribute("aria-expanded")) === "false");
});

await step("no history, no card", async () => {
  const d = await invoke(m, "add_item", { draft: { title: "No history " + title, username: "u", password: "p-1" } });
  await m.getByLabel("Search").first().fill("No history " + title).catch(() => {});
  await sleep(500);
  await m.locator(".sb-list .row-main").first().click();
  await sleep(500);
  check("a login without earlier values shows no History card", (await m.getByRole("region", { name: "History" }).count()) === 0, d.id);
  await m.getByLabel("Search").first().fill("").catch(() => {});
});

await step("generator history", async () => {
  await m.keyboard.press("Escape");
  await m.keyboard.press("Control+Alt+g");
  const g = m.getByRole("dialog", { name: "Password generator" });
  await g.waitFor();
  await sleep(400);
  const hist = g.getByRole("region", { name: "Generator history" });
  await invoke(m, "generator_clear");
  await g.getByRole("button", { name: /^History/ }).first().focus();
  const before = (await invoke(m, "generator_history")).length;
  check("history starts empty after Clear", before === 0);
  // Moving a slider must not remember anything.
  await g.getByRole("slider").first().press("ArrowRight");
  await g.getByRole("slider").first().press("ArrowRight");
  await sleep(300);
  check("a slider tick is not remembered", (await invoke(m, "generator_history")).length === 0);
  await g.getByRole("button", { name: /^Copy/ }).first().click();
  await sleep(500);
  const copied = clip();
  const rows = await invoke(m, "generator_history");
  check("Copy remembers the value", rows.length === 1 && rows[0].kind === "password", JSON.stringify(rows));
  check("the list carries no value", !JSON.stringify(rows).includes(copied));
  await hist.getByRole("button", { name: /^History/ }).click();
  await sleep(350);
  check("opens on demand and is masked", (await hist.locator(".hist-val.pw").first().innerText()).startsWith("•"));
  await hist.getByRole("button", { name: /^Show/ }).first().click();
  await sleep(200);
  check("Show reveals the same value", (await hist.locator(".hist-val.pw").first().innerText()) === copied);
  await shot(m, "w3-generator-history");
  // Clear asks first, and Esc answers that question, not the sheet
  await hist.getByRole("button", { name: "Clear history" }).click();
  await sleep(200);
  check("Clear history asks first", (await hist.getByRole("group", { name: /Clear the generator history/ }).count()) === 1 && (await invoke(m, "generator_history")).length === 1);
  await m.keyboard.press("Escape");
  await sleep(250);
  check("Esc cancels the question, not the sheet", (await g.count()) === 1 && (await hist.getByRole("group", { name: /Clear the generator history/ }).count()) === 0);
  await hist.getByRole("button", { name: "Clear history" }).click();
  await hist.getByRole("button", { name: "Clear history" }).last().click();
  await sleep(400);
  check("Clear history empties it", (await invoke(m, "generator_history")).length === 0);
  await m.keyboard.press("Escape");
});

await step("recovery kit", async () => {
  await m.keyboard.press("Control+,");
  // Settings is one page now (round 8, #19): there are no tabs to open.
  await m.locator(".settings .sx-card").first().waitFor();
  await m.getByRole("button", { name: "Make a new Recovery Kit…" }).click();
  const dlg = m.getByRole("dialog", { name: "Make a new Recovery Kit" });
  await dlg.waitFor();
  await dlg.getByLabel("Master password").fill("wrong password");
  await dlg.getByRole("button", { name: "Make new kit" }).click();
  await dlg.getByRole("alert").waitFor({ timeout: 30000 }).catch(() => {});
  check("a wrong password stays on the question", (await dlg.getByRole("alert").count()) === 1);
  await dlg.getByLabel("Master password").fill(PW);
  await dlg.getByRole("button", { name: "Make new kit" }).click();
  const kit = m.getByRole("dialog", { name: "New Recovery Kit" });
  await kit.waitFor();
  const key = (await kit.getByLabel("Recovery Key").innerText()).trim();
  check("a new key is shown", key.length >= 20, key.slice(0, 6) + "…");
  await shot(m, "w3-recovery-new");
  // Cancel throws it away
  await kit.getByRole("button", { name: "Cancel" }).click();
  await sleep(400);
  check("Cancel closes without committing", (await m.getByRole("dialog", { name: "New Recovery Kit" }).count()) === 0);
  // Again, and commit
  await m.getByRole("button", { name: "Make a new Recovery Kit…" }).click();
  await m.getByRole("dialog", { name: "Make a new Recovery Kit" }).getByLabel("Master password").fill(PW);
  await m.getByRole("dialog", { name: "Make a new Recovery Kit" }).getByRole("button", { name: "Make new kit" }).click();
  const kit2 = m.getByRole("dialog", { name: "New Recovery Kit" });
  await kit2.waitFor();
  const key2 = (await kit2.getByLabel("Recovery Key").innerText()).trim();
  check("each attempt is a new key", key2 !== key);
  await kit2.getByRole("button", { name: "I've saved it" }).click();
  // Committing the kit takes a few seconds (3.6 s measured on the test PC): wait for the dialog, not a fixed 700 ms.
  await m.getByRole("dialog", { name: "New Recovery Kit" }).waitFor({ state: "hidden", timeout: 20000 }).catch(() => {});
  check("saving closes the dialog", (await m.getByRole("dialog", { name: "New Recovery Kit" }).count()) === 0);
  check("the vault has a recovery kit", (await invoke(m, "has_recovery")) === true);
  await m.keyboard.press("Escape");
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);
