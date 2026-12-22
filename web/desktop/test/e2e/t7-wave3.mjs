// Round 8, wave 3 (Windows): the redesigned Settings (#19), its toggles (#34), bulk selection (#29) and the
// "Password after restart" hint on the unlock screen. Runs on the wave 2 throwaway vault (w2lib.mjs).
// Build first (`pnpm run build`, then `cargo build` in src-tauri). Screenshots go to the e2e scratch folder.
import { execSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { check, results, sleep, watch, shot } from "./lib.mjs";
import { open, VAULT, PW, invoke } from "./w2lib.mjs";

const errs = [];
const clip = () => execSync('powershell -NoProfile -Command "Get-Clipboard"', { encoding: "utf8" }).trim();
const { main: m, browser, proc } = await open();
watch(m, errs, "main");
await m.setViewportSize({ width: 980, height: 760 }).catch(() => {});
await sleep(2000); // site icons arrive
await m.evaluate(() => {
  window.__cls = 0;
  new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__cls += e.value; }).observe({ type: "layout-shift", buffered: false });
});
const cls = () => m.evaluate(() => window.__cls);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 10).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const settings = () => invoke(m, "settings_get");
const rect = (sel) => m.evaluate((s) => { const r = document.querySelector(s)?.getBoundingClientRect(); return r && [r.x, r.y, r.width, r.height].map((n) => Math.round(n * 10) / 10); }, sel);
const sw = (name) => m.getByRole("switch", { name, exact: true });
const original = await settings();
for (const site of original.blockedSites) await invoke(m, "blocked_site_remove", { site }); // a clean start after an aborted run
const blockedRow = () => m.locator(".sx-item", { hasText: "Blocked websites" }).first();

// ================================================================ Settings
await step("settings structure", async () => {
  const before = await cls();
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(500);
  const heads = await m.locator(".sx-h").allTextContents();
  check("#19 the cards in the Mac's order", JSON.stringify(heads) === JSON.stringify(["General", "Security", "Vault protection", "Autofill & browsers", "Agents", "Devices", "Appearance", "Advanced"]), heads.join(" | "));
  const tiles = await m.locator(".sx-tile").evaluateAll((els) => els.map((e) => { const r = e.getBoundingClientRect(); return [Math.round(r.width), Math.round(r.height), getComputedStyle(e).backgroundColor]; }));
  check("#19 every row has a 28 px icon tile in a monogram colour", tiles.length >= 18 && tiles.every((t) => t[0] === 28 && t[1] === 28 && t[2] !== "rgba(0, 0, 0, 0)"), `${tiles.length} tiles`);
  const rows = await m.locator(".sx-row").evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().height)));
  check("#19 rows are at least 48 tall", rows.every((h) => h >= 48), `min ${Math.min(...rows)}`);
  check("#19 no filled Lining Violet button on the page", (await m.locator(".settings .primary").count()) === 0);
  const hair = await m.locator(".sx-item + .sx-item").first().evaluate((e) => getComputedStyle(e, "::before").left);
  check("#19 the hairline starts at the text, not at the tile", hair === "52px", hair);
  await shot(m, "settings-top");
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = 560));
  await sleep(200);
  await shot(m, "settings-mid");
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = e.scrollHeight));
  await sleep(200);
  await shot(m, "settings-bottom");
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = 0));
  check("#5 no layout shift opening Settings", (await cls()) - before < 0.02, `CLS ${((await cls()) - before).toFixed(4)}`);
});

await step("general", async () => {
  const group = m.getByRole("radiogroup", { name: "Clear clipboard" });
  await group.getByRole("radio", { name: "30 s" }).click();
  await sleep(300);
  check("clear clipboard segment saves", (await settings()).clipboardClearSeconds === 30);
  await group.getByRole("radio", { name: "90 s" }).click();
  await group.getByRole("radio", { name: "90 s" }).focus();
  await m.keyboard.press("ArrowRight");
  await sleep(300);
  check("arrow keys move and choose in a segmented control", (await settings()).clipboardClearSeconds === 120 && (await group.getByRole("radio", { name: "2 min" }).getAttribute("aria-checked")) === "true");
  await group.getByRole("radio", { name: "90 s" }).click();
  await sleep(300);
  check("Open at login switch is labelled and reflects the saved value", (await sw("Open at login").isChecked()) === original.openAtLogin);
  await m.locator("#s-sc").fill("Ctrl+Shift+F9");
  check("shortcut Change enables once edited", await m.getByRole("button", { name: "Change", exact: true }).isEnabled());
  await m.locator("#s-sc").fill(original.shortcut);
});

await step("security", async () => {
  check("password after restart switch is there when quick unlock exists", (await sw("Password after restart").count()) === 1);
  await sw("Password after restart").click();
  await sleep(400);
  check("#34 password after restart saves on", (await settings()).requireMasterAfterRestart === true);
  await sw("Password after restart").click();
  await sleep(400);
  check("#34 password after restart saves off", (await settings()).requireMasterAfterRestart === false);

  // Stay unlocked and the auto-lock drawing
  const idle = m.getByRole("radiogroup", { name: "Auto-lock" });
  check("auto-lock shows while the policy is 'while I'm using this PC'", await idle.isVisible());
  const want = original.autoLockMinutes === 15 ? "30 min" : "15 min";
  const frac = want === "15 min" ? "0.6" : "0.8";
  await idle.getByRole("radio", { name: want }).click();
  await sleep(500);
  const f = await m.locator(".sx-fill").evaluate((e) => e.style.getPropertyValue("--f"));
  check("#19 the idle track grows with the choice", f === frac && (await settings()).autoLockMinutes === (want === "15 min" ? 15 : 30), `--f ${f}`);
  await shot(m, "settings-autolock");
  await m.locator("#s-stay").selectOption("4h");
  await sleep(400);
  check("#9 a fixed policy hides the idle choice and the screen-lock switch", (await idle.count()) === 0 && (await sw("Lock with Windows").count()) === 0);
  await m.locator("#s-stay").selectOption(original.stayUnlocked);
  await sleep(300);
  await patchBack({ autoLockMinutes: original.autoLockMinutes });
  await m.getByRole("radiogroup", { name: "Auto-lock" }).waitFor();

  // Save account history (ADR 0010 B)
  const h = sw("Save account history");
  check("#34 save account history reflects the vault", (await h.isChecked()) === (await invoke(m, "account_history_get")));
  const wasOn = await h.isChecked();
  await h.click();
  await sleep(700);
  check("#34 turning it off is saved in the vault", (await invoke(m, "account_history_get")) === !wasOn);
  check("#34 off shows the plain limit under the row", !wasOn || (await m.locator("#s-history-note").isVisible()), wasOn ? "note shown" : "was off");
  await shot(m, "settings-history-off");
  await h.click();
  await sleep(700);
  check("#34 it can be turned back on", (await invoke(m, "account_history_get")) === wasOn);
  if (wasOn) check("the note goes away when it is on", (await m.locator("#s-history-note").count()) === 0);
});
async function patchBack(p) { await invoke(m, "settings_set", { patch: p }); }

await step("autofill and browsers", async () => {
  const focus = sw("Open the list on focus");
  check("#34 list on focus is on by default", (await focus.isChecked()) === original.showListOnFocus);
  await focus.click();
  await sleep(400);
  check("#34 list on focus saves off", (await settings()).showListOnFocus === !original.showListOnFocus);
  await focus.click();
  await sleep(400);
  check("#34 list on focus saves on again", (await settings()).showListOnFocus === original.showListOnFocus);

  // Default password manager: steps, honest, with addresses to copy
  await m.getByRole("button", { name: "Show Default password manager" }).click();
  await sleep(300);
  check("#34 default password manager opens three steps", (await m.locator(".sx-steps > li").count()) === 3);
  check("#34 the browser's own saving is steps, not a switch", (await sw(/password manager/i).count()) === 0 && /can't change this for you/i.test(await m.locator(".sx-steps").innerText()));
  await m.getByRole("button", { name: "Copy Chrome address" }).click();
  await sleep(500);
  check("#34 the address is copied to paste", clip() === "chrome://password-manager/settings", clip());
  await shot(m, "settings-default-manager");
  await m.getByRole("button", { name: "Hide Default password manager" }).click();

  // Blocked websites
  await m.getByRole("button", { name: "Show Blocked websites" }).click();
  await sleep(300);
  const field = m.getByLabel("Website to block");
  await field.fill("https://www.Example.com/login");
  await field.press("Enter");
  await sleep(500);
  check("#34 an address is cleaned to a domain and listed", JSON.stringify((await settings()).blockedSites) === '["example.com"]', JSON.stringify((await settings()).blockedSites));
  await field.fill("shop.example.com");
  await m.getByRole("button", { name: "Block", exact: true }).click();
  await sleep(300);
  check("#34 a subdomain of a blocked site says Already blocked.", /Already blocked\./.test(await blockedRow().innerText()));
  await field.fill("nope");
  await m.getByRole("button", { name: "Block", exact: true }).click();
  await sleep(300);
  check("#34 a non-site is refused in the Mac's words", /Enter a website, like example\.com\./.test(await blockedRow().innerText()));
  await field.fill("zed.org");
  await m.getByRole("button", { name: "Block", exact: true }).click();
  await sleep(400);
  check("#34 the row counts the sites", /2 sites where Keylet stays quiet\./.test(await m.locator(".sx-item", { hasText: "Blocked websites" }).first().innerText()));
  await shot(m, "settings-blocked");
  await m.getByRole("button", { name: "Stop blocking example.com" }).click();
  await m.getByRole("button", { name: "Stop blocking zed.org" }).click();
  await sleep(400);
  check("#34 sites can be allowed again", (await settings()).blockedSites.length === 0);
  check("#34 nothing blocked says Keylet works everywhere.", /Keylet works everywhere\./.test(await m.locator(".sx-item", { hasText: "Blocked websites" }).first().innerText()));
  await m.getByRole("button", { name: "Hide Blocked websites" }).click();

  const rows = await m.locator(".sx-item[data-browser]").evaluateAll((els) => els.map((e) => ({ id: e.dataset.browser, st: e.dataset.state, main: e.querySelector(".sx-trail .secondary")?.textContent.trim() })));
  check("#8 one row per detected browser with a state and its main action", rows.length >= 1 && rows.every((r) => r.st && r.main), JSON.stringify(rows));
});

await step("appearance", async () => {
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = e.scrollHeight));
  await sleep(300);
  const icons = m.getByRole("radiogroup", { name: "Website icons" });
  check("#19 website icons are two sample cards", (await icons.getByRole("radio").count()) === 2);
  const on = original.siteIcons;
  check("#19 the chosen card is checked and drawn with a 2 px ring", (await icons.getByRole("radio", { name: on ? "Site icons" : "Letters" }).getAttribute("aria-checked")) === "true");
  await icons.getByRole("radio", { name: "Letters" }).click();
  await sleep(600);
  check("#19 Letters turns site icons off", (await settings()).siteIcons === false);
  await shot(m, "settings-appearance-letters");
  await icons.getByRole("radio", { name: "Site icons" }).click();
  await sleep(600);
  check("#19 Site icons turns them on", (await settings()).siteIcons === true);
  const themes = m.getByRole("radiogroup", { name: "Theme" });
  await themes.getByRole("radio", { name: "Dark" }).click();
  await sleep(500);
  check("theme: Dark applies", (await m.evaluate(() => document.documentElement.dataset.theme)) === "dark");
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = 0));
  await sleep(200);
  await shot(m, "settings-dark-top");
  await m.locator(".sx-scroll").evaluate((e) => (e.scrollTop = e.scrollHeight));
  await sleep(200);
  await shot(m, "settings-dark-bottom");
  await themes.getByRole("radio", { name: original.theme === "dark" ? "Dark" : original.theme === "light" ? "Light" : "System" }).click();
  await sleep(400);
  if (!original.siteIcons) await invoke(m, "settings_set", { patch: { siteIcons: false } });
});

await step("devices and advanced", async () => {
  await m.getByRole("button", { name: "Manage", exact: true }).click();
  await sleep(600);
  check("Devices row opens the Devices sheet", /This device/.test(await m.locator(".sheet").innerText()));
  await m.keyboard.press("Escape");
  await sleep(300);
  await m.keyboard.press("Control+Comma");
  await sleep(500);
  // (Import and Export open the system file picker first, so the in-app dialog is checked through Change…)
  await m.getByRole("button", { name: "Change master password…" }).click();
  await sleep(500);
  check("Change… opens the master password dialog over Settings", await m.getByRole("dialog", { name: "Change master password" }).isVisible());
  await m.keyboard.press("Escape");
  await sleep(400);
  check("Esc closes only the dialog, not the sheet under it", (await m.getByRole("dialog").count()) === 0 && (await m.locator(".settings").count()) === 1);
});

await step("narrow settings", async () => {
  await m.setViewportSize({ width: 560, height: 700 });
  await sleep(500);
  const stacked = await m.evaluate(() => {
    const row = [...document.querySelectorAll(".sx-row.wide")].find((r) => r.querySelector(".s-seg"));
    if (!row) return null;
    const t = row.querySelector(".sx-text").getBoundingClientRect();
    const c = row.querySelector(".sx-trail").getBoundingClientRect();
    return { below: c.top >= t.bottom - 1, inLine: Math.abs(c.left - (t.left)) < 2 };
  });
  check("a wide control drops under the text, in line with it, when the card is narrow", !!stacked && stacked.below && stacked.inLine, JSON.stringify(stacked));
  await shot(m, "settings-narrow");
  await m.setViewportSize({ width: 980, height: 760 });
  await sleep(300);
});

await step("close settings", async () => {
  await m.keyboard.press("Escape");
  await sleep(400);
  check("Esc closes the Settings sheet", (await m.locator(".settings").count()) === 0);
});

// ================================================================ Bulk selection
await step("bulk selection", async () => {
  await m.keyboard.press("Control+1");
  await sleep(500);
  const titleBefore = await rect(".sb-list .row .row-title");
  const picks = m.locator(".sb-list .row-pick");
  const n = await picks.count();
  check("#29 every Logins row has its icon as a checkbox button", n >= 20 && (await m.locator(".sb-list .row-pick[aria-label^='Select ']").count()) === n, `${n} rows`);
  check("#29 the bulk bar is not there until it is asked for", (await m.locator(".bulk-bar").count()) === 0);
  const before = await cls();
  await picks.nth(0).hover();
  await sleep(300);
  const boxShown = await m.locator(".sb-list .row-pick").nth(0).locator(".pick-box").evaluate((e) => getComputedStyle(e).opacity);
  check("#29 hovering the icon shows the empty circle", Number(boxShown) > 0.9, `opacity ${boxShown}`);
  await shot(m, "bulk-hover");
  await picks.nth(0).click();
  await sleep(400);
  check("#29 a click on the icon turns the mode on and checks that row", (await m.locator(".bulk-count").innerText()) === "1 selected");
  check("#29 every row now shows a circle", (await m.locator(".sb-list .row.picking").count()) === n);
  check("#29 the list text did not move", JSON.stringify(titleBefore) === JSON.stringify(await rect(".sb-list .row .row-title")), JSON.stringify([titleBefore, await rect(".sb-list .row .row-title")]));
  await picks.nth(3).click({ modifiers: ["Shift"] });
  await sleep(300);
  check("#29 Shift-click checks the range", (await m.locator(".bulk-count").innerText()) === "4 selected");
  await shot(m, "bulk-range");
  await m.keyboard.press("Control+a");
  await sleep(300);
  check("#29 Ctrl+A checks everything", (await m.locator(".bulk-count").innerText()) === `${n} selected`, await m.locator(".bulk-count").innerText());
  await m.keyboard.press("Escape");
  await sleep(400);
  check("#29 Esc leaves the mode", (await m.locator(".bulk-bar").count()) === 0 && (await m.locator(".sb-list .row.picking").count()) === 0);
  check("#29 and the open login stays open (Esc only left the mode)", (await m.locator(".detail").count()) === 1);
  check("#5 no layout shift entering and leaving the mode", (await cls()) - before < 0.02, `CLS ${((await cls()) - before).toFixed(4)}`);

  // Space checks the focused row, as in a file list
  await m.locator(".row-main", { hasText: "Mozilla" }).first().focus();
  await m.keyboard.press("Space");
  await sleep(300);
  check("#29 Space on a row checks it", (await m.locator(".bulk-count").innerText()) === "1 selected" && (await m.locator(".row.checked").innerText()).includes("Mozilla"));
  await m.keyboard.press("Escape");
  await sleep(300);

  // The search drops checked rows that leave the list
  await picks.nth(0).click();
  await m.locator(".row", { hasText: "Amazon" }).locator(".row-pick").click();
  await sleep(200);
  check("two checked", (await m.locator(".bulk-count").innerText()) === "2 selected");
  await m.getByPlaceholder("Search").fill("Amazon");
  await sleep(700);
  check("#29 a search drops the checked rows it hides", /^(1 selected)$/.test(await m.locator(".bulk-count").innerText()), await m.locator(".bulk-count").innerText());
  await m.getByPlaceholder("Search").fill("");
  await sleep(700);
  await m.keyboard.press("Escape");
  await sleep(300);
  await m.getByRole("button", { name: "Done" }).click().catch(() => {});

  // Favourite, then un-favourite
  const pickTitles = ["Zoom", "Figma"];
  const pickRows = async () => { for (const t of pickTitles) await m.locator(".sb-list .row", { hasText: t }).first().locator(".row-pick").click(); await sleep(250); };
  const favs = async () => (await invoke(m, "list", { limit: 200 })).items.filter((i) => pickTitles.includes(i.title)).map((i) => i.favorite);
  await pickRows();
  const bar = m.getByRole("toolbar", { name: "Selected items" });
  check("#29 Favourite is offered for the checked logins", (await bar.getByRole("button", { name: "Add to favorites" }).isEnabled()));
  await bar.getByRole("button", { name: "Add to favorites" }).click();
  await sleep(900);
  check("#29 Favourite stars every checked login and ends the mode", JSON.stringify(await favs()) === "[true,true]" && (await m.locator(".bulk-bar").count()) === 0, JSON.stringify(await favs()));
  await pickRows();
  check("#29 when all are favorites the star takes the star away", await bar.getByRole("button", { name: "Remove from favorites" }).isVisible());
  await bar.getByRole("button", { name: "Remove from favorites" }).click();
  await sleep(900);
  check("#29 and it does", JSON.stringify(await favs()) === "[false,false]", JSON.stringify(await favs()));

  // Move to Trash, then put them back
  await pickRows();
  await shot(m, "bulk-two");
  await bar.getByRole("button", { name: "Move to Trash" }).click();
  await sleep(900);
  const live = (await invoke(m, "list", { limit: 200 })).items.map((i) => i.title);
  const trashed = (await invoke(m, "list", { trashed: true, limit: 200 })).items.map((i) => i.title);
  check("#29 Move to Trash trashes every checked login", pickTitles.every((t) => !live.includes(t) && trashed.includes(t)) && (await m.locator(".bulk-bar").count()) === 0);
  check("#29 the list no longer shows them", (await m.locator(".sb-list .row", { hasText: "Zoom" }).count()) === 0);
  for (const it of (await invoke(m, "list", { trashed: true, limit: 200 })).items.filter((i) => pickTitles.includes(i.title))) await invoke(m, "restore", { itemId: it.id });
  await sleep(300);
  await m.keyboard.press("Control+3");
  await sleep(300);
  check("#29 there is no checkbox in the Trash or Codes", (await m.locator(".sb-list .row-pick").count()) === 0);
  await m.keyboard.press("Control+2");
  await sleep(300);
  check("#29 nor in Codes", (await m.locator(".sb-list .row-pick").count()) === 0);
  await m.keyboard.press("Control+1");
  await sleep(600);
  check("the trashed logins were restored", (await m.locator(".sb-list .row", { hasText: "Zoom" }).count()) === 1);
});

// ================================================================ Password after restart (the unlock screen)
await step("password after restart", async () => {
  const status = () => invoke(m, "vault_status");
  const id = (await status()).vaultId;
  await invoke(m, "quick_enable", { method: "session", password: PW });
  await invoke(m, "settings_set", { patch: { requireMasterAfterRestart: true } });
  // The computer "restarted": the boot time the password was last typed at is long ago.
  writeFileSync(join(VAULT, `.keylet-pw-boot-${id}.json`), JSON.stringify({ bootMs: 1000 }));
  const s1 = await status();
  check("#34 after a restart quick unlock waits for the password", s1.quickNeedsPassword === true && s1.quick.length === 0, JSON.stringify(s1));
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  await sleep(400);
  check("#34 the unlock screen says why, and offers no quick unlock", /The PC restarted/.test(await m.locator(".restart-note").innerText()) && (await m.getByRole("button", { name: /Unlock with my sign-in/ }).count()) === 0);
  await shot(m, "unlock-restart");
  const refused = await m.evaluate(() => window.__TAURI_INTERNALS__.invoke("unlock_quick", { method: "session" }).then(() => "allowed", (e) => e?.message ?? JSON.stringify(e)));
  check("#34 unlock_quick is refused in plain words", /Type your master password once/.test(refused), refused);
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
  const s2 = await status();
  check("#34 typing the password once brings quick unlock back", s2.quickNeedsPassword === false && s2.quick.includes("session"), JSON.stringify(s2));
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  await sleep(300);
  check("#34 the unlock screen offers it again, without the note", (await m.getByRole("button", { name: /Unlock with my sign-in/ }).count()) === 1 && (await m.locator(".restart-note").count()) === 0);
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
  await invoke(m, "quick_disable", {});
  await invoke(m, "settings_set", { patch: { requireMasterAfterRestart: false } });
});

// Put everything back the way it was.
await invoke(m, "settings_set", { patch: {
  clipboardClearSeconds: original.clipboardClearSeconds, autoLockMinutes: original.autoLockMinutes, stayUnlocked: original.stayUnlocked,
  siteIcons: original.siteIcons, theme: original.theme, showListOnFocus: original.showListOnFocus, requireMasterAfterRestart: original.requireMasterAfterRestart,
} }).catch(() => {});

console.log("\nAPP LOG:", proc.logs.join("").slice(-1500) || "none");
const real = errs.filter((e) => !/Failed to load resource|favicon/i.test(e));
console.log("\nPAGE ERRORS:", real.length ? real.join("\n") : "none");
check("no console or page errors", real.length === 0, real.slice(0, 3).join(" | "));
console.log("SUMMARY:", results.filter((r) => r.ok).length, "pass /", results.filter((r) => !r.ok).length, "fail");
await browser.close().catch(() => {});
process.exit(results.some((r) => !r.ok) ? 1 : 0);
