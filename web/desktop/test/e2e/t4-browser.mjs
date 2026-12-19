// The browser extension against the Windows app, end to end: Playwright's Chromium with the unpacked
// extension (web/extension/dist), the real native-messaging path (HKCU\Software\Chromium registry
// entry → keylet-nm.exe → the app's named pipe), the debug app on the throwaway vault t1–t3 leave.
// Run after `npm test`: `npm run test:browser`. Needs `pnpm run build` in web/extension and a
// Playwright Chromium (KEYLET_CHROMIUM overrides the path). Never clicks "Open Keylet": a debug
// keylet-nm would start the app on its default vault folder.
import { launch, page, shot, watch, check, sleep, results, SCRATCH, killAll } from "./lib.mjs";
import { chromium } from "playwright-core";
import { existsSync, mkdirSync, rmSync, readdirSync } from "node:fs";
import { join } from "node:path";
import http from "node:http";

const PW = process.env.KEYLET_E2E_PW ?? "recovered master password 33";
const EXT = join(import.meta.dirname, "..", "..", "..", "extension", "dist");
const PW_DIR = join(process.env.LOCALAPPDATA ?? "", "ms-playwright");
const CHROMIUM = process.env.KEYLET_CHROMIUM ?? (() => {
  const dirs = existsSync(PW_DIR) ? readdirSync(PW_DIR).filter((d) => /^chromium-\d+$/.test(d)).sort() : [];
  for (const d of dirs.reverse()) {
    const exe = join(PW_DIR, d, "chrome-win64", "chrome.exe");
    if (existsSync(exe)) return exe;
  }
  throw new Error("no Playwright Chromium: npx playwright install chromium, or set KEYLET_CHROMIUM");
})();
const until = async (fn, ms = 15000, step = 200) => {
  const end = Date.now() + ms;
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch {}
    if (Date.now() > end) return null;
    await sleep(step);
  }
};
const text = async (p) => (await p.locator("body").innerText().catch(() => "")).replace(/\s+/g, " ").trim();
const errs = [];

// A local login form (http on localhost, so the logins are saved with http:// URLs).
const server = http.createServer((req, res) => {
  res.setHeader("content-type", "text/html");
  if (req.url.startsWith("/done")) return res.end("<!doctype html><title>Signed in</title><h1>Signed in</h1>");
  res.end(`<!doctype html><title>Acme sign in</title><body style="font:15px system-ui;margin:40px">
<h1>Sign in to Acme</h1><form action="/done" method="get">
<label>Email<br><input id="u" name="email" type="email" autocomplete="username" style="width:320px;height:36px"></label><br><br>
<label>Password<br><input id="p" name="password" type="password" autocomplete="current-password" style="width:320px;height:36px"></label><br><br>
<button id="go">Sign in</button></form></body>`);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const site = `http://localhost:${server.address().port}`;

// ---- the app, unlocked, with one login for the site
const { proc, connect } = await launch(join(SCRATCH, "vault-ui"));
const app = await connect();
const m = await page(app, "main");
watch(m, errs, "app");
await m.getByLabel("Master password").fill(PW);
await m.getByRole("button", { name: "Unlock", exact: true }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
const invoke = (c, a) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
for (const it of (await invoke("search", { query: "Acme", limit: 50 }))) await invoke("delete_forever", { itemId: it.id, password: PW }).catch(async () => {
  await invoke("trash", { itemId: it.id }); await invoke("delete_forever", { itemId: it.id, password: PW });
});
await invoke("add_item", { draft: { title: "Acme", username: "sam@acme.test", password: "acme-Pw-1!", urls: [site], totpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } });
// Forget earlier test browsers so this run pairs from scratch.
for (const d of await invoke("ext_list").catch(() => [])) await invoke("ext_remove", { id: d.id }).catch(() => {});

// ---- the browser
const profile = join(SCRATCH, "chromium-profile");
rmSync(profile, { recursive: true, force: true });
mkdirSync(profile, { recursive: true });
const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: CHROMIUM,
  headless: false,
  viewport: null,
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, "--window-size=1200,900", "--no-first-run"],
});
const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 20000 }));
const ID = sw.url().split("/")[2];
check("extension loads with the fixed ID", ID === "kojklinblcnnfeeilcikkkjpbepbgcpm", ID);
const bg = (p, msg) => p.evaluate((x) => new Promise((r) => chrome.runtime.sendMessage(x, (y) => r(y ?? { ok: false, err: chrome.runtime.lastError?.message }))), msg);
const phase = async (p) => (await bg(p, { type: "getState" }))?.data?.phase;
async function popupPage() {
  const p = await ctx.newPage();
  await p.setViewportSize({ width: 380, height: 600 }).catch(() => {});
  await p.goto(`chrome-extension://${ID}/popup.html`);
  watch(p, errs, "popup");
  await sleep(700);
  return p;
}

try {
  // ---- pairing
  let pop = await popupPage();
  check("app running, not paired: popup offers to connect", (await until(async () => (await phase(pop)) === "unpaired", 15000)) === true, String(await phase(pop)));
  await shot(pop, "popup-unpaired");
  await pop.getByRole("button", { name: /connect/i }).click();
  const popSas = await until(async () => {
    const t = (await pop.locator(".sas").innerText().catch(() => "")).trim();
    return /\d/.test(t) ? t : null;
  }, 10000);
  await shot(pop, "popup-pairing");
  const dlg = m.getByRole("alertdialog");
  await dlg.waitFor({ timeout: 10000 });
  const appSas = (await dlg.locator(".sas").innerText()).trim();
  check("the app asks to connect, showing the same code", !!popSas && popSas.replace(/\s/g, "") === appSas.replace(/\s/g, ""), `${popSas} / ${appSas}`);
  await shot(m, "app-pair-prompt");
  await dlg.getByRole("button", { name: "Connect", exact: true }).click();
  check("Connect in the app → extension ready", (await until(async () => (await phase(pop)) === "ready", 15000)) === true, String(await phase(pop)));
  await pop.close();

  // ---- inline menu and fill on the site
  const pg = await ctx.newPage();
  watch(pg, errs, "site");
  await pg.goto(`${site}/login`);
  const icons = async () => pg.evaluate(() => [...document.documentElement.children]
    .filter((e) => e instanceof HTMLElement && e.style.zIndex === "2147483647")
    .map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0 && b.width <= 32)
    .map((b) => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 })));
  const ic = await until(async () => { const v = await icons(); return v.length ? v : null; }, 8000);
  check("Keylet icon on the username and password fields", ic?.length === 2, String(ic?.length ?? 0));
  await pg.mouse.click(ic[0].x, ic[0].y);
  const menu = await until(() => pg.frames().find((f) => f.url().includes("menu.html")), 8000, 50);
  await sleep(900);
  const menuTxt = menu ? await text(menu) : "";
  check("inline menu lists the site's login", menuTxt.includes("sam@acme.test"), menuTxt.slice(0, 120));
  await shot(pg, "site-menu");
  await menu.locator("body").press("Enter").catch(() => {});
  const filled = await until(async () => (await pg.inputValue("#p")) === "acme-Pw-1!" && (await pg.inputValue("#u")) === "sam@acme.test", 6000);
  check("Enter in the menu fills username and password", !!filled);

  // ---- popup: matches, search, item with a code
  pop = await popupPage();
  await pop.getByPlaceholder(/search/i).fill("acme");
  await sleep(900);
  check("popup search finds the login", /Acme/.test(await text(pop)));
  await pop.getByText("Acme", { exact: true }).first().click().catch(() => {});
  await sleep(1300);
  check("popup item shows a live 6-digit code", /\d{3}\s?\d{3}/.test(await text(pop)), (await text(pop)).slice(0, 100));
  await shot(pop, "popup-item");
  await pop.close();

  // ---- save a new login from the site → it appears in the app
  await pg.bringToFront();
  await pg.goto(`${site}/login`);
  await sleep(900);
  await pg.click("#u"); await pg.keyboard.type("new.person@acme.test");
  await pg.click("#p"); await pg.keyboard.type("Brand-new-Pw-9!");
  await pg.keyboard.press("Enter");
  await pg.waitForURL(/done/);
  let bar = await until(() => pg.frames().find((f) => f.url().includes("savebar.html")), 8000, 50);
  await sleep(900);
  check("save bar offers to save the new login", !!bar && /save/i.test(await text(bar)), bar ? (await text(bar)).slice(0, 90) : "none");
  await shot(pg, "site-savebar");
  await bar?.getByRole("button", { name: /^save/i }).first().click().catch(() => {});
  const saved = await until(async () => (await invoke("search", { query: "new.person", limit: 5 })).length === 1, 8000);
  check("Save stores it in Keylet", !!saved);
  const shown = await until(async () => (await m.locator(".row-main", { hasText: "new.person@acme.test" }).count()) > 0, 8000);
  check("the open Keylet window lists it without a reload", !!shown);
  await shot(m, "app-after-save");

  // ---- update a changed password
  await pg.goto(`${site}/login`);
  await sleep(900);
  await pg.click("#u"); await pg.keyboard.type("sam@acme.test");
  await pg.click("#p"); await pg.keyboard.type("Changed-Pw-7!");
  await pg.keyboard.press("Enter");
  await pg.waitForURL(/done/);
  bar = await until(() => pg.frames().find((f) => f.url().includes("savebar.html")), 8000, 50);
  await sleep(900);
  check("save bar offers an update for a changed password", !!bar && /update/i.test(await text(bar)), bar ? (await text(bar)).slice(0, 90) : "none");
  await bar?.getByRole("button", { name: /update/i }).first().click().catch(() => {});
  const acme = (await invoke("search", { query: "sam@acme.test", limit: 5 }))[0];
  const updated = await until(async () => (await invoke("reveal_field", { itemId: acme.id, field: "password" })) === "Changed-Pw-7!", 8000);
  check("Update changes the password in Keylet", !!updated);

  // ---- lock and unlock in the app
  await m.bringToFront();
  await m.keyboard.press("Control+l");
  pop = await popupPage();
  check("app locked → popup says locked", (await until(async () => (await phase(pop)) === "locked", 10000)) === true, String(await phase(pop)));
  await shot(pop, "popup-locked");
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
  check("app unlocked → popup ready again", (await until(async () => (await phase(pop)) === "ready", 10000)) === true, String(await phase(pop)));

  // ---- the app quits
  killAll();
  check("app quit → popup says Keylet isn't running", (await until(async () => (await phase(pop)) === "noapp", 15000)) === true, String(await phase(pop)));
  await sleep(500);
  await shot(pop, "popup-noapp");
} catch (e) {
  check("browser run", false, String(e.message).split("\n")[0]);
}

console.log("\nERRORS:", errs.length ? errs.join("\n") : "none");
console.log("SUMMARY:", results.filter((r) => r.ok).length, "pass /", results.filter((r) => !r.ok).length, "fail");
await ctx.close().catch(() => {});
server.close();
killAll();
void proc;
process.exit(0);
