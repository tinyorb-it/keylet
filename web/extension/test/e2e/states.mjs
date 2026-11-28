// Conditions and UI states, with screenshots of every surface. Usage: node test/e2e/states.mjs <empty workdir> [dark]
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { Report, startApp, startBrowser, bg, openPopup, pair, sleep, until, frameWith, cleanupContainer, CONTAINER } from "./lib.mjs";

const work = process.argv[2];
const dark = process.argv[3] === "dark";
const theme = dark ? "dark" : "light";
const shots = path.join(work, `shots-${theme}`);
fs.mkdirSync(shots, { recursive: true });
const r = new Report();
const LONG_TITLE = "Acme Corporation Internal Single Sign-On Portal (Production, EU-West, do not share)";
const LONG_USER = "firstname.middlename.lastname+keylet-testing-account@subdomain.example-company.co.uk";

// A local site with a login form (localhost is http, so the logins are saved with http:// URLs).
const server = http.createServer((req, res) => {
  res.setHeader("content-type", "text/html");
  if (req.url.startsWith("/done")) return res.end("<!doctype html><title>Signed in</title><h1 style='font:20px system-ui;margin:40px'>Signed in</h1>");
  res.end(`<!doctype html><title>Acme sign in</title><body style="font:15px system-ui;margin:40px">
<h1>Sign in to Acme</h1><form action="/done" method="get">
<label>Email<br><input id="u" name="email" type="email" autocomplete="username" style="width:320px;height:36px;font-size:15px"></label><br><br>
<label>Password<br><input id="p" name="password" type="password" autocomplete="current-password" style="width:320px;height:36px;font-size:15px"></label><br><br>
<button id="go">Sign in</button></form></body>`);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const site = `http://localhost:${server.address().port}`;

const seed = [
  { title: "Acme", username: "sam@acme.test", password: "acme-Pw-1!", urls: [site], totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", favorite: true },
  { title: LONG_TITLE, username: LONG_USER, password: "long-Pw-2!", urls: [site] },
  { title: "Acme (old account)", username: "old@acme.test", password: "old-Pw-3!", urls: [site] },
];
fs.writeFileSync(path.join(work, "seed.json"), JSON.stringify(seed));

const shot = async (page, name, opts = {}) => page.screenshot({ path: path.join(shots, `${name}.png`), ...opts }).catch(() => {});
const bodyText = async (p) => (await p.locator("body").innerText().catch(() => "")).replace(/\s+/g, " ").trim();
const phaseOf = async (p) => (await bg(p, { type: "getState" }))?.data?.phase;

cleanupContainer();
const { ctx } = await startBrowser(work, { dark });
let app = null;
try {
  // ---- 1. Keylet not running
  let popup = await openPopup(ctx);
  r.ok("no app: phase noapp", (await until(async () => (await phaseOf(popup)) === "noapp", 8000)) === true);
  await sleep(500);
  r.ok("no app: popup says Keylet isn't running", /isn.t running/i.test(await bodyText(popup)), (await bodyText(popup)).slice(0, 80));
  await shot(popup, "1-popup-noapp");

  // ---- 2. App running, not paired
  app = await startApp(work, ["--seed-logins", path.join(work, "seed.json")]);
  await popup.reload();
  r.ok("unpaired: phase", (await until(async () => (await phaseOf(popup)) === "unpaired", 10000)) === true);
  await sleep(400);
  await shot(popup, "2-popup-unpaired");

  // ---- 3. Pairing (auto-allowed by the DEBUG app) → ready
  await popup.getByRole("button", { name: /connect/i }).click();
  await sleep(150);
  await shot(popup, "3-popup-pairing");
  r.ok("pairing → ready", (await until(async () => (await phaseOf(popup)) === "ready", 15000)) === true);
  await popup.close();

  // ---- 4. Inline menu on the site, with long names
  const page = await ctx.newPage();
  await page.goto(`${site}/login`);
  await sleep(1500);
  const iconAt = async () => page.evaluate(() => [...document.documentElement.children]
    .filter((e) => e instanceof HTMLElement && e.style.zIndex === "2147483647")
    .map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0 && b.width <= 32)
    .map((b) => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 })));
  let ic = await until(async () => { const v = await iconAt(); return v.length ? v : null; }, 6000);
  r.ok("icon on both fields", ic?.length === 2, `${ic?.length ?? 0}`);
  await page.mouse.click(ic[0].x, ic[0].y);
  let menu = await frameWith(page, "menu.html");
  await sleep(900);
  const menuTxt = menu ? await bodyText(menu) : "";
  r.ok("menu lists all three logins", menuTxt.includes("sam@acme.test") && menuTxt.includes("old@acme.test") && menuTxt.includes("firstname"), menuTxt.slice(0, 160));
  await shot(page, "4-menu", { clip: { x: 0, y: 0, width: 760, height: 560 } });
  // Keyboard: Esc closes the menu.
  await menu.locator("body").press("Escape").catch(() => {});
  r.ok("Esc closes the menu", !!(await until(() => !page.frames().some((f) => f.url().includes("menu.html")), 3000)));
  // Click outside closes it too.
  await page.mouse.click(ic[0].x, ic[0].y);
  menu = await frameWith(page, "menu.html");
  await page.mouse.click(700, 500);
  r.ok("outside click closes the menu", !!(await until(() => !page.frames().some((f) => f.url().includes("menu.html")), 3000)));

  // Fill from the menu with the keyboard: ArrowDown → Enter fills the 2nd row.
  await page.mouse.click(ic[1].x, ic[1].y);
  menu = await frameWith(page, "menu.html");
  await sleep(700);
  await menu.locator("body").press("ArrowDown").catch(() => {});
  await menu.locator("body").press("Enter").catch(() => {});
  const filled = await until(async () => (await page.inputValue("#p")).length > 0, 5000);
  const which = await page.inputValue("#u");
  r.ok("keyboard fill from the menu", !!filled, `filled user=${which}`);

  // ---- 5. Popup in ready state for the site (popup tab next to the site: matches come from the active tab)
  await page.bringToFront();
  popup = await ctx.newPage();
  await popup.setViewportSize({ width: 380, height: 600 }).catch(() => {});
  await popup.goto(`chrome-extension://${(await ctx.serviceWorkers()[0]).url().split("/")[2]}/popup.html`);
  await sleep(1200);
  await shot(popup, "5-popup-ready");
  const search = popup.getByPlaceholder(/search/i);
  await search.fill("acme");
  await sleep(900);
  await shot(popup, "6-popup-search");
  r.ok("popup search finds logins", /Acme/.test(await bodyText(popup)));
  await search.fill("zzzz-nothing");
  await sleep(700);
  await shot(popup, "6b-popup-search-empty");
  r.ok("popup empty search says so", /nothing found|no /i.test(await bodyText(popup)), (await bodyText(popup)).slice(0, 100));
  await search.fill("Acme");
  await sleep(700);
  await popup.getByText("Acme", { exact: true }).first().click().catch(() => {});
  await sleep(1200);
  await shot(popup, "7-popup-item");
  r.ok("item view shows a 6-digit code", /\d{3}\s?\d{3}/.test(await bodyText(popup)), (await bodyText(popup)).slice(0, 140));
  // Generator
  await popup.keyboard.press("Escape").catch(() => {});
  await popup.keyboard.press("Escape").catch(() => {});
  await sleep(300);
  const gen = popup.getByRole("button", { name: /generat/i }).first();
  if (await gen.count()) {
    await gen.click();
    await sleep(800);
    await shot(popup, "8-popup-generator");
    r.ok("generator shows a password", ((await popup.getByTestId("gen-pw").innerText().catch(() => "")) || "").replace(/\s/g, "").length >= 12);
  } else r.ok("generator button", false);
  await popup.close();

  // ---- 6. Save: new login, then update an existing password
  await page.bringToFront();
  await page.goto(`${site}/login`);
  await sleep(800);
  await page.click("#u"); await page.keyboard.type("new.person@acme.test");
  await page.click("#p"); await page.keyboard.type("Brand-new-Pw-9!");
  await page.keyboard.press("Enter");
  await page.waitForURL(/done/);
  let bar = await frameWith(page, "savebar.html");
  await sleep(900);
  r.ok("save bar for a new login", !!bar && /save/i.test(await bodyText(bar)), bar ? (await bodyText(bar)).slice(0, 100) : "");
  await shot(page, "9-savebar-new", { clip: { x: 0, y: 0, width: 1200, height: 260 } });
  await bar?.getByRole("button", { name: /not now/i }).click().catch(() => {});
  r.ok("Not now closes the bar", !!(await until(() => !page.frames().some((f) => f.url().includes("savebar.html")), 3000)));

  await page.goto(`${site}/login`);
  await sleep(800);
  await page.click("#u"); await page.keyboard.type("sam@acme.test");
  await page.click("#p"); await page.keyboard.type("Changed-Pw-7!");
  await page.keyboard.press("Enter");
  await page.waitForURL(/done/);
  bar = await frameWith(page, "savebar.html");
  await sleep(900);
  const barTxt = bar ? await bodyText(bar) : "";
  r.ok("save bar offers an update for a changed password", /update/i.test(barTxt), barTxt.slice(0, 100));
  await shot(page, "10-savebar-update", { clip: { x: 0, y: 0, width: 1200, height: 260 } });
  await bar?.getByRole("button", { name: /update/i }).click().catch(() => {});
  await sleep(1500);
  await shot(page, "10b-savebar-saved", { clip: { x: 0, y: 0, width: 1200, height: 260 } });
  // Same password again → no offer.
  await page.goto(`${site}/login`);
  await sleep(800);
  await page.click("#u"); await page.keyboard.type("sam@acme.test");
  await page.click("#p"); await page.keyboard.type("Changed-Pw-7!");
  await page.keyboard.press("Enter");
  await page.waitForURL(/done/);
  await sleep(2500);
  r.ok("no save offer when nothing changed", !page.frames().some((f) => f.url().includes("savebar.html")));

  // ---- 7. Locked
  await app.stop();
  app = await startApp(work, [], { locked: true });
  popup = await openPopup(ctx);
  r.ok("locked: phase", (await until(async () => (await phaseOf(popup)) === "locked", 12000)) === true, String(await phaseOf(popup)));
  await sleep(400);
  await shot(popup, "11-popup-locked");
  await page.bringToFront();
  await page.goto(`${site}/login`);
  await sleep(1200);
  ic = await until(async () => { const v = await iconAt(); return v.length ? v : null; }, 6000);
  if (ic) {
    await page.mouse.click(ic[0].x, ic[0].y);
    menu = await frameWith(page, "menu.html");
    await sleep(900);
    r.ok("locked: menu says Keylet is locked", /locked/i.test(menu ? await bodyText(menu) : ""), menu ? (await bodyText(menu)).slice(0, 80) : "");
    await shot(page, "12-menu-locked", { clip: { x: 0, y: 0, width: 760, height: 420 } });
  } else r.ok("locked: icon still shown", false);

  // ---- 8. App quits mid-session
  await app.stop();
  app = null;
  await sleep(800);
  r.ok("app quit → noapp", (await until(async () => (await phaseOf(popup)) === "noapp", 10000)) === true, String(await phaseOf(popup)));
  await page.goto(`${site}/login`);
  await sleep(1200);
  ic = await until(async () => { const v = await iconAt(); return v.length ? v : null; }, 6000);
  if (ic) {
    await page.mouse.click(ic[0].x, ic[0].y);
    menu = await frameWith(page, "menu.html");
    await sleep(900);
    r.ok("no app: menu offers Open Keylet", /open keylet/i.test(menu ? await bodyText(menu) : ""), menu ? (await bodyText(menu)).slice(0, 80) : "");
    await shot(page, "13-menu-noapp", { clip: { x: 0, y: 0, width: 760, height: 420 } });
  }

  // ---- 9. The app forgot this browser (pairing removed) → back to unpaired, then re-pair
  try { fs.unlinkSync(path.join(CONTAINER, "e2e-ext-paired.json")); } catch {}
  app = await startApp(work);
  await popup.reload();
  r.ok("forgotten pairing → unpaired", (await until(async () => (await phaseOf(popup)) === "unpaired", 12000)) === true, String(await phaseOf(popup)));
  await popup.getByRole("button", { name: /connect/i }).click().catch(() => {});
  r.ok("re-pair → ready", (await until(async () => (await phaseOf(popup)) === "ready", 15000)) === true);
} catch (e) {
  r.ok("no exception", false, String(e?.stack ?? e).split("\n").slice(0, 3).join(" | "));
} finally {
  await ctx.close().catch(() => {});
  if (app) await app.stop();
  server.close();
  cleanupContainer();
}
console.log("shots:", shots);
process.exitCode = r.summary() ? 1 : 0;
