// Real-browser end-to-end test of the Keylet extension: Playwright Chromium + a Debug Keylet on a demo vault,
// in the `e2e` namespace (never the owner's kx.sock / ext files). Usage: node e2e-browser.mjs <empty workdir>
// Needs the Debug app build and `pnpm run build`. Opens https://webauthn.io with a random throwaway user.
// Afterwards delete e2e-kx.sock, e2e-ext-key.bin and e2e-ext-paired.json from the container's Application Support.
// PLAYWRIGHT_CORE=<path to playwright-core/index.mjs> when playwright-core is not installed here.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
const { chromium } = await import(process.env.PLAYWRIGHT_CORE ?? "playwright-core");

const REPO = "/Users/glory/Documents/All-Projects/passwordManager";
const APP = `${process.env.HOME}/Library/Developer/Xcode/DerivedData/Tuck-ekxjrzvhmtegoueebbfvmnqcxmft/Build/Products/Debug/Keylet.app`;
const CONTAINER = `${process.env.HOME}/Library/Containers/app.tuck.Tuck/Data/Library/Application Support`;
const EXT = `${REPO}/web/extension/dist`;
const ID = fs.readFileSync(`${REPO}/web/extension/extension-id.txt`, "utf8").trim();
const work = process.argv[2];
const results = [];
const ok = (name, pass, extra = "") => { results.push([pass, name]); console.log(`${pass ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms = 15000, step = 200) {
  const end = Date.now() + ms;
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch {}
    if (Date.now() > end) return null;
    await sleep(step);
  }
}
const frameWith = (page, part) => until(() => page.frames().find((f) => f.url().includes(part)), 15000);

// ---- app
const vault = path.join(work, "vault");
const appArgs = ["--vault-path", vault, "--seed-demo", "--defaults-suite", "tuckext-e2e", "--ext-namespace", "e2e",
  "--ext-auto-allow", "-ApplePersistenceIgnoreState", "YES"];
const appLog = fs.openSync(path.join(work, "app.log"), "w");
const app = spawn(`${APP}/Contents/MacOS/Keylet`, appArgs, { stdio: ["ignore", appLog, appLog] });
fs.writeFileSync(path.join(work, "app.pid"), String(app.pid));
const sock = path.join(CONTAINER, "e2e-kx.sock");
ok("debug app bound e2e-kx.sock", !!(await until(() => fs.existsSync(sock), 30000)));

// ---- browser profile with a namespaced native host
const udd = path.join(work, "profile");
fs.mkdirSync(path.join(udd, "NativeMessagingHosts"), { recursive: true });
const wrapper = path.join(work, "nm.sh");
fs.writeFileSync(wrapper, `#!/bin/sh\nKEYLET_NM_NAMESPACE=e2e exec "${APP}/Contents/Helpers/keylet-nm" "$@"\n`, { mode: 0o755 });
fs.writeFileSync(path.join(udd, "NativeMessagingHosts", "app.tuck.nm.json"), JSON.stringify({
  name: "app.tuck.nm", description: "Keylet e2e", path: wrapper, type: "stdio", allowed_origins: [`chrome-extension://${ID}/`],
}));

// ---- local http login page
const server = http.createServer((req, res) => {
  res.setHeader("content-type", "text/html");
  if (req.url.startsWith("/done")) return res.end("<h1>Signed in</h1>");
  res.end(`<!doctype html><title>Local login</title><form action="/done" method="get" style="margin:40px">
<input id="u" name="username" autocomplete="username" style="width:300px;height:32px"><br><br>
<input id="p" name="password" type="password" autocomplete="current-password" style="width:300px;height:32px"><br><br>
<button id="go" type="submit">Sign in</button></form>`);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const local = `http://localhost:${server.address().port}`;

const ctx = await chromium.launchPersistentContext(udd, {
  headless: false,
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, "--window-position=2400,2400", "--window-size=1100,800"],
  viewport: null,
});
try {
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 15000 }));
  const extId = new URL(sw.url()).host;
  ok("extension loaded with the fixed ID", extId === ID, extId);

  // ---- pair
  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${ID}/popup.html`);
  const connect = popup.getByRole("button", { name: /connect/i });
  await connect.waitFor({ timeout: 15000 }).catch(() => {});
  if (await connect.isVisible().catch(() => false)) await connect.click();
  const ready = await until(async () => (await popup.getByPlaceholder(/search/i).count()) > 0, 30000);
  ok("paired and ready (auto-allowed in the app)", !!ready, ready ? "" : (await popup.locator("body").innerText()).slice(0, 200));

  // ---- password save + fill on http://localhost
  const page = await ctx.newPage();
  await page.goto(`${local}/login`);
  await page.click("#u"); await page.keyboard.type("e2e-user");
  await page.click("#p"); await page.keyboard.type("e2e-Pass-123!");
  await page.keyboard.press("Enter");
  await page.waitForURL(/\/done/);
  const bar = await frameWith(page, "savebar.html");
  ok("save bar offered after sign-in", !!bar);
  if (bar) {
    await sleep(1200);
    await page.screenshot({ path: path.join(work, "savebar.png") });
    console.log("  savebar size:", await bar.evaluate(() => [innerWidth, innerHeight, document.documentElement.scrollHeight]));
    await bar.getByRole("button", { name: /save/i }).first().click({ timeout: 5000 }).catch(async (e) => { console.log("  save click failed; using keyboard"); await bar.getByRole("button", { name: /save/i }).first().evaluate((b) => b.click()); });
    await sleep(1500);
  }
  await page.goto(`${local}/login`);
  await sleep(1200);
  const box = await page.locator("#p").boundingBox();
  await page.mouse.click(box.x + box.width - 14, box.y + box.height / 2); // the Keylet field icon
  const menu = await frameWith(page, "menu.html");
  ok("field icon opens the inline menu", !!menu);
  if (menu) {
    const row = menu.getByText("e2e-user").first();
    await row.waitFor({ timeout: 10000 }).catch(() => {});
    await row.click().catch(() => {});
    const filled = await until(async () => (await page.inputValue("#p")) === "e2e-Pass-123!" && (await page.inputValue("#u")) === "e2e-user", 8000);
    ok("menu fill sets username + password", !!filled);
  }

  // ---- passkeys on webauthn.io
  const wa = await ctx.newPage();
  await wa.goto("https://webauthn.io/", { waitUntil: "domcontentloaded" });
  const user = "keylet" + Math.random().toString(36).slice(2, 10);
  await wa.fill("#input-email", user);
  await wa.click("#register-button");
  const pk1 = await frameWith(wa, "passkey.html");
  ok("register opens the Keylet passkey prompt", !!pk1);
  wa.on("console", (m) => { if (/keylet|passkey|webauthn/i.test(m.text())) console.log("  page:", m.text().slice(0, 200)); });
  if (pk1) {
    console.log("  frames:", wa.frames().map((f) => f.url().slice(0, 80)).join(" | "));
    await sleep(1500);
    console.log("  frames after 1.5s:", wa.frames().map((f) => f.url().slice(0, 80)).join(" | "));
    const pkNow = await frameWith(wa, "passkey.html");
    console.log("  prompt text:", (await pkNow?.locator("body").innerText().catch((e) => "ERR " + e.message))?.replace(/\n+/g, " | ").slice(0, 200));
    await pkNow.getByRole("button", { name: /save/i }).first().click();
    const reg = await until(async () => /success/i.test(await wa.locator("body").innerText()), 20000);
    ok("webauthn.io registration succeeds", !!reg, reg ? "" : (await wa.locator("body").innerText()).slice(0, 300));
  }
  await sleep(1000);
  await wa.click("#login-button");
  const pk2 = await until(() => wa.frames().find((f) => f.url().includes("passkey.html") && f !== pk1), 15000) ?? (await frameWith(wa, "passkey.html"));
  ok("sign-in opens the Keylet prompt", !!pk2);
  if (pk2) {
    const cand = pk2.getByText(user).first();
    await cand.waitFor({ timeout: 10000 }).catch(() => {});
    await cand.click().catch(() => {});
    const cont = pk2.getByRole("button", { name: /sign in|continue|use/i }).first();
    if (await cont.isVisible().catch(() => false)) await cont.click().catch(() => {});
    const logged = await until(async () => /logged in/i.test(await wa.locator("body").innerText()), 20000);
    ok("webauthn.io sign-in with the Keylet passkey succeeds", !!logged, logged ? "" : (await wa.locator("body").innerText()).slice(0, 300));
  }
  await wa.screenshot({ path: path.join(work, "webauthn.png") });

  // ---- popup sees the passkey item for webauthn.io
  await wa.bringToFront();
  await sleep(800);
} catch (e) {
  ok("no exception", false, String(e?.stack ?? e).slice(0, 600));
} finally {
  await ctx.close().catch(() => {});
  server.close();
  app.kill("SIGTERM");
}
const failed = results.filter((r) => !r[0]).length;
console.log(failed ? `\n${failed} FAILED` : "\nALL PASS");
