// Smoke test of an installed release build (not part of npm test): start the installed keylet.exe
// with WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333 first. Screenshots the
// window and checks the extension reaches the app through the installed keylet-nm.
import { chromium } from "playwright-core";
import { join } from "node:path";
import { rmSync } from "node:fs";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const app = await chromium.connectOverCDP("http://127.0.0.1:9333");
const m = app.contexts()[0].pages().find((p) => p.url().includes("#/main"));
await sleep(500);
await m.screenshot({ path: join(process.env.TEMP, "keylet-e2e", "shots", "release-main.png") });
console.log("main:", (await m.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 120));
const prof = join(process.env.TEMP, "keylet-e2e", "rel-profile");
rmSync(prof, { recursive: true, force: true });
const EXT = join(import.meta.dirname, "..", "..", "..", "extension", "dist");
const ctx = await chromium.launchPersistentContext(prof, {
  executablePath: process.env.KEYLET_CHROMIUM, headless: false,
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
});
const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 20000 }));
const p = await ctx.newPage();
await p.goto(`chrome-extension://${sw.url().split("/")[2]}/popup.html`);
let ph;
for (let i = 0; i < 30; i++) {
  ph = await p.evaluate(() => new Promise((r) => chrome.runtime.sendMessage({ type: "getState" }, (x) => r(x?.data?.phase))));
  if (ph && ph !== "connecting") break;
  await sleep(300);
}
console.log("extension phase with the release app:", ph);
await p.screenshot({ path: join(process.env.TEMP, "keylet-e2e", "shots", "release-popup.png") });
await ctx.close();
process.exit(0);
