// Speed and memory: a 2 000-login vault, the Debug app and the real extension.
// Usage: node test/e2e/perf.mjs <empty workdir> [label]   → prints a table and appends JSON to <workdir>/../keylet-perf.jsonl
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { execFileSync } from "node:child_process";
import { startApp, startBrowser, bg, openPopup, pair, sleep, until, frameWith, cleanupContainer, SOCK } from "./lib.mjs";

const work = process.argv[2];
const label = process.argv[3] ?? "run";
const N = Number(process.env.PERF_N ?? 2000);

const server = http.createServer((q, s) => {
  s.setHeader("content-type", "text/html");
  s.end(`<!doctype html><title>Perf</title><body style="font:15px system-ui;margin:40px"><form>
<input id=u autocomplete=username style="width:320px;height:36px"><br><br>
<input id=p type=password autocomplete=current-password style="width:320px;height:36px"></form>
${"<div><p>filler text</p><input type=checkbox></div>".repeat(800)}</body>`);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const site = `http://localhost:${server.address().port}`;

const words = ["github", "google", "amazon", "netflix", "bank", "mail", "shop", "cloud", "news", "travel", "photo", "music"];
const seed = Array.from({ length: N }, (_, i) => ({
  title: `${words[i % words.length]} ${i}`,
  username: `user${i}@example.com`,
  password: `pw-${i}-Secret!`,
  urls: [`https://${words[i % words.length]}${i}.example.com`],
}));
for (let i = 0; i < 3; i++) seed.push({ title: `Perf ${i}`, username: `perf${i}@x.test`, password: `perf-${i}`, urls: [site] });
fs.writeFileSync(path.join(work, "seed.json"), JSON.stringify(seed));

const rssMB = (pid) => Number(execFileSync("ps", ["-o", "rss=", "-p", String(pid)]).toString().trim()) / 1024;
const ms = (t0) => Math.round(performance.now() - t0);
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
const out = { label, N };

cleanupContainer();
// 1. First launch seeds the vault (not timed). 2. Timed relaunch: process start → socket bound → unlocked and answering.
let app = await startApp(work, ["--seed-logins", path.join(work, "seed.json")]);
await until(async () => { try { return fs.readFileSync(path.join(work, fs.readdirSync(work).filter((f) => f.startsWith("app-")).sort().pop()), "utf8").includes("seeded"); } catch { return false; } }, 300000, 500);
await sleep(1500);
await app.stop();

const t0 = performance.now();
app = await startApp(work, [], {});
out.appSocketMs = ms(t0) - 1500; // startApp waits 1.5 s after the socket appears
const { ctx } = await startBrowser(work);
try {
  const popup = await pair(ctx);
  // Time until the app answers a vault request (unlocked + index ready), measured from process start.
  await until(async () => (await bg(popup, { type: "list", query: "github 1" }))?.ok === true, 30000, 50);
  out.appReadyMs = ms(t0);
  await sleep(3000);
  out.appRssMB = Math.round(rssMB(app.proc.pid));

  // Round trips through the whole chain (popup → service worker → host → socket → app → back).
  const rt = async (msg, n = 30) => { const a = []; for (let i = 0; i < n; i++) { const s = performance.now(); await bg(popup, msg); a.push(performance.now() - s); } return Math.round(median(a) * 10) / 10; };
  out.rtStatusMs = await rt({ type: "getState" });
  out.rtSearchMs = await rt({ type: "list", query: "git" });
  out.rtSearchWideMs = await rt({ type: "list", query: "e" });
  await popup.close();

  // Popup open → first result rows painted (search for a common word, as a user types).
  const popupTimes = [];
  for (let i = 0; i < 5; i++) {
    const p = await ctx.newPage();
    const s = performance.now();
    await p.goto(`chrome-extension://${(await ctx.serviceWorkers()[0]).url().split("/")[2]}/popup.html`);
    await until(async () => (await p.evaluate(() => !!document.querySelector("input[placeholder]")).catch(() => false)), 10000, 5);
    out.popupReadyMs = out.popupReadyMs ?? ms(s);
    const s2 = performance.now();
    await p.getByPlaceholder(/search/i).fill("netflix 1");
    await until(async () => (await p.evaluate(() => /netflix 1\d/.test(document.body.innerText))), 10000, 5);
    popupTimes.push(ms(s2));
    await p.close();
  }
  out.typeToResultsMs = median(popupTimes);

  // Inline menu: icon click → rows in the menu.
  const page = await ctx.newPage();
  const s0 = performance.now();
  await page.goto(site);
  const iconAt = async () => page.evaluate(() => [...document.documentElement.children]
    .filter((e) => e instanceof HTMLElement && e.style.zIndex === "2147483647")
    .map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0 && b.width <= 32)
    .map((b) => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 })));
  const ic = await until(async () => { const v = await iconAt(); return v.length ? v : null; }, 10000, 20);
  out.iconAfterLoadMs = ms(s0);
  const menuTimes = [];
  for (let i = 0; i < 5; i++) {
    const s = performance.now();
    await page.mouse.click(ic[0].x, ic[0].y);
    const menu = await frameWith(page, "menu.html", 10000);
    await until(async () => (await menu.evaluate(() => document.body.innerText.includes("perf0@x.test")).catch(() => false)), 10000, 5);
    menuTimes.push(ms(s));
    await page.keyboard.press("Escape");
    await until(() => !page.frames().some((f) => f.url().includes("menu.html")), 3000, 20);
  }
  out.menuToRowsMs = median(menuTimes);

  // Fill latency: row click → both fields set.
  await page.mouse.click(ic[0].x, ic[0].y);
  const menu = await frameWith(page, "menu.html");
  await menu.getByText("perf0@x.test").waitFor();
  const sf = performance.now();
  await menu.evaluate(() => [...document.querySelectorAll("button")].find((b) => b.innerText.includes("perf0@x.test"))?.click());
  await until(async () => (await page.inputValue("#p")) === "perf-0", 5000, 5);
  out.fillMs = ms(sf);

  // Content-script cost on a page: script evaluation time of content.js (CDP Profiler-free: Performance API marks).
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("Performance.enable");
  const m = Object.fromEntries((await cdp.send("Performance.getMetrics")).metrics.map((x) => [x.name, x.value]));
  out.pageJsHeapMB = Math.round(m.JSHeapUsedSize / 1048576 * 10) / 10;

  // Extension bundle sizes.
  const dist = path.resolve(new URL("../../dist", import.meta.url).pathname);
  for (const f of ["content.js", "popup.js", "menu.js", "background.js"]) out[`kb_${f}`] = Math.round(fs.statSync(path.join(dist, f)).size / 1024);
} finally {
  await ctx.close().catch(() => {});
  await app.stop();
  server.close();
  cleanupContainer();
}
console.table(out);
fs.appendFileSync(path.join(path.dirname(work), "keylet-perf.jsonl"), JSON.stringify(out) + "\n");
