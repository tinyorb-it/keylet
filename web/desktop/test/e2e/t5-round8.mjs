// Round 8 (Windows) checks against the real debug app on a throwaway vault (r8lib.mjs):
// sidebar edge to edge, resize snap and double click, Esc closes the item, generator grow/shrink,
// settings (stay unlocked, browser rows), layout shift, close to tray, Pocket placement.
// Run: node t5-round8.mjs (after `cargo build` in src-tauri). Screenshots go to ../screens-round8.
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { check, sleep, watch, results } from "./lib.mjs";
import { open, invoke, screen, SHOTS, VAULT } from "./r8lib.mjs";
import { relaunch, page } from "./lib.mjs";

const win = (op) => execFileSync("powershell", ["-NoProfile", "-File", join(import.meta.dirname, "winstate.ps1"), "-op", op], { encoding: "utf8" }).trim();
const errs = [];
const { browser, main } = await open();
watch(main, errs, "main");
await main.setViewportSize({ width: 1040, height: 640 }).catch(() => {});
await sleep(800);

// Layout shift is measured from here on, per step.
await main.evaluate(() => {
  window.__cls = 0;
  window.__src = [];
  new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) { window.__cls += e.value; window.__src.push(e.value.toFixed(4) + " " + e.sources.map((s) => `${s.node?.className || s.node?.nodeName} ${JSON.stringify(s.previousRect)}>${JSON.stringify(s.currentRect)}`).join(" ; ")); } }).observe({ type: "layout-shift", buffered: false });
});
const cls = () => main.evaluate(() => window.__cls);
const theme = (t) => main.evaluate((t) => (document.documentElement.dataset.theme = t), t);

// ---- #30 sidebar edge to edge, full height
{
  const r = await main.locator("aside.sidebar").evaluate((el) => { const b = el.getBoundingClientRect(); return { x: b.x, y: b.y, h: b.height, ih: innerHeight }; });
  check("#30 sidebar starts at the window's left and top edge", r.x === 0 && r.y === 0, JSON.stringify(r));
  check("#30 sidebar is the full window height", Math.abs(r.h - r.ih) < 1, `${r.h} of ${r.ih}`);
}

// ---- #23 resize: snap and double click
{
  const width = () => main.locator("aside.sidebar").evaluate((el) => Math.round(el.getBoundingClientRect().width));
  const dflt = await width();
  const handle = await main.locator(".sb-resize").boundingBox();
  const hx = handle.x + handle.width / 2, hy = 300;
  const dragTo = async (dx) => {
    await main.mouse.move(hx, hy);
    await main.mouse.down();
    await main.mouse.move(hx + dx / 2, hy, { steps: 4 });
    await main.mouse.move(hx + dx, hy, { steps: 4 });
    await main.mouse.up();
    await sleep(150);
  };
  await dragTo(8);
  check("#23 a drag within 12 px of the default snaps back to it", (await width()) === dflt, `${await width()} vs ${dflt}`);
  await dragTo(40);
  const wide = await width();
  check("#23 a longer drag resizes", wide > dflt + 20, `${wide}`);
  const h2 = await main.locator(".sb-resize").boundingBox();
  await main.mouse.dblclick(h2.x + h2.width / 2, 300);
  await sleep(200);
  check("#23 double click on the divider resets the width", (await width()) === dflt, `${await width()}`);
  await main.locator(".sb-resize").focus();
  await main.keyboard.press("ArrowRight");
  await main.keyboard.press("ArrowRight");
  const kb = await width();
  await main.keyboard.press("Home");
  check("#23 arrow keys resize, Home resets", kb > dflt && (await width()) === dflt, `${kb}`);
}

// ---- #27 Esc closes the open item
{
  await main.getByRole("button", { name: /^Google/ }).first().click();
  await main.locator(".d-title").waitFor();
  check("#27 an item is open", (await main.locator(".d-title").textContent()) === "Google");
  await main.keyboard.press("Escape");
  await sleep(300);
  check("#27 Esc closes the open item", (await main.locator(".d-title").count()) === 0);
  check("#27 the list row keeps focus", await main.evaluate(() => document.activeElement?.id?.startsWith("r-")));
  await main.getByRole("button", { name: /^Google/ }).first().click();
  await main.locator(".d-title").waitFor();
}

// ---- #5 layout shift while switching items, sections and the edit state
{
  const before = await cls();
  for (const name of [/Amazon/, /GitHub/, /Wikipedia/, /Google/]) {
    await main.getByRole("button", { name }).first().click();
    await sleep(250);
  }
  await main.keyboard.press("Control+3");
  await sleep(300);
  await main.keyboard.press("Control+1");
  await sleep(300);
  const d = (await cls()) - before;
  check("#5 no layout shift switching items and sections", d < 0.01, `CLS ${d.toFixed(4)}`);
}

// ---- #24 generator
{
  await main.keyboard.press("Control+Alt+g");
  await main.getByRole("dialog", { name: "Password generator" }).waitFor();
  const out = () => main.locator(".gen .secret").textContent();
  const slider = main.locator("#g-len");
  const setLen = async (n) => {
    await slider.evaluate((el, n) => { el.value = String(n); el.dispatchEvent(new Event("input", { bubbles: true })); }, n);
    await sleep(500);
  };
  await setLen(20);
  const p20 = await out();
  check("#24 starts at 20 characters", [...p20].length === 20, `${[...p20].length}`);
  const before = await cls();
  await setLen(24);
  const p24 = await out();
  check("#24 growing keeps the current password and adds characters", [...p24].length === 24 && p24.startsWith(p20), `${p24}`);
  await setLen(64);
  const p64 = await out();
  check("#24 growing to 64 keeps the prefix", [...p64].length === 64 && p64.startsWith(p24));
  await setLen(30);
  const p30 = await out();
  check("#24 shrinking cuts the end", [...p30].length === 30 && p64.startsWith(p30.slice(0, 20)), `${p30}`);
  await main.getByRole("button", { name: "Generate another" }).click();
  await sleep(400);
  const fresh = await out();
  check("#24 Generate another makes a different password", fresh !== p30 && [...fresh].length === 30);
  // Dragging the slider across many values must not replace the password every tick.
  const seen = new Set();
  for (let n = 30; n <= 40; n++) { await slider.evaluate((el, n) => { el.value = String(n); el.dispatchEvent(new Event("input", { bubbles: true })); }, n); await sleep(60); seen.add((await out()).slice(0, 16)); }
  await sleep(400);
  check("#24 sliding does not change the start of the password", seen.size === 1, `${seen.size} different starts`);
  const d = (await cls()) - before;
  check("#5 no layout shift in the generator", d < 0.01, `CLS ${d.toFixed(4)} ${d >= 0.01 ? JSON.stringify(await main.evaluate(() => window.__src.slice(-4))) : ""}`);
  await main.keyboard.press("Escape");
  await sleep(200);
}

// ---- #9 / #8 settings
{
  const before = await cls();
  await main.getByRole("button", { name: "Settings" }).click();
  await main.locator("#s-stay").waitFor();
  const opts = await main.locator("#s-stay option").allTextContents();
  check("#9 Stay unlocked offers the session policy and 1, 4 and 8 hours", opts.length === 4 && /using this/i.test(opts[0]), opts.join(" | "));
  await main.locator("#s-stay").selectOption("4h");
  await sleep(400);
  const kept = (await invoke(main, "settings_get")).stayUnlocked;
  check("#9 the choice is saved", kept === "4h", kept);
  check("#9 the idle control goes away for a fixed policy", (await main.getByRole("radiogroup", { name: "Auto-lock" }).count()) === 0);
  await main.locator("#s-stay").selectOption("session");
  await sleep(300);
  await screen_(main, "settings-unlock");
  await main.locator(".sx-item[data-browser]").first().waitFor();
  const rows = await main.locator(".sx-item[data-browser]").evaluateAll((els) => els.map((e) => ({ id: e.dataset.browser, st: e.dataset.state, actions: [...e.querySelectorAll(".sx-trail .secondary")].map((b) => b.textContent.trim()), more: !!e.querySelector(".sx-chev") })));
  check("#8 one row per detected browser with a state, an action and more behind the chevron", rows.length >= 1 && rows.every((r) => r.st && r.actions.length >= 1 && r.more), JSON.stringify(rows));
  await main.locator(".sx-item[data-browser]").first().scrollIntoViewIfNeeded();
  await screen_(main, "settings-browser");
  for (const y of [9999, 0, 9999, 0]) { await main.locator(".sx-scroll").evaluate((e, y) => (e.scrollTop = y), y); await sleep(250); }
  const d = (await cls()) - before;
  check("#5 no layout shift opening Settings and scrolling it", d < 0.02, `CLS ${d.toFixed(4)}`);
  await main.keyboard.press("Escape");
  await sleep(300);
}

// light and dark shots of the main window
async function screen_(p, name) {
  for (const t of ["light", "dark"]) {
    await theme(t);
    await sleep(250);
    await p.screenshot({ path: join(SHOTS, `${name}-${t}.png`) });
  }
}
await main.getByRole("button", { name: /^Google/ }).first().click();
await sleep(300);
await screen_(main, "main");

// ---- #4 Pocket placement (real shortcut, real taskbar): the pointer sits on each screen's taskbar,
// where the tray is, and Pocket must open beside it, inside that screen's work area.
{
  const ps1 = join(import.meta.dirname, "screen.ps1");
  const sh = (...a) => execFileSync("powershell", ["-NoProfile", "-STA", "-File", ps1, ...a], { encoding: "utf8" }).trim();
  const screens = sh("-op", "screens").split(/\r?\n/).map((l) => l.split(",").map(Number));
  console.log("   screens (work, bounds):", JSON.stringify(screens));
  let n = 0;
  for (const [wx, wy, ww, wh, bx, by, bw, bh] of screens) {
    n++;
    // the bottom right corner of this screen: over its tray
    sh("-op", "cursor", "-x", String(bx + bw - 180), "-y", String(by + bh - 20));
    await sleep(200);
    execFileSync("powershell", ["-NoProfile", "-STA", "-Command", "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('^+ ')"]);
    const p = await page(browser, "pocket", 10000);
    await p.getByLabel("Search your logins").waitFor();
    await sleep(800);
    const g = await p.evaluate(() => ({ x: screenX, y: screenY, w: outerWidth, h: outerHeight, dpr: devicePixelRatio }));
    const px = g.x * g.dpr, py = g.y * g.dpr, pw = g.w * g.dpr, ph = g.h * g.dpr;
    console.log("   pocket (physical):", JSON.stringify({ px, py, pw, ph }), "work:", wx, wy, ww, wh);
    const listed = execFileSync("powershell", ["-NoProfile", "-File", join(import.meta.dirname, "winlist.ps1")], { encoding: "utf8", windowsHide: true });
    check(`#4 Pocket (pointer on screen ${n}) is still on screen a moment after it opened (first show too)`, listed.includes("'Keylet Pocket'"));
    // The tray lives on the primary taskbar, so the shortcut opens Pocket there beside the tray icon
    // whichever screen the pointer is on; with no tray icon known it follows the pointer instead.
    const cx = px + pw / 2, cy = py + ph / 2;
    const [sx, sy, sw, sh_] = screens.find(([x, y, w, h]) => cx >= x && cx < x + w && cy >= y && cy < y + h) ?? [wx, wy, ww, wh];
    check(`#4 Pocket (pointer on screen ${n}) is inside its screen's work area, clear of the taskbar`, px >= sx - 2 && py >= sy - 2 && px + pw <= sx + sw + 2 && py + ph <= sy + sh_ + 2);
    check(`#4 Pocket (pointer on screen ${n}) sits next to the tray corner`, px + pw >= sx + sw - 300 && py + ph >= sy + sh_ - 80, `right gap ${sx + sw - px - pw}, bottom gap ${sy + sh_ - py - ph}`);
    await p.keyboard.press("Escape");
    await sleep(500);
  }
}

// ---- #41 close to tray
{
  await main.bringToFront().catch(() => {});
  await invoke(main, "settings_set", { patch: { trayHintShown: false } });
  win("close");
  await main.getByRole("button", { name: "Got it" }).waitFor({ timeout: 5000 }).catch(() => {});
  const hint = await main.getByRole("button", { name: "Got it" }).count();
  check("#41 the first close shows the tray hint instead of quitting", hint === 1 && win("visible") === "visible=True");
  await screen_(main, "tray-hint");
  await main.getByRole("button", { name: "Got it" }).click();
  await sleep(800);
  check("#41 after the hint the window is hidden", win("visible") === "visible=False");
  let alive = true;
  try { execFileSync("powershell", ["-NoProfile", "-Command", "Get-Process keylet -ErrorAction Stop | Out-Null"]); } catch { alive = false; }
  check("#41 Keylet keeps running in the tray", alive);
  relaunch(VAULT);
  await sleep(1500);
  check("#41 opening Keylet again shows the window", win("visible") === "visible=True");
  win("close");
  await sleep(800);
  check("#41 later closes hide without the hint", win("visible") === "visible=False" && (await main.getByRole("button", { name: "Got it" }).count()) === 0);
}

check("no console errors or page errors", errs.length === 0, errs.slice(0, 3).join(" | "));
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
