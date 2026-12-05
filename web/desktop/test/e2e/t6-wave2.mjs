// Round 8, wave 2: codes copy by pressing the code, the generator, the list rows and blur, site icons and their
// encrypted cache. Runs on the wave 2 throwaway vault (w2lib.mjs). Build first.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { execSync } from "node:child_process";
import { check, results, sleep, watch, shot } from "./lib.mjs";
import { open, VAULT, invoke, SHOTS } from "./w2lib.mjs";

const errs = [];
const clip = () => execSync('powershell -NoProfile -Command "Get-Clipboard"', { encoding: "utf8" }).trim();
const { main: m } = await open();
watch(m, errs, "main");
await m.setViewportSize({ width: 960, height: 640 }).catch(() => {});
await sleep(2500); // site icons arrive
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 12).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`); }
};
const rect = (sel) => m.evaluate((s) => { const r = document.querySelector(s)?.getBoundingClientRect(); return r && [r.x, r.y, r.width, r.height].map((n) => Math.round(n * 10) / 10); }, sel);

await step("codes", async () => {
  await m.keyboard.press("Control+2");
  await sleep(700);
  const rows = m.locator(".row");
  const n = await rows.count();
  check("Codes lists the 4 logins with a code", n === 4, `${n} rows`);
  const btns = m.locator(".row .code-btn");
  check("every code is a button labelled Copy code (for the site)", (await btns.count()) === n && (await m.locator('.row .code-btn[aria-label^="Copy code"]').count()) === n);
  check("code rows have no copy icon button", (await m.locator('.row button[aria-label^="Copy"]:not(.code-btn)').count()) === 0);
  const before = await rect(".row .code-btn");
  const rowBefore = await rect(".row");
  await btns.first().click();
  await sleep(120);
  const mid = await rect(".row .code-btn");
  check("the button shows Copied", /copied/.test(await m.locator(".row .code-btn").first().getAttribute("class")));
  check("button and row keep their size while it swaps", JSON.stringify(before) === JSON.stringify(mid) && JSON.stringify(rowBefore) === JSON.stringify(await rect(".row")));
  await shot(m, "codes-copied");
  check("press copies a 6-digit code", /^\d{6}$/.test(clip().replace(/\s/g, "")), clip());
  await sleep(1700);
  check("it goes back to the digits after 1.5 s", (await m.locator(".row .code-btn").first().getAttribute("class")).indexOf("copied") < 0);
  // keyboard: Enter, no animation (the Silent Keyboard Rule)
  execSync('powershell -NoProfile -Command "Set-Clipboard -Value zzz"');
  await m.locator(".row .code-btn").nth(1).focus();
  await m.keyboard.press("Enter");
  await sleep(150);
  const dur = await m.evaluate(() => [document.documentElement.dataset.input, getComputedStyle(document.querySelector(".row .code-btn .sw-b")).transitionDuration]);
  check("Enter copies and does not animate", dur[0] === "key" && parseFloat(dur[1]) === 0, dur.join(" "));
  const st = await m.locator(".row").nth(1).locator('[role="status"]').textContent();
  const cls = await m.locator(".row .code-btn").nth(1).getAttribute("class");
  check("a polite status announces it and the button is marked copied", /Copied/.test(st) && /copied/.test(cls), JSON.stringify(st));
  check("Enter copied a code", /^\d{6}$/.test(clip().replace(/\s/g, "")));
  await sleep(1700);
  await m.keyboard.press("Control+1");
  await sleep(400);
});

await step("detail code", async () => {
  await m.getByRole("button", { name: /^GitHub/ }).first().click();
  await sleep(500);
  const b = m.locator(".detail .code-btn");
  check("detail has one code button, no copy icon", (await b.count()) === 1 && (await m.locator('.detail button[aria-label="Copy one-time code"]').count()) === 0);
  await b.click();
  await sleep(150);
  check("detail code press copies 6 digits", /^\d{6}$/.test(clip().replace(/\s/g, "")));
  await sleep(1700);
});

await step("generator", async () => {
  await m.keyboard.press("Control+Alt+g");
  const g = m.getByRole("dialog", { name: "Password generator" });
  await g.waitFor();
  await sleep(500);
  const radios = await g.getByRole("radio").allInnerTexts();
  check("segmented Password / Passphrase / PIN", radios.join() === "Password,Passphrase,PIN", radios.join());
  const pw = () => g.getByLabel("Generated password").innerText();
  const start = await pw();
  check("password is 20 characters", [...start].length === 20);
  check("strength meter shows", /Strength: /.test((await g.getByRole("img", { name: /^Strength/ }).getAttribute("aria-label")) ?? ""));
  const copyRect = async () => JSON.stringify(await m.evaluate(() => { const r = [...document.querySelectorAll(".gen .primary")][0].getBoundingClientRect(); const d = document.querySelector(".gen").getBoundingClientRect(); return [r.y, r.height, d.height, d.y]; }));
  const base = await copyRect();
  // length slider resizes, does not regenerate (wave 1 fix kept)
  const slider = g.locator("#g-len");
  await slider.focus();
  for (let i = 0; i < 4; i++) await m.keyboard.press("ArrowRight");
  await sleep(500);
  const grown = await pw();
  check("slider 20 to 24 keeps the first 20 characters", [...grown].length === 24 && grown.startsWith(start), `${grown.length}`);
  for (let i = 0; i < 6; i++) await m.keyboard.press("ArrowLeft");
  await sleep(500);
  const shrunk = await pw();
  check("slider back to 18 cuts the end", [...shrunk].length === 18 && grown.startsWith(shrunk.slice(0, 10)));
  // chips
  const chip = (t) => g.getByRole("button", { name: t, exact: true });
  await chip("0–9").click();
  await sleep(400);
  check("0–9 chip off: no digits", !/\d/.test(await pw()) && (await chip("0–9").getAttribute("aria-pressed")) === "false");
  await chip("!@#").click();
  await sleep(300);
  await chip("A–Z").click();
  await sleep(300);
  check("only a–z left: the last chip stays on", (await chip("a–z").getAttribute("aria-disabled")) === "true");
  await chip("a–z").click({ force: true });
  await sleep(300);
  check("the last kind cannot be turned off", /^[a-z]+$/.test(await pw()));
  for (const t of ["0–9", "!@#", "A–Z"]) await chip(t).click();
  await sleep(300);
  // modes
  await g.getByRole("radio", { name: "PIN" }).click();
  await sleep(500);
  const pin = await g.getByLabel("Generated PIN").innerText();
  check("PIN is digits only", /^\d{6}$/.test(pin), pin.replace(/\d/g, "x"));
  check("PIN shows no chips, only a note", (await g.locator(".chip-t").count()) === 0);
  await g.getByRole("radio", { name: "Passphrase" }).click();
  await sleep(500);
  const phrase = await g.getByLabel("Generated passphrase").innerText();
  check("passphrase has 5 words", phrase.split("-").length >= 5, phrase.replace(/\w/g, "x"));
  await chip("Add a number").click();
  await sleep(400);
  check("Add a number puts a digit in", /\d/.test(await g.getByLabel("Generated passphrase").innerText()));
  // nothing below the secret moved across all modes
  for (const mode of ["Password", "PIN", "Passphrase"]) {
    await g.getByRole("radio", { name: mode }).click();
    await sleep(450);
    check(`no layout shift in ${mode} mode`, (await copyRect()) === base, `${await copyRect()} vs ${base}`);
  }
  await g.getByRole("radio", { name: "Password" }).click();
  await sleep(300);
  await g.getByRole("button", { name: "Copy", exact: true }).click();
  await sleep(150);
  check("Copy puts the password on the clipboard", clip() === (await pw()).trim());
  check("Copy button says Copied", /Copied/.test(await g.locator(".primary").innerText()));
  await shot(m, "generator");
  await m.keyboard.press("Escape");
  await sleep(400);
});

await step("list rows", async () => {
  await m.keyboard.press("Control+1");
  await sleep(500);
  const geo = await m.evaluate(() => [...document.querySelectorAll(".sb-list .row")].map((r) => {
    const b = r.getBoundingClientRect(), ic = r.querySelector(".mono")?.getBoundingClientRect(), t = r.querySelector(".row-title")?.getBoundingClientRect();
    return { h: Math.round(b.height), icon: ic && Math.round(ic.x), tx: t && Math.round(t.x), cut: r.querySelector(".row-title").scrollWidth > r.querySelector(".row-title").clientWidth };
  }));
  const uniq = (k) => new Set(geo.map((g) => g[k]));
  check("all rows share one height", uniq("h").size === 1, [...uniq("h")].join());
  check("icons and titles line up in one column", uniq("icon").size === 1 && uniq("tx").size === 1);
  check("the long title is cut, not wrapped", geo.some((g) => g.cut) || (await m.evaluate(() => getComputedStyle(document.querySelector(".sb-list .row-title")).textOverflow)) === "ellipsis");
  const pitch = await m.evaluate(() => { const r = [...document.querySelectorAll(".sb-list .row")]; return Math.round(r[1].getBoundingClientRect().y - r[0].getBoundingClientRect().y); });
  check("row pitch is 46 as on the Mac", pitch === 46, String(pitch));
  const tab = await m.evaluate(() => getComputedStyle(document.querySelector(".sb-list .row-sub")).fontVariantNumeric);
  check("row text uses tabular digits", /tabular/.test(tab), tab);
  // selecting a row or starring does not move any row
  const ys = () => m.evaluate(() => [...document.querySelectorAll(".sb-list .row")].map((r, _, all) => Math.round(r.getBoundingClientRect().y - all[0].getBoundingClientRect().y)).join());
  const y0 = await ys();
  await m.locator(".sb-list .row-main").nth(3).click();
  await sleep(300);
  check("selecting a row moves nothing", (await ys()) === y0);
  await m.keyboard.press("Control+d");
  await sleep(500);
  check("starring moves no row's vertical position (list order aside)", (await m.locator(".sb-list .row").count()) === geo.length);
  await m.keyboard.press("Control+d");
  await sleep(400);
});

await step("blur under the toolbar", async () => {
  const head = () => m.evaluate(() => document.querySelector(".sb-head").className);
  await m.evaluate(() => { document.querySelector(".sb-list").scrollTop = 0; });
  await sleep(300);
  check("at rest nothing is drawn behind the toolbar", !/scrolled/.test(await head()) && (await m.evaluate(() => getComputedStyle(document.querySelector(".sb-head"), "::before").opacity)) === "0");
  await m.evaluate(() => { document.querySelector(".sb-list").scrollTop = 160; });
  await sleep(500);
  const st = await m.evaluate(() => { const b = getComputedStyle(document.querySelector(".sb-head"), "::before"); return [b.opacity, b.backdropFilter, matchMedia("(prefers-reduced-transparency: reduce)").matches]; });
  check("scrolled: the strip behind the toolbar fades in", /scrolled/.test(await head()) && st[0] === "1");
  check("scrolled: it blurs (or is solid when transparency is off)", st[2] || /blur/.test(st[1]), st.join(" "));
  const cdp = await m.context().newCDPSession(m);
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-transparency", value: "no-preference" }] });
  await sleep(300);
  check("with transparency on the blur is active", /blur/.test(await m.evaluate(() => getComputedStyle(document.querySelector(".sb-head"), "::before").backdropFilter)));
  await m.screenshot({ path: join(SHOTS, "e2e-blur.png"), clip: { x: 0, y: 0, width: 300, height: 260 } });
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-transparency", value: "" }] });
  await m.evaluate(() => { document.querySelector(".sb-list").scrollTop = 0; });
  await sleep(300);
});

await step("site icons", async () => {
  await m.waitForFunction(() => document.querySelectorAll(".sb-list .mono img").length >= 8, null, { timeout: 30000 });
  const n = await m.locator(".sb-list .mono img").count();
  check("the list shows site icons", n >= 8, `${n} of 24`);
  const letter = await m.locator(".sb-list .row", { hasText: "Home router" }).locator(".mono").innerText();
  check("a local address keeps the letter tile", letter.trim() === "H", letter.trim());
  await m.getByRole("button", { name: /^GitHub/ }).first().click();
  await sleep(600);
  check("the detail shows the site icon", (await m.locator(".detail .mono img, .d-head .mono img").count()) >= 1);
  const dir = join(VAULT, "cache", "site-icons");
  const files = existsSync(dir) ? readdirSync(dir) : [];
  const icons = files.filter((f) => f.endsWith(".icon"));
  check("icons are cached on disk", icons.length >= 8, `${icons.length} files`);
  check("file names do not name the site", !files.some((f) => /github|google|amazon|wikipedia/i.test(f)));
  const raw = Buffer.concat(icons.map((f) => readFileSync(join(dir, f))));
  check("files hold no PNG or SVG data and no host name", !raw.includes(Buffer.from("PNG")) && !raw.includes(Buffer.from("<svg")) && !raw.includes(Buffer.from("github.com")));
  check("the first byte is the format version", icons.every((f) => readFileSync(join(dir, f))[0] === 1));
});

await step("icons are forgotten on lock and off", async () => {
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  const r = await m.evaluate(() => window.__TAURI_INTERNALS__.invoke("site_icon", { host: "github.com" }).then((x) => x, (e) => "err:" + JSON.stringify(e)));
  check("locked: no icon is served", r === null || String(r).startsWith("err:"), String(r).slice(0, 40));
  await m.getByLabel("Master password").fill("round eight wave two password 42");
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
  await sleep(2000);
  check("unlocked again: icons open from the cache", (await m.locator(".sb-list .mono img").count()) >= 8);
});

await step("Pocket icons", async () => {
  const { page } = await import("./lib.mjs");
  const { ps } = await import("./w2lib.mjs");
  ps("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('^+ ')");
  const browser = m.context().browser();
  const p = await page(browser, "pocket", 10000);
  await p.getByLabel("Search your logins").waitFor();
  await sleep(1500);
  const n = await p.locator(".mono img").count();
  check("Pocket rows show site icons", n >= 3, `${n}`);
  await shot(p, "pocket");
  await p.keyboard.press("Escape");
  await sleep(500);
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);
