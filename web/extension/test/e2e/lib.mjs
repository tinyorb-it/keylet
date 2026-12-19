// Shared harness for the manual real-browser tests (not run by `pnpm test`).
// Debug Keylet on a throwaway vault in the DEBUG `--ext-namespace e2e`, Playwright Chromium with the unpacked
// extension and a profile-local native host. Never touches the owner's app, kx.sock or ext-*.json.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const { chromium } = await import(process.env.PLAYWRIGHT_CORE ?? "playwright-core");

export const REPO = path.resolve(new URL("../../../../", import.meta.url).pathname);
export const EXT = path.join(REPO, "web/extension/dist");
export const ID = fs.readFileSync(path.join(REPO, "web/extension/extension-id.txt"), "utf8").trim();
export const CONTAINER = path.join(os.homedir(), "Library/Containers/app.keylet.Keylet/Data/Library/Application Support");
export const APP = process.env.KEYLET_DEBUG_APP ??
  path.join(os.homedir(), "Library/Developer/Xcode/DerivedData/Keylet-ekxjrzvhmtegoueebbfvmnqcxmft/Build/Products/Debug/Keylet.app");
export const SOCK = path.join(CONTAINER, "e2e-kx.sock");

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export async function until(fn, ms = 15000, step = 200) {
  const end = Date.now() + ms;
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch {}
    if (Date.now() > end) return null;
    await sleep(step);
  }
}

export class Report {
  constructor() { this.rows = []; }
  ok(name, pass, extra = "") {
    this.rows.push({ name, pass, extra });
    console.log(`${pass ? "PASS" : "FAIL"}  ${name}${extra ? "  " + extra : ""}`);
    return pass;
  }
  note(name, extra) { this.rows.push({ name, pass: null, extra }); console.log(`NOTE  ${name}  ${extra}`); }
  summary() {
    const f = this.rows.filter((r) => r.pass === false).length;
    console.log(f ? `\n${f} FAILED of ${this.rows.filter((r) => r.pass !== null).length}` : `\nALL ${this.rows.length} PASS`);
    return f;
  }
}

/** Starts the Debug app on `work/vault`. Returns {proc, stop()}. */
export async function startApp(work, extra = [], { locked = false } = {}) {
  const log = fs.openSync(path.join(work, `app-${Date.now()}.log`), "w");
  // Without --seed-demo an existing vault opens locked.
  const args = ["--vault-path", path.join(work, "vault"), ...(locked ? [] : ["--seed-demo"]), "--defaults-suite", "keyletext-e2e",
    "--ext-namespace", "e2e", "--ext-auto-allow", "-ApplePersistenceIgnoreState", "YES", ...extra];
  const proc = spawn(path.join(APP, "Contents/MacOS/Keylet"), args, { stdio: ["ignore", log, log] });
  await until(() => fs.existsSync(SOCK), 30000);
  await sleep(1500); // seeding finishes after the socket binds
  return {
    proc,
    async stop() {
      proc.kill("SIGTERM");
      await until(() => proc.exitCode !== null || proc.signalCode !== null, 5000);
      try { fs.unlinkSync(SOCK); } catch {}
    },
  };
}

export function cleanupContainer() {
  for (const f of ["e2e-kx.sock", "e2e-ext-key.bin", "e2e-ext-paired.json"]) {
    try { fs.unlinkSync(path.join(CONTAINER, f)); } catch {}
  }
}

export async function startBrowser(work, { dark = false } = {}) {
  const udd = path.join(work, "profile");
  fs.mkdirSync(path.join(udd, "NativeMessagingHosts"), { recursive: true });
  const wrapper = path.join(work, "nm.sh");
  fs.writeFileSync(wrapper, `#!/bin/sh\nKEYLET_NM_NAMESPACE=e2e exec "${APP}/Contents/Helpers/keylet-nm" "$@"\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(udd, "NativeMessagingHosts", "app.keylet.nm.json"), JSON.stringify({
    name: "app.keylet.nm", description: "Keylet e2e", path: wrapper, type: "stdio", allowed_origins: [`chrome-extension://${ID}/`],
  }));
  const ctx = await chromium.launchPersistentContext(udd, {
    headless: false,
    viewport: null,
    colorScheme: dark ? "dark" : "light",
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, "--window-position=2400,2400", "--window-size=1200,900",
      ...(dark ? ["--force-dark-mode"] : [])],
  });
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 20000 }));
  return { ctx, sw };
}

/** Message the background as the popup would (from an extension page). */
export async function bg(page, msg) {
  return page.evaluate((m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => r(x ?? { ok: false, err: chrome.runtime.lastError?.message }))), msg);
}

export async function openPopup(ctx) {
  const p = await ctx.newPage();
  await p.setViewportSize({ width: 380, height: 600 }).catch(() => {});
  await p.goto(`chrome-extension://${ID}/popup.html`);
  await sleep(600);
  return p;
}

export async function pair(ctx) {
  const p = await openPopup(ctx);
  const st = await bg(p, { type: "getState" });
  if (st?.data?.phase !== "ready") {
    await bg(p, { type: "pair" });
    await until(async () => (await bg(p, { type: "getState" }))?.data?.phase === "ready", 20000);
  }
  return p;
}

/** Frames whose URL contains `part` (frames inside closed shadow roots are still listed). */
export const frameWith = (page, part, ms = 10000) => until(() => page.frames().find((f) => f.url().includes(part)), ms, 5);
