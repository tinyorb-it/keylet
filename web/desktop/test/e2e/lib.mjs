// Drives the real Keylet desktop app (debug build) over WebView2's DevTools port (Windows).
// Setup: `npm install` in this folder (playwright-core only; it attaches to WebView2, no browser download).
// Run: `npm test` (t1, t2, t3 in order, on a throwaway vault under %TEMP%/keylet-e2e). Build first.
// Never point it at a real vault: t1 deletes the vault folder it uses.
import { spawn, execSync } from "node:child_process";
import { mkdirSync, rmSync, existsSync } from "node:fs";
import { basename, join } from "node:path";
import { tmpdir } from "node:os";
import { chromium } from "playwright-core";

// The debug build (`cargo build` in src-tauri writes into core/target). KEYLET_EXE overrides it.
export const EXE = process.env.KEYLET_EXE ?? join(import.meta.dirname, "..", "..", "..", "..", "core", "target", "debug", process.platform === "win32" ? "keylet.exe" : "keylet");
/** Scratch folder for the throwaway vault, the export file and screenshots. */
export const SCRATCH = process.env.KEYLET_E2E_DIR ?? join(tmpdir(), "keylet-e2e");
export const OUT = join(SCRATCH, "shots");
mkdirSync(OUT, { recursive: true });
const PORT = 9333;

export function killAll() {
  try { execSync("taskkill /IM keylet.exe /F", { stdio: "ignore" }); } catch {}
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Starts Keylet on `vaultDir` (fresh when `fresh`), returns { browser, proc, page(label) }. */
export async function launch(vaultDir, { fresh = false, hidden = false } = {}) {
  killAll();
  await sleep(800);
  if (!vaultDir.startsWith(SCRATCH)) throw new Error(`refusing a vault outside ${SCRATCH}`);
  if (fresh && existsSync(vaultDir)) rmSync(vaultDir, { recursive: true, force: true });
  mkdirSync(vaultDir, { recursive: true });
  const args = ["--vault-path", join(vaultDir, "vault.keyletdb")];
  if (hidden) args.unshift("--hidden");
  const proc = spawn(EXE, args, {
    env: { ...process.env, RUST_BACKTRACE: "1", WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.logs = [];
  proc.stderr.on("data", (d) => proc.logs.push(String(d)));
  proc.stdout.on("data", (d) => proc.logs.push(String(d)));
  proc.on("exit", (code) => {
    console.log(`!! keylet exited code=${code}`);
    console.log(proc.logs.join("").slice(-4000));
  });
  return { proc, connect: () => connect() };
}

/** Second process: the single-instance plugin hands it to the running app (shows main). */
export function relaunch(vaultDir) {
  spawn(EXE, ["--vault-path", join(vaultDir, "vault.keyletdb")], { stdio: "ignore", detached: true });
}

async function connect() {
  for (let i = 0; i < 60; i++) {
    try {
      const browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORT}`);
      return browser;
    } catch { await sleep(500); }
  }
  throw new Error("no DevTools port");
}

/** The page whose URL hash is `#/<label>`, waiting for it to exist. */
export async function page(browser, label, timeout = 15000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    for (const ctx of browser.contexts()) {
      for (const p of ctx.pages()) {
        if (p.url().includes(`#/${label}`)) return p;
      }
    }
    await sleep(250);
  }
  throw new Error(`no ${label} page`);
}

let n = 0;
export async function shot(p, name) {
  const tag = basename(process.argv[1]).split("-")[0];
  const f = join(OUT, `${tag}-${String(++n).padStart(2, "0")}-${name}.png`);
  await p.screenshot({ path: f });
  return f;
}

/** Collects console errors and page errors of a page. */
export function watch(p, bag, label) {
  p.on("console", (m) => { if (m.type() === "error" || m.type() === "warning") bag.push(`[${label} console.${m.type()}] ${m.text()}`); });
  p.on("pageerror", (e) => bag.push(`[${label} pageerror] ${e.message}`));
}

export const results = [];
export function check(name, ok, detail = "") {
  results.push({ name, ok: !!ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
}
