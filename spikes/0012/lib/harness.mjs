import { chromium } from 'playwright-core';
import os from 'os'; import fs from 'fs'; import path from 'path'; import { fileURLToPath } from 'url';
const here = path.dirname(fileURLToPath(import.meta.url));
export const CHROME = process.env.CHROME || os.homedir() + '/Library/Caches/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing';
export const EXT = path.resolve(here, '../ext');
export async function launch({ dpr, size = '1100,820', extraArgs = [], bfcache = false } = {}) {
  const dir = fs.mkdtempSync(os.tmpdir() + '/s0012-');
  const args = [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, `--window-size=${size}`, '--window-position=40,40', '--no-first-run', '--no-default-browser-check',
    '--disable-popup-blocking=false', ...(dpr ? [`--force-device-scale-factor=${dpr}`] : []), ...extraArgs];
  const ctx = await chromium.launchPersistentContext(dir, { executablePath: CHROME, headless: false, viewport: null, ignoreDefaultArgs: ['--enable-automation', '--disable-extensions', ...(bfcache ? ['--disable-back-forward-cache'] : [])], args });
  const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker');
  const tool = (name, a = {}) => sw.evaluate(([n, x]) => globalThis.tool(n, x), [name, a]);
  const close = async () => { try { await ctx.close(); } catch {} fs.rmSync(dir, { recursive: true, force: true }); };
  return { ctx, sw, tool, close, dir };
}
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export function md(rows, cols) { return `| ${cols.join(' | ')} |\n|${cols.map(() => '---').join('|')}|\n` + rows.map((r) => `| ${cols.map((c) => String(r[c] ?? '').replace(/\|/g, '/')).join(' | ')} |`).join('\n'); }
