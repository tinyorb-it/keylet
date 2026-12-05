#!/usr/bin/env node
// Holds the PLAN.md §8 performance budgets as data. Most are not measured yet, so this prints the table.
// The one real check: the built extension content script (web/extension/dist/content.js) must stay under 25 KB
// (25 000 bytes) when it has been built; it exits 1 otherwise. Build first with `pnpm -r run build` in web/.
import { existsSync, statSync } from "node:fs";
export const budgets = [
  ["macOS app, idle, locked", "< 35 MB RSS, 0 % CPU, 0 timers/wakeups"],
  ["Menu bar panel open (warm)", "< 50 ms to first frame, search < 5 ms at 10 000 items"],
  ["Unlock (Argon2id)", "< 600 ms on 2020-era hardware"],
  ["iOS AutoFill extension", "< 40 MB peak, < 300 ms to list matches"],
  ["Chromium extension", "popup JS < 120 KB gz, no WASM, content script < 25 KB, service worker idle"],
  ["Android", "APK < 15 MB, no idle wakeups"],
  ["Windows/Linux (Tauri)", "installer < 15 MB, idle < 60 MB RSS"],
  ["Sync", "0 network while idle, < 2 KB per edited item"],
];

/** Bytes of the built content script, or null when it hasn't been built. */
export function contentScriptBytes() {
  const file = new URL("../web/extension/dist/content.js", import.meta.url);
  return existsSync(file) ? statSync(file).size : null;
}
export const CONTENT_SCRIPT_LIMIT = 25_000;

if (import.meta.url === `file://${process.argv[1]}`) {
  const width = Math.max(...budgets.map(([target]) => target.length));
  console.log("Keylet performance budgets (PLAN.md §8): not measured yet\n");
  for (const [target, budget] of budgets) console.log(`${target.padEnd(width)}  ${budget}`);
  const size = contentScriptBytes();
  if (size === null) {
    console.log("\ncontent script: not built (run `pnpm -r run build` in web/ to check its 25 KB budget)");
    process.exit(0);
  }
  const ok = size < CONTENT_SCRIPT_LIMIT;
  console.log(`\ncontent script: ${size} bytes of ${CONTENT_SCRIPT_LIMIT} ${ok ? "ok" : "OVER BUDGET"}`);
  process.exit(ok ? 0 : 1);
}
