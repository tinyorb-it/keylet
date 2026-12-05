#!/usr/bin/env node
// Stub: holds the PLAN.md §8 performance budgets as data. Nothing is measured yet,
// so this prints the table and exits 0. Later phases replace the stub with real checks.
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

if (import.meta.url === `file://${process.argv[1]}`) {
  const width = Math.max(...budgets.map(([target]) => target.length));
  console.log("Keylet performance budgets (PLAN.md §8): not measured yet\n");
  for (const [target, budget] of budgets) console.log(`${target.padEnd(width)}  ${budget}`);
  process.exit(0);
}
