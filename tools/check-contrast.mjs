#!/usr/bin/env node
// Checks WCAG 2.x contrast for every pair listed in design/tokens.json (both themes),
// plus monogram.text on each monogram hue. Exits 1 if any pair is below the minimum.
import { readFileSync } from "node:fs";

const tokens = JSON.parse(
  readFileSync(new URL("../design/tokens.json", import.meta.url), "utf8"),
);

const channel = (v) => {
  const c = v / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
};
const luminance = (hex) => {
  const n = parseInt(hex.slice(1), 16);
  return 0.2126 * channel(n >> 16) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
};
const contrast = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

const min = tokens.contrast.min;
const rows = [];
for (const theme of ["light", "dark"]) {
  for (const { fg, bg } of tokens.contrast.pairs) {
    rows.push({ theme, pair: `${fg} on ${bg}`, fg: tokens.colors[fg][theme], bg: tokens.colors[bg][theme] });
  }
}
for (const [name, hex] of Object.entries(tokens.monogram.hues)) {
  rows.push({ theme: "both", pair: `monogram text on ${name}`, fg: tokens.monogram.text, bg: hex });
}

let failed = 0;
console.log(`WCAG contrast (minimum ${min}:1)`);
console.log("theme  pair                         fg       bg       ratio   result");
for (const r of rows) {
  const ratio = contrast(r.fg, r.bg);
  const ok = ratio >= min;
  if (!ok) failed++;
  console.log(
    `${r.theme.padEnd(6)} ${r.pair.padEnd(28)} ${r.fg} ${r.bg} ${ratio.toFixed(2).padStart(5)}:1  ${ok ? "pass" : "FAIL"}`,
  );
}
console.log(failed ? `\n${failed} pair(s) below ${min}:1` : `\nAll ${rows.length} pairs pass.`);
process.exit(failed ? 1 : 0);
