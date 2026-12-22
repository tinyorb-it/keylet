#!/usr/bin/env node
// Checks WCAG 2.x contrast for design/tokens.json (both themes):
//  1. every pair in contrast.pairs (flat colours, e.g. ink on paper),
//  2. monogram.text on each monogram hue,
//  3. every contrast.glassPairs text colour over the glass panel, against a conservative worst case.
// Glass model: a uniform backdrop of black, mid-grey (#808080) or white goes through the prototype's
// backdrop-filter steps that move a grey value (contrast, then brightness, in glass.filterOrder; blur and
// saturate leave a uniform grey alone), clamped to [0,1] after each step; then the theme's glass fill is
// alpha-composited on top. The text colour must reach the minimum against all three results.
// A glassPairs entry may carry "layer": "<tokens.fills key>": that translucent Fill (rows, chips) is then
// alpha-composited over the glass result before measuring, since text sits on a Fill drawn over the glass.
// Exits 1 if any pair is below the minimum.
import { readFileSync } from "node:fs";

const tokens = JSON.parse(
  readFileSync(new URL("../design/tokens.json", import.meta.url), "utf8"),
);

const channel = (v) => {
  const c = v / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
};
const lum = ([r, g, b]) => 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
const contrast = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
const hexRgb = (hex) => {
  const n = parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
};
const parseRgba = (s) => {
  const m = s.match(/^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)$/);
  if (!m) throw new Error(`Expected rgba(): ${s}`);
  return { rgb: [Number(m[1]), Number(m[2]), Number(m[3])], a: Number(m[4]) };
};
const hex = (rgb) => "#" + rgb.map((v) => Math.round(v).toString(16).padStart(2, "0")).join("").toUpperCase();
const clamp01 = (v) => Math.min(1, Math.max(0, v));

const glass = tokens.glass;
const steps = {
  contrast: (g, theme) => clamp01((g - 0.5) * glass.contrast[theme] + 0.5),
  brightness: (g, theme) => clamp01(g * glass.brightness[theme]),
};
// Effective colour of the glass panel over a uniform grey backdrop (0..1).
function glassBackground(theme, panelKey, grey) {
  let g = grey;
  for (const f of glass.filterOrder) if (steps[f]) g = steps[f](g, theme);
  const { rgb, a } = parseRgba(glass[panelKey][theme]);
  return rgb.map((c) => a * c + (1 - a) * g * 255);
}
const BACKDROPS = [["black", 0], ["grey", 128 / 255], ["white", 1]];

const min = tokens.contrast.min;
let failed = 0;
let count = 0;
const uiMin = tokens.contrast.uiMin ?? 3;
const print = (theme, pair, fg, bg, ratio, need = min) => {
  const ok = ratio >= need;
  count++;
  if (!ok) failed++;
  console.log(`${theme.padEnd(6)} ${pair.padEnd(34)} ${fg} ${bg} ${ratio.toFixed(2).padStart(5)}:1  ${ok ? "pass" : "FAIL"}`);
};

console.log(`WCAG contrast (minimum ${min}:1)`);
console.log("theme  pair                               fg       bg       ratio   result");
for (const theme of ["light", "dark"]) {
  for (const { fg, bg } of tokens.contrast.pairs) {
    const f = tokens.colors[fg][theme];
    const b = tokens.colors[bg][theme];
    print(theme, `${fg} on ${bg}`, f, b, contrast(hexRgb(f), hexRgb(b)));
  }
}
for (const [name, h] of Object.entries(tokens.monogram.hues)) {
  print("both", `monogram text on ${name}`, tokens.monogram.text, h, contrast(hexRgb(tokens.monogram.text), hexRgb(h)));
}

console.log(`\nUI parts on paper (focus ring, rings, status marks; minimum ${uiMin}:1)`);
console.log("theme  pair                               fg       bg       ratio   result");
for (const theme of ["light", "dark"]) {
  for (const { fg, bg } of tokens.contrast.uiPairs ?? []) {
    const f = tokens.colors[fg][theme];
    const b = tokens.colors[bg][theme];
    print(theme, `${fg} on ${bg}`, f, b, contrast(hexRgb(f), hexRgb(b)), uiMin);
  }
}

const glassRows = [];
const glassGroups = [
  ["In-glass text over the panel (worst of black / grey / white backdrop)", tokens.contrast.glassPairs, min],
  [`In-glass UI parts over the panel (minimum ${uiMin}:1)`, tokens.contrast.uiGlassPairs ?? [], uiMin],
];
for (const [title, pairs, need] of glassGroups) {
console.log(`\n${title}`);
console.log("theme  text                    fill            worst backdrop  effective bg  ratio   result");
for (const theme of ["light", "dark"]) {
  for (const { fg, panel = "fill", layer } of pairs) {
    const f = tokens.colors[fg][theme];
    let worst = null;
    for (const [name, grey] of BACKDROPS) {
      let bg = glassBackground(theme, panel, grey);
      if (layer) {
        const { rgb, a } = parseRgba(tokens.fills[layer][theme]);
        bg = rgb.map((c, i) => a * c + (1 - a) * bg[i]);
      }
      const ratio = contrast(hexRgb(f), bg);
      if (!worst || ratio < worst.ratio) worst = { name, bg, ratio };
    }
    const ok = worst.ratio >= need;
    count++;
    if (!ok) failed++;
    const label = layer ? `${panel} / layer ${layer}` : panel;
    if (need === min) glassRows.push({ theme, fg, ratio: worst.ratio });
    console.log(
      `${theme.padEnd(6)} ${`${fg} ${f}`.padEnd(23)} ${label.padEnd(15)} ${worst.name.padEnd(15)} ${hex(worst.bg)}      ${worst.ratio.toFixed(2).padStart(5)}:1  ${ok ? "pass" : "FAIL"}`,
    );
  }
}
}
for (const theme of ["light", "dark"]) {
  const m = Math.min(...glassRows.filter((r) => r.theme === theme).map((r) => r.ratio));
  console.log(`min in-glass ratio, ${theme}: ${m.toFixed(2)}:1`);
}
console.log(failed ? `\n${failed} pair(s) below ${min}:1` : `\nAll ${count} pairs pass.`);
process.exit(failed ? 1 : 0);
