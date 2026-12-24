import assert from "node:assert/strict";
import { test } from "node:test";
import { eyes, modulesPath, validQr } from "./pairqr.ts";

const blank = (n: number, dark: [number, number][] = []) => {
  const s = Array<string>(n * n).fill("0");
  for (const [x, y] of dark) s[y * n + x] = "1";
  return { size: n, squares: s.join("") };
};
const starts = (d: string) => (d.match(/M/g) ?? []).length;

test("only a whole square of 1 and 0 is drawn", () => {
  assert.ok(validQr(blank(33)));
  assert.ok(!validQr(null));
  assert.ok(!validQr({ size: 33, squares: "10" }));
  assert.ok(!validQr({ size: 34, squares: "0".repeat(34 * 34) }), "not a QR size");
  assert.ok(!validQr({ size: 21, squares: "x".repeat(441) }));
});

test("eyes and the middle are left to the page", () => {
  // The three eyes and the 9 modules in the middle, each at their first and last module.
  const covered: [number, number][] = [[0, 0], [6, 6], [26, 0], [32, 6], [0, 26], [6, 32], [12, 12], [20, 20]];
  assert.equal(modulesPath(blank(33, covered)), "");
  // Just outside them, and the bottom-right corner, which has no eye.
  assert.equal(starts(modulesPath(blank(33, [[8, 0], [0, 8], [11, 12], [21, 20], [32, 32]]))), 5);
  assert.deepEqual(eyes(33), [[0, 0], [26, 0], [0, 26]]);
});

test("a module alone is round, and neighbours join without a gap", () => {
  const arcs = (d: string) => (d.match(/a/g) ?? []).length;
  assert.equal(arcs(modulesPath(blank(33, [[10, 10]]))), 4);
  // Two side by side keep only their outer corners: two each.
  const pair = modulesPath(blank(33, [[10, 2], [11, 2]]));
  assert.equal(arcs(pair), 4);
  assert.ok(pair.startsWith("M10.46 2H11V3H10.46"), pair);
});
