/**
 * Draws the pairing QR (the Mac's `PairingQRCode`): rounded modules, Keylet's finder eyes and the
 * key in the middle. The squares come from Rust; this file only turns them into SVG paths, in
 * module units, so the page never holds the text of the code.
 */

import type { PairQr } from "./api.ts";

/** White space around the code, in modules. Scanners need it. */
export const QUIET = 4;
/** Modules left empty in the middle for the key. */
export const HOLE = 9;
/** Side of the key's tile, in modules. */
export const MARK = 7.6;
const RADIUS = 0.46;
const EYE = 7;

const r2 = (n: number) => String(Math.round(n * 1000) / 1000);

/** A usable QR from Rust: a square of `1` and `0` with a real QR size. */
export function validQr(qr: PairQr | null | undefined): qr is PairQr {
  return !!qr && Number.isInteger(qr.size) && qr.size >= 21 && qr.size <= 177 && qr.size % 4 === 1
    && qr.squares.length === qr.size * qr.size && /^[01]+$/.test(qr.squares);
}

/** One path for every dark module outside the eyes and the hole; corners round where nothing touches. */
export function modulesPath({ size: n, squares }: PairQr): string {
  const from = (n - HOLE) / 2;
  const eye = (x: number, y: number) => (x < EYE && (y < EYE || y >= n - EYE)) || (x >= n - EYE && y < EYE);
  const hole = (x: number, y: number) => x >= from && x < from + HOLE && y >= from && y < from + HOLE;
  const on = (x: number, y: number) =>
    x >= 0 && y >= 0 && x < n && y < n && !eye(x, y) && !hole(x, y) && squares[y * n + x] === "1";
  let d = "";
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      if (!on(x, y)) continue;
      const up = on(x, y - 1), down = on(x, y + 1), left = on(x - 1, y), right = on(x + 1, y);
      const tl = up || left ? 0 : RADIUS, tr = up || right ? 0 : RADIUS;
      const br = down || right ? 0 : RADIUS, bl = down || left ? 0 : RADIUS;
      const arc = (r: number, dx: number, dy: number) => (r ? `a${r} ${r} 0 0 1 ${r2(dx * r)} ${r2(dy * r)}` : "");
      d += `M${r2(x + tl)} ${y}H${r2(x + 1 - tr)}${arc(tr, 1, 1)}V${r2(y + 1 - br)}${arc(br, -1, 1)}`
        + `H${r2(x + bl)}${arc(bl, -1, -1)}V${r2(y + tl)}${arc(tl, 1, -1)}Z`;
    }
  }
  return d;
}

/** Top-left corners of the three finder eyes. */
export const eyes = (n: number): [number, number][] => [[0, 0], [n - EYE, 0], [0, n - EYE]];

/** Keylet's key on a 128 grid centred on 0,0 (before its 45° turn). The bow's hole needs `evenodd`. */
export const KEY_PATH =
  "M22 0A22 22 0 1 1 -22 0A22 22 0 1 1 22 0ZM10 0A10 10 0 1 1 -10 0A10 10 0 1 1 10 0Z"
  + "M21 -6H79V18H69V6H62V15H52V6H21Z";
export const keyTransform = (n: number) =>
  `translate(${n / 2} ${n / 2}) scale(${MARK / 128}) translate(-16 -16) rotate(45)`;
