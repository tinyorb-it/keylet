// Generates icons/icon-{16,32,48,128}.png: accent rounded square + white key glyph. No deps.
import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");
mkdirSync(out, { recursive: true });
const ACCENT = [0x5b, 0x45, 0xe0];

// Shapes in a 100x100 design space. Returns coverage 0/1 for point (x,y).
function inRoundRect(x, y, r) {
  const cx = Math.min(Math.max(x, r), 100 - r), cy = Math.min(Math.max(y, r), 100 - r);
  return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
}
function inKey(x, y) {
  // bow: ring centered (38,38) outer 17, inner 7; shaft to (78,78); two teeth.
  const d = Math.hypot(x - 38, y - 38);
  if (d <= 17 && d >= 7) return true;
  const u = (x - 38 + (y - 38)) / Math.SQRT2; // along diagonal
  const v = (y - 38 - (x - 38)) / Math.SQRT2; // across
  if (u >= 14 && u <= 60 && Math.abs(v) <= 4) return true;
  if (u >= 44 && u <= 50 && v >= 0 && v <= 12) return true;
  if (u >= 54 && u <= 60 && v >= 0 && v <= 9) return true;
  return false;
}

function png(size) {
  const SS = 4;
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0;
    for (let px = 0; px < size; px++) {
      let bg = 0, key = 0;
      for (let sy = 0; sy < SS; sy++)
        for (let sx = 0; sx < SS; sx++) {
          const x = ((px + (sx + 0.5) / SS) / size) * 100, y = ((py + (sy + 0.5) / SS) / size) * 100;
          if (inRoundRect(x, y, 22)) { bg++; if (inKey(x, y)) key++; }
        }
      const n = SS * SS, a = bg / n, k = bg ? key / bg : 0;
      const o = py * (size * 4 + 1) + 1 + px * 4;
      for (let c = 0; c < 3; c++) raw[o + c] = Math.round(ACCENT[c] * (1 - k) + 255 * k);
      raw[o + 3] = Math.round(a * 255);
    }
  }
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (buf) => {
    let c = 0xffffffff;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0)),
  ]);
}

for (const s of [16, 32, 48, 128]) writeFileSync(join(out, `icon-${s}.png`), png(s));
console.log("wrote icons");
