// Pixel oracle: separate headless Chromium that decodes PNG data URLs and counts marker-colour pixels.
import { chromium } from 'playwright-core'; import { CHROME } from './harness.mjs';
export async function makeOracle() {
  const b = await chromium.launch({ executablePath: CHROME, headless: true }); const p = await b.newPage();
  const count = (raw, red) => p.evaluate(async ([raw, red]) => {
    const load = async (u) => { const bmp = await createImageBitmap(await (await fetch(u)).blob()); const c = new OffscreenCanvas(bmp.width, bmp.height); const g = c.getContext('2d', { willReadFrequently: true }); g.drawImage(bmp, 0, 0); return { w: bmp.width, h: bmp.height, d: g.getImageData(0, 0, bmp.width, bmp.height).data }; };
    const near = (d, i, r, g, b, t = 40) => Math.abs(d[i] - r) < t && Math.abs(d[i + 1] - g) < t && Math.abs(d[i + 2] - b) < t;
    const tally = (im) => { const o = { marker: 0, near: 0, far: 0, black: 0, total: im.w * im.h }; for (let i = 0; i < im.d.length; i += 4) { if (near(im.d, i, 255, 0, 255)) o.marker++; else if (near(im.d, i, 0, 255, 255)) o.near++; else if (near(im.d, i, 0, 255, 0)) o.far++; else if (im.d[i] < 8 && im.d[i + 1] < 8 && im.d[i + 2] < 8) o.black++; } return o; };
    const a = await load(raw); const out = { raw: tally(a), w: a.w, h: a.h };
    if (red) { const b = await load(red); out.red = tally(b); out.sameSize = a.w === b.w && a.h === b.h; }
    return out;
  }, [raw, red]);
  return { count, close: () => b.close() };
}
