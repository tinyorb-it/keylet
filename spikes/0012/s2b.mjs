// S2 part 2: layout changing between rect report and capture; oscillation; capture rate limit; timing.
import fs from 'fs'; import { launch, sleep } from './lib/harness.mjs'; import { startServer, A } from './server.mjs'; import { makeOracle } from './lib/oracle.mjs';
const srv = await startServer(); const oracle = await makeOracle(); const out = {};
const h = await launch({ dpr: 2 }); const { tool } = h;
const { tabId } = await tool('openTab', { url: `${A}/s2.html?scene=animate` }); await sleep(800); await tool('inject', { tabId }); await tool('markFilledAll', { tabId });
const page = h.ctx.pages().find((p) => p.url().includes('s2.html'));
const markers = async (red) => red.ok ? (await oracle.count(red.dataUrl)).raw.marker : null;

// A. one-shot layout changes at a known moment
out.hooks = [];
for (const hook of ['__shift5', '__shift12', '__shift60', '__insert', '__scroll40'])
  for (const when of ['hookAfterReport', 'hookAfterCapture'])
    for (const retries of [0, 2]) {
      await page.evaluate(() => { document.querySelectorAll('div[style*="fa0"]').forEach((d) => d.remove()); window.__reset(); }); await sleep(300);
      const red = await tool('screenshot', { tabId, retries, [when]: hook }); await sleep(600);
      const row = { hook, when: when.replace('hookAfter', ''), retries, ok: red.ok, attempts: red.attempts, drift: red.log?.map((l) => Math.round(l.drift * 10) / 10).join('/'), leakMarkerPx: await markers(red) };
      out.hooks.push(row); console.log(JSON.stringify(row));
    }
// B. oscillation / animation: compare-only vs compare+signals
async function osc(name, start, stop, n) {
  const res = {};
  for (const useSignals of [false, true]) {
    let ok = 0, fail = 0, leaks = 0; await page.evaluate(start); await sleep(200);
    for (let i = 0; i < n; i++) { const red = await tool('screenshot', { tabId, retries: 0, useSignals }); if (red.ok) { ok++; const m = await markers(red); if (m > 0) leaks++; } else fail++; await sleep(560); }
    await page.evaluate(stop); await sleep(200); res[useSignals ? 'withSignals' : 'rectCompareOnly'] = { n, ok, failClosed: fail, leaks };
  }
  out[name] = res; console.log(name, JSON.stringify(res));
}
await osc('oscillateJS_40ms', () => window.__osc(40), () => window.__oscStop(), 25);
await osc('oscillateJS_150ms', () => window.__osc(150), () => window.__oscStop(), 25);
await osc('cssAnimation', () => window.__css(), () => { document.getElementById('mover').style.animation = 'none'; }, 25);

// C. rate limit + timing
await page.evaluate(() => { window.__reset(); });
out.burst = await tool('captureBurst', { tabId, n: 6 }); console.log('burst', JSON.stringify(out.burst));
await sleep(1200);
const times = []; for (let i = 0; i < 12; i++) { const t = Date.now(); const r = await tool('screenshot', { tabId }); times.push({ ms: Date.now() - t, inner: Math.round(r.ms), attempts: r.attempts, kb: Math.round(r.bytes / 1024) }); }
const w = times.map((x) => x.ms).sort((a, b) => a - b); out.timing = { n: w.length, medianMs: w[6], p95Ms: w[11], minMs: w[0], pngKb: times[0].kb };
const jp = await tool('screenshot', { tabId, format: 'jpeg' }); out.timing.jpegKb = Math.round(jp.bytes / 1024); out.timing.w = jp.w; out.timing.h = jp.h;
console.log('timing', JSON.stringify(out.timing));
fs.writeFileSync('out/s2b.json', JSON.stringify(out, null, 1));
await h.close(); await oracle.close(); srv.close(); process.exit(0);
