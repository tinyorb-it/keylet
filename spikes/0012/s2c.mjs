// S2 part 3: stress of the two weak spots: stale compositor frame, and state that is identical at both reads but different in the capture.
import fs from 'fs'; import { launch, sleep } from './lib/harness.mjs'; import { startServer, A } from './server.mjs'; import { makeOracle } from './lib/oracle.mjs';
const srv = await startServer(); const oracle = await makeOracle(); const out = {};
const h = await launch({ dpr: 2 }); const { tool } = h;
const { tabId } = await tool('openTab', { url: `${A}/s2.html?scene=animate` }); await sleep(800); await tool('inject', { tabId }); await tool('markFilledAll', { tabId });
const page = h.ctx.pages().find((p) => p.url().includes('s2.html'));
const leak = async (red) => red.ok ? ((await oracle.count(red.dataUrl)).raw.marker > 0) : false;
async function run(name, { start, stop, n, shotArgs, settle }) {
  await tool('setSettle', { on: settle }); let ok = 0, fail = 0, leaks = 0;
  for (let i = 0; i < n; i++) {
    if (start) await page.evaluate(start); await sleep(120);
    const red = await tool('screenshot', { tabId, ...shotArgs }); if (red.ok) { ok++; if (await leak(red)) leaks++; } else fail++;
    if (stop) await page.evaluate(stop); await sleep(560);
  }
  out[name] = { settle, n, ok, failClosed: fail, leaks }; console.log(name, JSON.stringify(out[name]));
}
const reset = () => { window.__oscStop(); window.__reset(); const m = document.getElementById('mover'); m.style.animation = ''; document.querySelectorAll('style[data-kf]').forEach((x) => x.remove()); };
// 1. scroll right after capture, retake path (stale frame hazard)
for (const settle of [false, true]) await run('scroll40AfterCapture_retake', { start: () => window.__reset(), n: 20, shotArgs: { retries: 2, hookAfterCapture: '__scroll40' }, settle });
// 2. same but shift
for (const settle of [false, true]) await run('shift60AfterCapture_retake', { start: () => window.__reset(), n: 20, shotArgs: { retries: 2, hookAfterCapture: '__shift60' }, settle });
// 3. oscillation at several periods, compare-only vs signals (retries 0)
for (const ms of [60, 90]) for (const useSignals of [false, true]) {
  await page.evaluate(`window.__osc(${ms})`); await sleep(150);
  let ok = 0, fail = 0, leaks = 0; for (let i = 0; i < 30; i++) { const red = await tool('screenshot', { tabId, retries: 0, useSignals }); if (red.ok) { ok++; if (await leak(red)) leaks++; } else fail++; await sleep(560); }
  await page.evaluate(reset); out[`osc${ms}_${useSignals ? 'signals' : 'compareOnly'}`] = { n: 30, ok, failClosed: fail, leaks }; console.log(`osc${ms}`, useSignals, JSON.stringify(out[`osc${ms}_${useSignals ? 'signals' : 'compareOnly'}`]));
}
// 4. CSS animation (fresh), compare-only vs signals
for (const useSignals of [false, true]) {
  await page.evaluate(() => { const st = document.createElement('style'); st.dataset.kf = 1; st.textContent = '@keyframes mv{0%{transform:translateX(0)}50%{transform:translateX(260px)}100%{transform:translateX(0)}}#mover{animation:mv .35s linear infinite}'; document.head.appendChild(st); }); await sleep(150);
  let ok = 0, fail = 0, leaks = 0; for (let i = 0; i < 25; i++) { const red = await tool('screenshot', { tabId, retries: 0, useSignals }); if (red.ok) { ok++; if (await leak(red)) leaks++; } else fail++; await sleep(560); }
  await page.evaluate(reset); out[`css_${useSignals ? 'signals' : 'compareOnly'}`] = { n: 25, ok, failClosed: fail, leaks }; console.log('css', useSignals, JSON.stringify(out[`css_${useSignals ? 'signals' : 'compareOnly'}`]));
}
fs.writeFileSync('out/s2c.json', JSON.stringify(out, null, 1));
await h.close(); await oracle.close(); srv.close(); process.exit(0);
