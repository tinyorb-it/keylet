// S3 part 2: snapshot cost on big pages (bfcache + prerender are in s3c.mjs).
import fs from 'fs'; import { launch, sleep } from './lib/harness.mjs'; import { startServer, A, B } from './server.mjs';
const srv = await startServer(); const out = {};
const mainEval = (h, tabId, f) => h.sw.evaluate(async ([t, src]) => (await chrome.scripting.executeScript({ target: { tabId: t }, world: 'MAIN', func: new Function('return (' + src + ')()') }))[0].result, [tabId, f.toString()]);

// ---------- big page ----------
{
  const h = await launch({}); const { tool } = h; out.big = [];
  for (const n of [1000, 10000, 50000]) {
    const { tabId } = await tool('openTab', { url: A + `/big.html?n=${n}` }); await sleep(300);
    const injT0 = performance.now(); const inj = await tool('inject', { tabId }); const injMs = performance.now() - injT0;
    const nodes = await mainEval(h, tabId, () => window.__nodes);
    const runs = [];
    for (const cap of [4000, 1e9]) for (let i = 0; i < 4; i++) {
      const t = performance.now(); const r = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot', cap }, ms: 60000 }); const wall = performance.now() - t;
      runs.push({ cap, i, runtimeMs: Math.round(r.ms), wallMs: Math.round(wall), nodesOut: r.nodes, visited: r.visited, truncated: r.truncated, kb: Math.round(r.bytes / 1024) });
    }
    const rep = []; for (let i = 0; i < 3; i++) { const t = performance.now(); const r = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'report' }, ms: 60000 }); rep.push({ runtimeMs: Math.round(r.ms), wallMs: Math.round(performance.now() - t), rects: r.rects.length }); }
    const sc = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'scan' }, ms: 60000 });
    out.big.push({ n, domNodes: nodes, injectMs: Math.round(injMs), runs, report: rep, scanMs: Math.round(sc.ms), scanFound: sc.found.length });
    await tool('closeTab', { tabId });
  }
  console.log('big', JSON.stringify(out.big));
  await h.close();
}
fs.writeFileSync('out/s3-big.json', JSON.stringify(out, null, 1));
srv.close(); process.exit(0);
