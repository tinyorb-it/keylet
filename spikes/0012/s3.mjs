// S3: injection coverage. Playwright is only the harness; everything under test is extension API.
import fs from 'fs'; import { launch, sleep } from './lib/harness.mjs'; import { startServer, A, B } from './server.mjs';
const srv = await startServer(); const out = { chrome: null }; fs.mkdirSync('out', { recursive: true });

async function frameTable(tool, tabId) {
  const frames = await tool('frames', { tabId }); const named = {}; const byNonce = {};
  for (const f of frames) if (f.alive) byNonce[f.alive.nonce] = f.frameId;
  for (const f of frames) if (f.alive) { const l = await tool('frameCmd', { tabId, frameId: f.frameId, msg: { cmd: 'iframes' } }); if (Array.isArray(l)) for (const i of l) if (i.nonce && byNonce[i.nonce] != null) named[byNonce[i.nonce]] = { ...i, parentFrame: f.frameId }; }
  const unmapped = []; for (const f of frames) if (f.alive && f.parent !== -1 && !named[f.frameId]) unmapped.push(f.frameId);
  const scans = {};
  for (const f of frames) if (f.alive) scans[f.frameId] = await tool('frameCmd', { tabId, frameId: f.frameId, msg: { cmd: 'scan' } });
  const rows = frames.map((f) => ({ unmappedAll: unmapped.join(','), frameId: f.frameId, parent: f.parent, name: named[f.frameId]?.id || (named[f.frameId] ? `(${named[f.frameId].inShadow ? 'shadow-' + named[f.frameId].inShadow + ' ' : ''}${named[f.frameId].src})` : f.parent === -1 ? 'TOP' : '?'),
    sandbox: named[f.frameId]?.sandbox ?? null, url: f.url, lifecycle: f.lifecycle, alive: !!f.alive, via: f.alive?.viaScript ? 'script' : 'msg', injections: f.alive?.injections, bornAt: f.alive?.bornAt, secure: f.alive?.secure, subtle: f.alive?.subtle, randomUUID: f.alive?.randomUUID, lateByMs: f.alive?.lateBy, getFrameIdType: f.alive?.hasGetFrameId, domApi: f.alive?.hasDom,
    pw: scans[f.frameId]?.found?.filter((x) => x.kind === 'password').length ?? null, scanSr: scans[f.frameId]?.found?.map((x) => x.sr).join(',') || '', closed: scans[f.frameId]?.stats?.closed || 0, err: f.error }));
  return rows;
}
const EXPECT = { 'TOP': 1, 'f-blank': 1, 'f-noattr': 1, 'f-srcdoc': 1, 'f-sb-scripts': 1, 'f-sb-none': 1, 'f-sb-src': 1, 'f-sb-same': 1, 'f-sb-src-none': 1, 'f-same': 1, 'f-cross': 1, 'f-data': 1, 'f-blob': 1, 'f-nested': 0, 'l-srcdoc': 1, 'l-cross': 1, 'l-blank': 1, 'l-sandbox': 1 };

async function staticRun(mode, sweepAtLoad) {
  const h = await launch({}); const { tool } = h; const res = { mode };
  out.chrome = await h.ctx.browser()?.version();
  await tool('setMode', { mode });
  const t0 = Date.now();
  const { tabId } = await tool('openTab', { url: A + '/s3.html' });
  await sleep(400);
  res.initialInject = await tool('inject', { tabId }); // at load: late frames do not exist yet
  await sleep(9500);                                      // let late frames + frame navigation (6s) happen
  res.afterWait = await frameTable(tool, tabId);          // coverage from what was set up before: initial inject (+ onCommitted reinjection if mode on)
  res.events = (await tool('events', { since: t0 })).filter((e) => e.type === 'committed' || e.type === 'reinject').map((e) => ({ dt: e.t - t0, ...e }));
  res.sweepEach = await tool('injectEach', { tabId });
  res.afterSweep = await frameTable(tool, tabId);
  res.collect = await tool('collect', { tabId }); res.stats = await tool('stats', {});
  res.late = await h.ctx.pages().find((p) => p.url().includes('s3.html'))?.evaluate(() => window.__late);
  res.t0 = t0;
  await h.close(); return res;
}
out.onCommitted = await staticRun('onCommitted');
out.noReinject = await staticRun('none');
fs.writeFileSync('out/s3-static.json', JSON.stringify(out, null, 1));
const sum = (tbl) => { let found = 0, expected = 0; const miss = []; for (const [k, v] of Object.entries(EXPECT)) { expected += v; const row = tbl.filter((r) => r.name === k); const n = row.reduce((a, r) => a + (r.pw || 0), 0); found += Math.min(n, v); if (n < v) miss.push(k); } return { found, expected, miss }; };
for (const k of ['onCommitted', 'noReinject']) { const c = out[k].collect; console.log(k, 'BFS frames', c.frames, 'mapping', JSON.stringify(c.mapping), 'rects', c.rects.length, 'failClosed', JSON.stringify(c.failClosed.map(f => f.why)), 'stats', JSON.stringify(out[k].stats)); console.log(k, 'afterWait', JSON.stringify(sum(out[k].afterWait)), 'afterSweep', JSON.stringify(sum(out[k].afterSweep))); }
console.table(out.onCommitted.afterSweep.map((r) => ({ f: r.frameId, p: r.parent, name: r.name, sb: r.sandbox, alive: r.alive, inj: r.injections, late: r.lateByMs, pw: r.pw, sr: r.scanSr, closed: r.closed, via: r.via, dom: r.domApi, unmapped: r.unmappedAll })));
srv.close(); process.exit(0);
