// S3 part 3: bfcache restore + prerender activation, in a Chrome launched WITHOUT debugging flags (CDP disables prerender).
import fs from 'fs'; import { launchPlain } from './lib/plain.mjs'; import { sleep } from './lib/harness.mjs'; import { startServer, A, B } from './server.mjs';
const srv = await startServer(); const out = {};
const ev = async (tool, since) => (await tool('events', { since })).filter((e) => ['committed', 'reinject', 'dcl', 'before'].includes(e.type)).map((e) => ({ dt: e.t - since, type: e.type, f: e.frameId, url: (e.url || '').replace(/^http:\/\/[^/]+/, ''), lifecycle: e.lifecycle, tr: e.transition, q: e.qualifiers, ok: e.ok, err: e.error }));

async function bf(withRuntime, clickNav) {
  const h = await launchPlain(); const { tool } = h; await tool('setMode', { mode: 'onCommitted' });
  const { tabId } = await tool('openTab', { url: A + '/bf1.html' }); await sleep(500);
  if (withRuntime) await tool('inject', { tabId });
  const pre = withRuntime ? await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'ping' } }) : null;
  const refs = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } });
  await tool('mainEval', { tabId, src: '() => { document.getElementById("go").click(); }' }); // renderer-initiated nav => back-navigable history entry
  await sleep(800);
  const t1 = Date.now();
  const tabNow = await tool('tabState', { tabId });
  const back = await tool('mainEval', { tabId, src: '() => { history.back(); return 1 }' }); await sleep(1200);
  const page = await tool('mainEval', { tabId, src: '() => ({ ps: window.__ps, nav: performance.getEntriesByType("navigation")[0].type, href: location.href })' });
  const post = withRuntime ? await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'ping' } }) : null;
  const refs2 = withRuntime ? await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } }) : null;
  const col = withRuntime ? await tool('collect', { tabId }) : null;
  const events = await ev(tool, t1);
  await h.close();
  return { withRuntime, tabAfterNav: tabNow.url, page, runtimeBefore: pre && { nonce: pre.nonce, inj: pre.injections }, runtimeAfter: post && { ok: post.ok, nonce: post.nonce, inj: post.injections, persistedFlag: post.persisted, pageshows: post.pageshows }, sameRuntimeInstance: pre && post ? pre.nonce === post.nonce : null, refStable: refs2 ? refs2.lines.join() === refs.lines.join() : null, rectsAfter: col?.rects.length, eventsAfterBack: events };
}
out.bfcache = []; for (let i = 0; i < 3; i++) for (const w of [false, true]) out.bfcache.push(await bf(w));
console.log('bfcache runs (withRuntime, restoredFromBfcache, sameRuntimeInstance, refStable, injectionsAfter, onCommittedFired):');
for (const r of out.bfcache) console.log(r.withRuntime, JSON.stringify(r.page.ps), r.sameRuntimeInstance, r.refStable, r.runtimeAfter?.inj, r.eventsAfterBack.some((e) => e.type === 'committed' && (e.q || []).includes('forward_back')));

async function pr(variant) { // variant: 'none' = extension never touches the tab; 'inject' = controlled + onCommitted reinjection
  const h = await launchPlain(); const { tool } = h; await tool('setMode', { mode: variant === 'inject' ? 'onCommitted' : 'none' });
  const t0 = Date.now();
  const { tabId } = await tool('openTab', { url: A + '/pr1.html' }); if (variant === 'inject') await tool('inject', { tabId }); await sleep(3000);
  const evPre = await ev(tool, t0);
  const t1 = Date.now();
  await tool('mainEval', { tabId, src: '() => { const a = document.createElement("a"); a.href = "/pr2.html"; document.body.appendChild(a); a.click(); }' }); await sleep(1500);
  const pg = await tool('mainEval', { tabId, src: '() => ({ log: window.__log, act: performance.getEntriesByType("navigation")[0].activationStart, href: location.href })' });
  const ping = variant === 'inject' ? await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'ping' } }) : null;
  const col = variant === 'inject' ? await tool('collect', { tabId }) : null;
  const r = { variant, prerenderFrameSeen: evPre.filter((e) => /pr2/.test(e.url)).map((e) => `${e.type}:${e.lifecycle}`), reinjectIntoPrerender: evPre.filter((e) => e.type === 'reinject').map((e) => `f${e.f}:${e.ok}`), activated: pg.act > 0, log: pg.log, runtimeAliveAfter: ping && ping.ok, injections: ping && ping.injections, rects: col && col.rects.length, evAtActivation: (await ev(tool, t1)).map((e) => `${e.dt}ms ${e.type} f${e.f} ${e.lifecycle || ''} ${e.q ? e.q.join('+') : ''}`) };
  await h.close(); return r;
}
out.prerender = [await pr('none'), await pr('inject')];
console.log('prerender', JSON.stringify(out.prerender, null, 1));
fs.writeFileSync('out/s3-bf-prerender.json', JSON.stringify(out, null, 1)); srv.close(); process.exit(0);
