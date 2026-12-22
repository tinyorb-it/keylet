// SPIKE (ADR 0012): throwaway background for the spike runtime. `tool(name,args)` stands in for the app's
// sealed `agent` events; the driver calls it either via Playwright (local fixtures) or a long-poll (S1).
const controlled = new Set();
const nonceMap = new Map(); // nonce -> {tabId, frameId, documentId}
chrome.runtime.onMessage.addListener((m, sender) => { if (m && m.spike === 'hello' && sender.tab) nonceMap.set(m.nonce, { tabId: sender.tab.id, frameId: sender.frameId, documentId: sender.documentId }); });
const events = [];           // webNavigation log
let reinjectMode = 'onCommitted'; // 'onCommitted' | 'none'
const log = (e) => { events.push({ t: Date.now(), ...e }); if (events.length > 2000) events.shift(); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withTimeout = (p, ms, v = { ok: false, error: 'timeout' }) => Promise.race([p, new Promise((r) => setTimeout(() => r(v), ms))]);

async function injectFrames(tabId, frameIds) {
  const target = frameIds ? { tabId, frameIds } : { tabId, allFrames: true };
  const t0 = performance.now();
  try {
    const res = await chrome.scripting.executeScript({ target, files: ['agent.js'] });
    return { ok: true, frames: res.map((r) => r.frameId), ms: performance.now() - t0 };
  } catch (e) { return { ok: false, error: String(e.message || e), ms: performance.now() - t0 }; }
}

chrome.webNavigation.onCommitted.addListener(async (d) => {
  log({ type: 'committed', tabId: d.tabId, frameId: d.frameId, parentFrameId: d.parentFrameId, url: d.url.slice(0, 80), lifecycle: d.documentLifecycle, transition: d.transitionType, qualifiers: d.transitionQualifiers });
  if (reinjectMode === 'onCommitted' && controlled.has(d.tabId)) {
    const r = await injectFrames(d.tabId, [d.frameId]);
    log({ type: 'reinject', tabId: d.tabId, frameId: d.frameId, ok: r.ok, error: r.error, ms: r.ms });
  }
});
chrome.webNavigation.onDOMContentLoaded.addListener((d) => log({ type: 'dcl', tabId: d.tabId, frameId: d.frameId, url: d.url.slice(0, 60), lifecycle: d.documentLifecycle }));
chrome.webNavigation.onHistoryStateUpdated?.addListener((d) => log({ type: 'history', tabId: d.tabId, frameId: d.frameId }));
chrome.webNavigation.onBeforeNavigate.addListener((d) => log({ type: 'before', tabId: d.tabId, frameId: d.frameId, url: d.url.slice(0, 60), lifecycle: d.documentLifecycle }));

let settleOn = true;
const stats = { msg: 0, script: 0, fallback: 0 };
const viaScript = async (tabId, frameId, msg) => {
  try {
    const [r] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [frameId] }, func: (m) => { const R = globalThis[Symbol.for('keylet.spike.agent')]; return R ? R.handle(m) : { ok: false, error: 'no_runtime' }; }, args: [msg] });
    return r ? r.result : { ok: false, error: 'no_result' };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
};
const send = async (tabId, frameId, msg, ms = 4000) => {
  const m = { spike: 'agent', ...msg };
  const r = await withTimeout(new Promise((res) => chrome.tabs.sendMessage(tabId, m, { frameId }, (x) => res(chrome.runtime.lastError ? { ok: false, error: chrome.runtime.lastError.message } : x))), ms);
  stats.msg++;
  if (r && r.ok === false && /Receiving end does not exist|Could not establish/.test(r.error || '')) { stats.fallback++; const r2 = await withTimeout(viaScript(tabId, frameId, m), ms); if (r2 && r2.ok !== false) { r2.viaScript = true; return r2; } return { ...r, scriptError: r2 && r2.error }; }
  return r;
};

async function allFrames(tabId) { return (await chrome.webNavigation.getAllFrames({ tabId })) || []; }

async function waitComplete(tabId, ms = 25000) {
  const t = await chrome.tabs.get(tabId);
  if (t.status === 'complete') return true;
  return withTimeout(new Promise((res) => {
    const h = (id, ch) => { if (id === tabId && ch.status === 'complete') { chrome.tabs.onUpdated.removeListener(h); res(true); } };
    chrome.tabs.onUpdated.addListener(h);
  }), ms, false);
}

// ---------- stitched report: BFS from the top frame over the iframes each runtime reports (nonce -> frameId) ----------
// Every <iframe> element must map to a responding runtime, otherwise its whole box is painted over (fail closed).
async function collect(tabId, round = 0) {
  const fidOf = (i) => { const m = i.nonce && nonceMap.get(i.nonce); return m && m.tabId === tabId ? m.frameId : null; };
  const out = { rects: [], failClosed: [], frames: 0, mapping: { mapped: 0, unmapped: 0, noRuntime: 0 }, rounds: round };
  const topRep = await send(tabId, 0, { cmd: 'report', noSettle: !settleOn }, 3000);
  if (!topRep || !topRep.rects) { out.failClosed.push({ all: true, why: 'top-no-runtime' }); out.top = null; out.signals = { mut: 0, ls: 0, anims: 0 }; return out; }
  out.top = { dpr: topRep.dpr, vw: topRep.vw, vh: topRep.vh, sx: topRep.sx, sy: topRep.sy };
  const sig = { mut: 0, ls: 0, anims: 0 };
  let level = [{ frameId: 0, rep: topRep, t: { ox: 0, oy: 0, s: 1, whole: null } }];
  while (level.length) {
    const next = [];
    for (const { frameId, rep, t } of level) {
      out.frames++; sig.mut += rep.mut; sig.ls += rep.ls; sig.anims += rep.anims;
      if (t.whole) { if (rep.rects.length || rep.iframes.length) out.failClosed.push({ frameId, ...t.whole, why: 'transformed-iframe' }); continue; }
      for (const r of rep.rects) out.rects.push({ key: frameId + ':' + r.id, kind: r.kind, x: t.ox + r.x * t.s, y: t.oy + r.y * t.s, w: r.w * t.s, h: r.h * t.s });
      next.push(...rep.iframes.map((i) => ({ i, t, frameId })));
    }
    level = [];
    await Promise.all(next.map(async ({ i, t, frameId: pf }) => {
      const box = { x: t.ox + i.x * t.s, y: t.oy + i.y * t.s, w: i.w * t.s, h: i.h * t.s };
      const fid = fidOf(i);
      if (fid == null) { out.mapping.unmapped++; out.failClosed.push({ ...box, why: 'iframe-unmapped', parent: pf }); return; }
      const rep = await send(tabId, fid, { cmd: 'report', noSettle: !settleOn }, 3000);
      if (!rep || !rep.rects) { out.mapping.noRuntime++; out.failClosed.push({ ...box, why: 'iframe-no-runtime', frameId: fid }); return; }
      out.mapping.mapped++;
      let ct;
      if (i.transformed) ct = { whole: box, ox: 0, oy: 0, s: 1 };
      else { const s = (i.ow ? i.w / i.ow : 1); ct = { whole: null, s: s * t.s, ox: t.ox + (i.x + i.cx * s) * t.s, oy: t.oy + (i.y + i.cy * s) * t.s }; }
      level.push({ frameId: fid, rep, t: ct });
    }));
  }
  out.signals = sig;
  if (round < 2 && out.mapping.unmapped) { await sleep(120); return collect(tabId, round + 1); } // handshake may still be in flight
  return out;
}

const pageCall = (tabId, name) => chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN', func: (n) => { try { return window[n] && window[n](); } catch (e) { return String(e); } }, args: [name] });
const lastCapture = [];
async function capture(windowId, format) {
  for (let i = 0; i < 6; i++) {
    try { const t0 = performance.now(); const u = await chrome.tabs.captureVisibleTab(windowId, { format }); lastCapture.push(Date.now()); return { url: u, ms: performance.now() - t0 }; }
    catch (e) { if (/MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND|quota/i.test(String(e.message))) { await sleep(520); continue; } throw e; }
  }
  throw new Error('capture quota never cleared');
}
function unionRects(a, b) { return [...a, ...b]; }
async function paint(dataUrl, comp1, comp2, pad, format) {
  const blob = await (await fetch(dataUrl)).blob();
  const bmp = await createImageBitmap(blob);
  const cv = new OffscreenCanvas(bmp.width, bmp.height); const g = cv.getContext('2d'); g.drawImage(bmp, 0, 0);
  const ratio = bmp.width / comp1.top.vw; // physical px per top-frame CSS px
  g.fillStyle = '#000';
  let painted = 0; let all = false;
  for (const c of [comp1, comp2]) {
    for (const r of c.failClosed) { if (r.all) { all = true; continue; } g.fillRect((r.x - pad) * ratio, (r.y - pad) * ratio, (r.w + 2 * pad) * ratio, (r.h + 2 * pad) * ratio); painted++; }
    for (const r of c.rects) { g.fillRect((r.x - pad) * ratio, (r.y - pad) * ratio, (r.w + 2 * pad) * ratio, (r.h + 2 * pad) * ratio); painted++; }
  }
  if (all) g.fillRect(0, 0, bmp.width, bmp.height);
  const out = await cv.convertToBlob(format === 'jpeg' ? { type: 'image/jpeg', quality: 0.8 } : { type: 'image/png' });
  const buf = new Uint8Array(await out.arrayBuffer()); let s = ''; for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  return { dataUrl: `data:${out.type};base64,${btoa(s)}`, w: bmp.width, h: bmp.height, ratio, bytes: buf.length, painted, all };
}
function drift(c1, c2, pad) {
  const m2 = new Map(c2.rects.map((r) => [r.key, r])); let max = 0, missing = 0;
  for (const r of c1.rects) { const q = m2.get(r.key); if (!q) { missing++; continue; } max = Math.max(max, Math.abs(q.x - r.x), Math.abs(q.y - r.y), Math.abs(q.x + q.w - r.x - r.w), Math.abs(q.y + q.h - r.y - r.h)); }
  const added = c2.rects.length - (c1.rects.length - missing);
  return { max, missing, added, over: max > pad || missing > 0 || added > 0 };
}

const handlers = {
  async mainEval({ tabId, src, frameId }) { const r = await chrome.scripting.executeScript({ target: frameId == null ? { tabId } : { tabId, frameIds: [frameId] }, world: 'MAIN', func: (s) => { try { return (0, eval)(s)(); } catch (e) { return 'ERR ' + e.message; } }, args: [src] }); return r[0] && r[0].result; },
  async markFilledAll({ tabId, sel = 'filled' }) {
    const ids = new Set([0]); for (const m of nonceMap.values()) if (m.tabId === tabId) ids.add(m.frameId); let n = 0;
    await Promise.all([...ids].map(async (f) => { const r = await send(tabId, f, { cmd: 'markFilledSel', sel }, 2000); if (r && r.n) n += r.n; })); return { n };
  },
  async scanAll({ tabId }) {
    const ids = new Set([0]); for (const m of nonceMap.values()) if (m.tabId === tabId) ids.add(m.frameId); const found = []; let closed = 0, open = 0, frames = 0;
    await Promise.all([...ids].map(async (f) => { const r = await send(tabId, f, { cmd: 'scan' }, 3000); if (r && r.found) { frames++; for (const x of r.found) found.push(x.kind); closed += r.stats.closed || 0; open += r.stats.open || 0; } }));
    return { found, closed, open, frames };
  },
  async botcheck({ tabId }) {
    const top = await send(tabId, 0, { cmd: 'botcheck' }, 3000); const fr = await allFrames(tabId);
    const cap = [...new Set(fr.filter((f) => /recaptcha|hcaptcha|turnstile|challenges\.cloudflare|arkoselabs|funcaptcha|datadome|perimeterx|geetest|captcha/i.test(f.url)).map((f) => f.url.replace(/^(https?:\/\/[^/]+).*/, '$1')))];
    return { flag: (top && top.hit) || (cap.length ? 'captcha-frame' : null), hit: top && top.hit, title: top && top.title, captchaFrames: cap };
  },
  async tabsList() { return (await chrome.tabs.query({})).map((t) => ({ id: t.id, url: (t.url || t.pendingUrl || '').slice(0, 80), opener: t.openerTabId })); },
  async closeExtra({ keep }) { const ts = await chrome.tabs.query({}); for (const t of ts) if (!keep.includes(t.id)) { try { await chrome.tabs.remove(t.id); } catch {} } return { ok: true }; },
  async setSettle({ on }) { settleOn = !!on; return { settleOn }; },
  async stats({ reset = false }) { const r = { ...stats }; if (reset) { stats.msg = 0; stats.script = 0; stats.fallback = 0; } return r; },
  async openTab({ url, active = true, windowId }) {
    const t = await chrome.tabs.create({ url, active, windowId }); await waitComplete(t.id); return { tabId: t.id, windowId: t.windowId };
  },
  async openTabNow({ url, active = true }) { const t = await chrome.tabs.create({ url, active }); return { tabId: t.id, windowId: t.windowId }; },
  async closeTab({ tabId }) { controlled.delete(tabId); try { await chrome.tabs.remove(tabId); } catch {} return { ok: true }; },
  async navigate({ tabId, url }) { await chrome.tabs.update(tabId, { url }); await sleep(50); await waitComplete(tabId); return { ok: true }; },
  async back({ tabId }) { await chrome.tabs.goBack(tabId); await sleep(100); await waitComplete(tabId); return { ok: true }; },
  async control({ tabId }) { controlled.add(tabId); return { ok: true }; },
  async setMode({ mode }) { reinjectMode = mode; return { ok: true, mode }; },
  async inject({ tabId }) {
    controlled.add(tabId);
    const r = await injectFrames(tabId);
    const frames = await allFrames(tabId);
    const alive = {};
    await Promise.all(frames.map(async (f) => { const p = await send(tabId, f.frameId, { cmd: 'ping' }, 2500); alive[f.frameId] = p && p.ok ? p : { ok: false, error: p && p.error }; }));
    return { inject: r, frames: frames.map((f) => ({ frameId: f.frameId, parent: f.parentFrameId, url: f.url.slice(0, 70), lifecycle: f.documentLifecycle, type: f.frameType, alive: alive[f.frameId] })), stats: { ...stats } };
  },
  async frames({ tabId }) {
    const frames = await allFrames(tabId); const out = [];
    await Promise.all(frames.map(async (f) => { const p = await send(tabId, f.frameId, { cmd: 'ping' }, 2500); out.push({ frameId: f.frameId, parent: f.parentFrameId, url: f.url.slice(0, 70), lifecycle: f.documentLifecycle, alive: p && p.ok ? p : null, error: p && !p.ok ? p.error : null }); }));
    return out.sort((a, b) => a.frameId - b.frameId);
  },
  async injectEach({ tabId }) {
    controlled.add(tabId); const frames = await allFrames(tabId); const out = [];
    for (const f of frames) { const r = await injectFrames(tabId, [f.frameId]); out.push({ frameId: f.frameId, url: f.url.slice(0, 60), ok: r.ok, error: r.error }); }
    return out;
  },
  async frameCmd({ tabId, frameId, msg, ms }) { return send(tabId, frameId, msg, ms); },
  async snapshotAll({ tabId, cap = 4000, cmd = 'snapshot' }) {
    const frames = await allFrames(tabId); const t0 = performance.now(); const parts = [];
    await Promise.all(frames.map(async (f) => { const r = await send(tabId, f.frameId, { cmd, cap }, 8000); parts.push({ frameId: f.frameId, parent: f.parentFrameId, r }); }));
    return { ms: performance.now() - t0, parts: parts.sort((a, b) => a.frameId - b.frameId) };
  },
  async act({ tabId, frameId = 0, msg }) { return send(tabId, frameId, msg); },
  async collect({ tabId }) { return collect(tabId); },
  async rawShot({ tabId, format = 'png' }) { const t = await chrome.tabs.get(tabId); const c = await capture(t.windowId, format); return { dataUrl: c.url, ms: c.ms }; },
  async zoom({ tabId, factor }) { await chrome.tabs.setZoom(tabId, factor); await sleep(250); return { zoom: await chrome.tabs.getZoom(tabId) }; },
  async screenshot({ tabId, pad = 8, retries = 2, format = 'png', hookAfterReport, hookAfterCapture, useSignals = true }) {
    const t = await chrome.tabs.get(tabId); const t0 = performance.now(); const log = [];
    for (let attempt = 0; attempt <= retries; attempt++) {
      const c1 = await collect(tabId);
      if (!c1.top) return { ok: false, error: 'top_no_runtime', log };
      if (hookAfterReport && attempt === 0) await pageCall(tabId, hookAfterReport);
      const cap = await capture(t.windowId, format);
      if (hookAfterCapture && attempt === 0) await pageCall(tabId, hookAfterCapture);
      const c2 = await collect(tabId);
      const d = drift(c1, c2, pad);
      const sig = c1.signals.mut !== c2.signals.mut || c1.signals.ls !== c2.signals.ls || c1.signals.anims > 0 || c2.signals.anims > 0;
      const unstable = d.over || (useSignals && sig);
      log.push({ attempt, drift: d.max, missing: d.missing, added: d.added, sig, unstable, rects: c1.rects.length, fail: c1.failClosed.length, map: c1.mapping });
      if (!unstable) { const p = await paint(cap.url, c1, c2, pad, format); return { ok: true, ...p, attempts: attempt + 1, log, ms: performance.now() - t0 }; }
    }
    return { ok: false, error: 'layout_unstable', attempts: retries + 1, log, ms: performance.now() - t0 };
  },
  async captureBurst({ tabId, n = 5 }) {
    const t = await chrome.tabs.get(tabId); const res = [];
    for (let i = 0; i < n; i++) { const t0 = performance.now(); try { await chrome.tabs.captureVisibleTab(t.windowId, { format: 'jpeg', quality: 40 }); res.push({ i, ok: true, ms: Math.round(performance.now() - t0) }); } catch (e) { res.push({ i, ok: false, error: String(e.message), ms: Math.round(performance.now() - t0) }); } }
    return res;
  },
  async events({ clear = false, since = 0 }) { const r = events.filter((e) => e.t >= since); if (clear) events.length = 0; return r; },
  async tabState({ tabId }) { const t = await chrome.tabs.get(tabId); return { status: t.status, url: t.url, active: t.active, windowId: t.windowId, discarded: t.discarded }; },
  async warnings({ manifest }) { return chrome.management.getPermissionWarningsByManifest(manifest); },
};
globalThis.tool = async (name, args = {}) => { try { return await handlers[name](args); } catch (e) { return { ok: false, error: String(e && e.message || e), stack: String(e && e.stack || '').split('\n').slice(0, 3).join(' | ') }; } };
globalThis.handlers = handlers;
chrome.tabs.onRemoved.addListener((id) => controlled.delete(id));

// ---------- command channel for runs WITHOUT any debugging flags (S1, prerender, bfcache): long-poll the driver ----------
// Stands in for the sealed `agent` events from the app. Harmless when no driver listens.
const DRIVER = 'http://127.0.0.1:4199';
setInterval(() => { chrome.runtime.getPlatformInfo(); }, 15000); // keep the MV3 service worker alive during long driver runs
const BOOT = Math.random().toString(36).slice(2);
(async function pollLoop() {
  for (;;) {
    try {
      const r = await fetch(DRIVER + '/poll?b=' + BOOT, { cache: 'no-store' });
      if (r.status === 200) {
        const cmd = await r.json();
        const out = await globalThis.tool(cmd.name, cmd.args || {});
        await fetch(DRIVER + '/result', { method: 'POST', body: JSON.stringify({ id: cmd.id, out }) });
      }
    } catch { await sleep(1500); }
  }
})();
