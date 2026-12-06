// S1b: for SSO buttons whose synthetic click did nothing visible, find out why (window.open blocked? handler needs trusted event?).
import fs from 'fs'; import { launchPlain } from './lib/plain.mjs'; import { sleep } from './lib/harness.mjs';
const SITES = { x: 'https://x.com/i/flow/login', reddit: 'https://www.reddit.com/login/', dropbox: 'https://www.dropbox.com/login', wordpress: 'https://wordpress.com/log-in', pinterest: 'https://www.pinterest.com/login/', booking: 'https://account.booking.com/sign-in', coinbase: 'https://login.coinbase.com/signin' };
const SSO = /(continue|sign ?in|log ?in|sign ?up|register)\s+with\s+(google|apple|facebook|microsoft|github|sso|passkey)|^(google|apple|facebook|microsoft|github)$/i;
const out = [];
for (const [name, url] of Object.entries(SITES)) {
  const h = await launchPlain(); const { tool } = h; await tool('setMode', { mode: 'onCommitted' }); const r = { name };
  try {
    const { tabId } = await tool('openTabNow', { url }); await sleep(7000); await tool('inject', { tabId });
    const snap = await tool('snapshotAll', { tabId }); const lines = snap.parts.flatMap((p) => (p.r?.lines || []).map((l) => ({ frameId: p.frameId, m: /^(\s*)- (\S+)(?: "([^"]*)")?(.*?) (e\d+)$/.exec(l), l }))).filter((x) => x.m);
    const t = lines.find((x) => (x.m[2] === 'button' || x.m[2] === 'link') && SSO.test(x.m[3] || ''));
    if (!t) { r.note = 'no sso'; } else {
      r.target = t.m[3]; r.isLink = /href=/.test(t.l); r.inIframe = t.frameId !== 0;
      await tool('mainEval', { tabId, src: '() => { window.__o = []; const o = window.open; window.open = function () { window.__o.push(String(arguments[0]).slice(0, 80)); const w = o.apply(this, arguments); window.__o.push(w ? "opened" : "null"); return w; }; window.__c = []; document.addEventListener("click", (e) => window.__c.push({ trusted: e.isTrusted, t: e.target.tagName }), true); return 1 }' });
      const n0 = (await tool('tabsList')).length;
      const c = await tool('act', { tabId, frameId: t.frameId, msg: { cmd: 'click', ref: t.m[5] } }); await sleep(3000);
      r.clicked = c.ok; r.windowOpen = t.frameId === 0 ? await tool('mainEval', { tabId, src: '() => JSON.stringify(window.__o)' }) : 'n/a (iframe)';
      r.clickEventsSeen = t.frameId === 0 ? await tool('mainEval', { tabId, src: '() => JSON.stringify(window.__c)' }) : 'n/a'; r.newTabs = (await tool('tabsList')).length - n0; r.urlNow = (await tool('tabState', { tabId })).url.slice(0, 70);
    }
  } catch (e) { r.error = String(e); }
  out.push(r); console.log(JSON.stringify(r)); await h.close();
}
fs.writeFileSync('out/s1b.json', JSON.stringify(out, null, 1)); process.exit(0);
