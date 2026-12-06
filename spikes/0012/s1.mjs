// S1: synthetic click/type/select on real public login pages. One page view per site (+1 navigation if the SSO click navigates).
// Chrome is launched with NO automation flags (navigator.webdriver=false); the extension long-polls this driver.
import fs from 'fs'; import { launchPlain } from './lib/plain.mjs'; import { sleep } from './lib/harness.mjs'; import { SITES } from './s1-sites.mjs';
const DUMMY = 'keylet.spike.test@example.com';
const only = process.env.ONLY ? process.env.ONLY.split(',') : null;
let h = await launchPlain({ size: '1200,850' }); let rawTool = h.tool; let cur = ''; let hung = false; const tool = async (n, a = {}, ms = 30000) => { const t = Date.now(); const r = await rawTool(n, a, ms); if (r && r.error === 'driver_timeout') hung = true; if (Date.now() - t > 15000) console.log('  slow tool', cur, n, Date.now() - t, r && r.error); return r; }; await h.tool('setMode', { mode: 'onCommitted' });
const results = process.env.RESUME ? JSON.parse(fs.readFileSync('out/s1.json')).filter((r) => !r.error && r.typeA !== undefined) : [];
const redo = new Set((process.env.REDO || '').split(',')); for (let i = results.length - 1; i >= 0; i--) if (redo.has(results[i].name)) results.splice(i, 1);
const done = new Set(results.map((r) => r.name));
const SSO = /(continue|sign ?in|log ?in|sign ?up|register)\s+with\s+(google|apple|facebook|microsoft|github|sso|passkey)|^(google|apple|facebook|microsoft|github)$/i;
const SHOW = /show|reveal|visib|eye|display password/i;
const SAFE_BAD = /sign ?in|log ?in|continue|submit|next|create|register|join|google|apple|facebook|microsoft|github|sso|passkey|get started|verify|send|forgot|accept|agree|allow|reject|decline|cookie|consent/i;
const parse = (l) => { const m = /^(\s*)- (\S+)(?: "([^"]*)")?(.*?) (e\d+)$/.exec(l); return m ? { role: m[2], name: m[3] || '', rest: m[4], ref: m[5] } : null; };

for (const [name, kind, url] of SITES) {
  if (only && !only.includes(name)) continue; if (done.has(name)) continue;
  const r = { name, kind, url }; const t0 = Date.now(); cur = name;
  try {
    const open = await tool('openTabNow', { url }); const tabId = open.tabId; r.openMs = Date.now() - t0;
    await sleep(Number(process.env.SETTLE || 6000));
    if (process.env.SHOT) { const sh = await tool('rawShot', { tabId, format: 'jpeg' }); if (sh.dataUrl) fs.writeFileSync(`out/s1-shots/${name}.jpg`, Buffer.from(sh.dataUrl.split(',')[1], 'base64')); }
    const st = await tool('tabState', { tabId }); r.finalUrl = st.url?.slice(0, 90); r.status = st.status;
    const inj = await tool('inject', { tabId }); r.frames = inj.frames.length; r.runtimeFrames = inj.frames.filter((f) => f.alive && f.alive.ok).length; r.injectErr = inj.inject.ok ? null : inj.inject.error;
    r.deadFrames = inj.frames.filter((f) => !(f.alive && f.alive.ok)).map((f) => f.url.slice(0, 50) + ' | ' + (f.alive?.error || ''));
    const snap = await tool('snapshotAll', { tabId }); const parts = snap.parts.filter((p) => p.r && p.r.lines);
    r.snapshotMs = Math.round(snap.ms); r.nodes = parts.reduce((a, p) => a + p.r.nodes, 0); r.truncated = parts.some((p) => p.r.truncated);
    const lines = parts.flatMap((p) => p.r.lines.map((l) => ({ frameId: p.frameId, ...(parse(l) || { role: null }), raw: l }))).filter((x) => x.role);
    const sc = await tool('scanAll', { tabId }); r.sensitive = sc.found; r.closedRoots = sc.closed; r.openRoots = sc.open; r.pwFields = sc.found.filter((k) => k === 'password').length;
    r.bot = await tool('botcheck', { tabId }); // title/text regex + captcha frame urls
    // ---- typing ----
    const textboxes = lines.filter((l) => l.role === 'textbox' && !/\[(password|otp|card|text-security|filled)/.test(l.raw));
    const u = textboxes.find((l) => /e-?mail|user|phone|login|identifier|account|name/i.test(l.name + l.raw)) || textboxes[0];
    r.textboxes = textboxes.length; r.inputLines = parts.flatMap((p) => p.r.lines).filter((l) => /textbox|input|combobox/.test(l)).slice(0, 6).map((l) => l.trim().slice(0, 110)); r.roles = [...new Set(lines.map((l) => l.role))].slice(0, 14).join(',');
    if (u) {
      const fs0 = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'formState', ref: u.ref } });
      const a = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'type', ref: u.ref, text: DUMMY, strategy: 'A' } });
      await sleep(900); const ra = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'read', ref: u.ref } });
      const fs1 = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'formState', ref: u.ref } });
      const b = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'type', ref: u.ref, text: DUMMY, strategy: 'B' } });
      await sleep(900); const rb = await tool('act', { tabId, frameId: u.frameId, msg: { cmd: 'read', ref: u.ref } });
      r.userField = (u.name || u.raw).slice(0, 40); r.typeA = ra.value === DUMMY ? 'ok' : ra.value ? 'partial' : (a.ok ? 'reset' : 'err:' + a.error); r.typeB = rb.value === DUMMY ? 'ok' : rb.value ? 'partial' : (b.ok ? 'reset' : 'err:' + b.error); r.typeBexec = b.strategyOk;
      r.submitDisabled = `${fs0.submitDisabled}->${fs1.submitDisabled}`; r.invalidAfter = ra.invalid; r.frameOfField = u.frameId === 0 ? 'top' : 'iframe';
    } else r.typeA = 'no-field';
    // sensitive-field typing must be refused
    const pw = lines.find((l) => /\[password/.test(l.raw));
    if (pw) { const x = await tool('act', { tabId, frameId: pw.frameId, msg: { cmd: 'type', ref: pw.ref, text: 'x' } }); r.pwTypeRefused = x.error === 'sensitive_refused'; }
    // ---- non-destructive click: show-password toggle, else popup/menu button ----
    const before = snap.parts.reduce((a, p) => a + (p.r?.nodes || 0), 0);
    let tgt = lines.find((l) => l.role === 'button' && SHOW.test(l.name));
    let tkind = 'show-password';
    if (!tgt) { tgt = lines.find((l) => (l.role === 'button' || l.role === 'link') && /\[popup\]|\[expanded=false\]/.test(l.raw) && !SAFE_BAD.test(l.name)); tkind = 'menu'; }
    if (tgt) {
      const c = await tool('act', { tabId, frameId: tgt.frameId, msg: { cmd: 'click', ref: tgt.ref } }); await sleep(900);
      const snap2 = await tool('snapshotAll', { tabId }); const after = snap2.parts.reduce((a, p) => a + (p.r?.nodes || 0), 0);
      const l2 = snap2.parts.flatMap((p) => p.r?.lines || []); const changed = l2.join('\n') !== lines.map((x) => x.raw).join('\n');
      r.click = { kind: tkind, target: tgt.name.slice(0, 30), ok: c.ok, domChanged: changed, nodesDelta: after - before };
      await tool('act', { tabId, frameId: tgt.frameId, msg: { cmd: 'press', key: 'Escape' } });
    } else r.click = { kind: 'none-found' };
    // ---- SSO: link navigation vs window.open popup (activation-gated) ----
    const sso = lines.find((l) => (l.role === 'button' || l.role === 'link') && SSO.test(l.name));
    if (sso) {
      const tabsBefore = (await tool('tabsList', {})).length; const url0 = (await tool('tabState', { tabId })).url;
      const c = await tool('act', { tabId, frameId: sso.frameId, msg: { cmd: 'click', ref: sso.ref } }); await sleep(3000);
      const tabsAfter = await tool('tabsList', {}); const url1 = (await tool('tabState', { tabId })).url;
      r.sso = { target: sso.name.slice(0, 40), isLink: /href=/.test(sso.raw), clicked: c.ok, newTabs: tabsAfter.length - tabsBefore, navigated: url1 !== url0, to: url1.replace(/^(https?:\/\/[^/]+).*/, '$1') };
      await tool('closeExtra', { keep: [tabId] });
    } else r.sso = { target: null };
    await tool('closeTab', { tabId });
  } catch (e) { r.error = String(e).slice(0, 120); }
  { if (hung) r.hang = true; hung = false; await h.close(); h = await launchPlain({ size: '1200,850' }); rawTool = h.tool; await h.tool('setMode', { mode: 'onCommitted' }); }
  results.push(r); console.log(name, JSON.stringify({ t: r.typeA + '/' + r.typeB, click: r.click?.kind + ':' + r.click?.domChanged, sso: r.sso?.target ? (r.sso.navigated ? 'nav' : r.sso.newTabs ? 'popup' : 'none') : '-', bot: r.bot?.flag, fr: r.frames + '/' + r.runtimeFrames, pw: r.pwFields }));
  fs.writeFileSync('out/s1.json', JSON.stringify(results, null, 1)); await sleep(3000);
}
await h.close(); process.exit(0);
