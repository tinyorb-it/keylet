// S1 (local): what synthetic input cannot do, measured one capability at a time. Chrome with no automation flags.
import fs from 'fs'; import { launchPlain } from './lib/plain.mjs'; import { sleep } from './lib/harness.mjs'; import { startServer, A } from './server.mjs';
const srv = await startServer(); const h = await launchPlain(); const { tool } = h; await tool('setMode', { mode: 'onCommitted' });
const { tabId } = await tool('openTab', { url: A + '/s1-local.html' }); await sleep(600); await tool('inject', { tabId });
const snap = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } });
const ref = (re) => (snap.lines.map((l) => /^(\s*)- (\S+)(?: "([^"]*)")?(.*?) (e\d+)$/.exec(l)).filter(Boolean).find((m) => re.test(m[0])) || [])[5];
const act = (msg) => tool('act', { tabId, frameId: 0, msg }); const res = () => tool('mainEval', { tabId, src: '() => JSON.parse(JSON.stringify(window.__res))' });
const out = {};
const byId = async (id) => { const r = await tool('mainEval', { tabId, src: `() => { const e = document.getElementById('${id}'); return e ? 1 : 0 }` }); return r; };
// refs by role/name from snapshot
const r = { popup: ref(/open popup/), file: ref(/file picker/), fs: ref(/fullscreen/), clip: ref(/clipboard/), user: ref(/textbox.*e\d+$/), sel: ref(/combobox/) };
out.refs = r;
await act({ cmd: 'click', ref: r.popup }); await sleep(600); out.tabsAfterPopup = (await tool('tabsList')).length;
await act({ cmd: 'click', ref: r.file }); await sleep(400);
await act({ cmd: 'click', ref: r.fs }); await sleep(400);
await act({ cmd: 'click', ref: r.clip }); await sleep(600);
await act({ cmd: 'select', ref: r.sel, value: 'b' });
// Tab key: does focus move?
const tabsrc = await tool('mainEval', { tabId, src: '() => { document.getElementById("tabsrc").focus(); return 1 }' });
await act({ cmd: 'press', key: 'Tab' }); await sleep(100);
out.afterTabFocusId = await tool('mainEval', { tabId, src: '() => document.activeElement.id' });
// Enter in a form field: implicit submission?
await tool('mainEval', { tabId, src: '() => { document.getElementById("user").focus(); return 1 }' });
const u = (await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } })).lines.map((l) => /e\d+$/.exec(l)?.[0]).filter(Boolean);
// type + Enter on the user field using the runtime (type then press Enter => requestSubmit emulation in runtime)
await act({ cmd: 'type', ref: r.user, text: 'dummy', strategy: 'A' }); await act({ cmd: 'press', ref: r.user, key: 'Enter', noEmulate: true });
const res1 = await res(); out.submitAfterRuntimeEnter = res1.submitted || 0;
// plain untrusted Enter keydown without the runtime's requestSubmit emulation
out.submitAfterBareUntrustedEnter = await tool('mainEval', { tabId, src: '() => { const i = document.getElementById("user"); i.focus(); i.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true })); i.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", bubbles: true })); return window.__res.submitted || 0 }' });
// CSS :hover menu via synthetic hover
const hv = await tool('mainEval', { tabId, src: '() => { const h = document.getElementById("hoverhost"); for (const t of ["pointerover","mouseover","pointerenter","mouseenter","pointermove","mousemove"]) h.dispatchEvent(new MouseEvent(t, { bubbles: true, clientX: 20, clientY: 20 })); return getComputedStyle(document.getElementById("hovermenu")).display }' });
out.cssHoverMenuDisplayAfterSyntheticHover = hv;
// contenteditable via both strategies
const ed = (await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } }));
const edLine = ed.lines.map((l) => /^(\s*)- (\S+)(?: "([^"]*)")?(.*?) (e\d+)$/.exec(l)).filter(Boolean).filter((m) => m[2] === 'textbox').map((m) => m[5]);
out.textboxRefs = edLine; const edRef = edLine[edLine.length - 1]; // the contenteditable is last
out.editorType = await act({ cmd: 'type', ref: edRef, text: 'hello editor', strategy: 'B' });
await sleep(200);
const final = await res(); out.res = final;
// beforeunload / trusted checks
fs.writeFileSync('out/s1-local.json', JSON.stringify(out, null, 1)); console.log(JSON.stringify(out, null, 1));
await h.close(); srv.close(); process.exit(0);
