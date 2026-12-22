// A synthetic click that opens alert() freezes the page's main thread: do runtime calls hang? (Playwright dialog handler dismisses it.)
import { launch, sleep } from './lib/harness.mjs'; import { startServer, A } from './server.mjs';
const srv = await startServer(); const h = await launch({}); const { tool } = h;
const { tabId } = await tool('openTab', { url: A + '/s1-local.html' }); await sleep(500); await tool('inject', { tabId });
const page = h.ctx.pages().find((p) => p.url().includes('s1-local'));
const snap = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'snapshot' } });
const ref = snap.lines.map((l) => /^(\s*)- (\S+)(?: "([^"]*)")?(.*?) (e\d+)$/.exec(l)).filter(Boolean).find((m) => /alert/.test(m[0]))[5];
let dialog = null; page.on('dialog', (d) => { dialog = d; });
const t0 = Date.now(); const clickP = tool('act', { tabId, frameId: 0, msg: { cmd: 'click', ref } });
await sleep(800);
const pingT = Date.now(); const ping = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'ping' }, ms: 4000 });
console.log(JSON.stringify({ dialogSeen: !!dialog, dialogType: dialog && dialog.type(), pingWhileAlertOpen: ping.ok ? 'answered' : ping.error, pingWaitedMs: Date.now() - pingT }));
const tab = await tool('tabState', { tabId }); console.log('tabs.get while alert open:', JSON.stringify(tab).slice(0, 120));
const shot = await tool('rawShot', { tabId }); console.log('captureVisibleTab while alert open:', shot.dataUrl ? 'ok' : JSON.stringify(shot).slice(0, 100));
if (dialog) await dialog.accept(); await sleep(500);
const after = await tool('frameCmd', { tabId, frameId: 0, msg: { cmd: 'ping' }, ms: 4000 }); console.log('after dismiss:', after.ok ? 'answered' : after.error, 'clickReturned', await Promise.race([clickP.then(() => 'yes'), sleep(1500).then(() => 'no')]));
await h.close(); srv.close(); process.exit(0);
