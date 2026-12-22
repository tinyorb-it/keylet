// Launch Chrome for Testing WITHOUT automation flags (no --remote-debugging-*, no --enable-automation) and drive the spike
// extension over a localhost long-poll. Used where Playwright's CDP attachment would change the result
// (navigator.webdriver=true, PrerenderingDisabledByDevTools).
import http from 'http'; import { spawn } from 'child_process'; import fs from 'fs'; import os from 'os';
import { CHROME, EXT, sleep } from './harness.mjs';
export async function launchPlain({ size = '1100,820', url = 'about:blank', extraArgs = [] } = {}) {
  const queue = []; const waiters = []; const pending = new Map(); let seq = 1;
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith('/poll')) {
      const boot = new URL(req.url, 'http://x').searchParams.get('b');
      for (let i = waiters.length - 1; i >= 0; i--) if (waiters[i].boot !== boot) { waiters[i].drop(); waiters.splice(i, 1); } // an older service-worker instance is gone
      const give = () => { const c = queue.shift(); res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(c)); };
      if (queue.length) return give();
      const t = setTimeout(() => { const i = waiters.indexOf(w); if (i >= 0) waiters.splice(i, 1); res.writeHead(204); res.end(); }, 8000);
      const w = () => { clearTimeout(t); if (res.destroyed || res.socket?.destroyed) return false; give(); return true; }; w.boot = boot; w.drop = () => { clearTimeout(t); try { res.writeHead(204); res.end(); } catch {} }; waiters.push(w); req.on('close', () => { clearTimeout(t); const i = waiters.indexOf(w); if (i >= 0) waiters.splice(i, 1); });
    } else if (req.url === '/result') {
      let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => { const m = JSON.parse(b); const p = pending.get(m.id); if (p) { pending.delete(m.id); p(m.out); } res.writeHead(200); res.end('ok'); });
    } else { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => srv.listen(4199, '127.0.0.1', r));
  const dir = fs.mkdtempSync(os.tmpdir() + '/s0012p-');
  const proc = spawn(CHROME, [`--user-data-dir=${dir}`, `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, `--window-size=${size}`, '--window-position=40,40', '--no-first-run', '--no-default-browser-check', ...extraArgs, url], { stdio: 'ignore' });
  const tool = (name, args = {}, ms = 120000) => new Promise((resolve) => {
    const id = seq++; const t = setTimeout(() => { pending.delete(id); resolve({ ok: false, error: 'driver_timeout' }); }, ms);
    pending.set(id, (o) => { clearTimeout(t); resolve(o); }); const c = { id, name, args };
    queue.push(c); while (waiters.length && queue.length) { const w = waiters.shift(); if (w()) break; }
  });
  // wait for the SW to connect
  for (let i = 0; i < 40; i++) { const r = await tool('events', {}, 3000); if (r && !r.error) break; await sleep(500); }
  const close = async () => { proc.kill('SIGTERM'); await sleep(500); srv.close(); try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} };
  return { tool, close, proc, dir };
}
