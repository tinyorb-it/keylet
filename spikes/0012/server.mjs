// Fixture server. Same port, different hosts = different origins: A=127.0.0.1, B=localhost.
import http from 'http'; import fs from 'fs'; import path from 'path'; import { fileURLToPath } from 'url';
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
export const PORT = 4101, A = `http://127.0.0.1:${PORT}`, B = `http://localhost:${PORT}`;
export function startServer() {
  const s = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'); let p = path.join(root, path.normalize(u.pathname).replace(/^(\.\.[\/\\])+/, ''));
    if (u.pathname.endsWith('/')) p = path.join(p, 'index.html');
    fs.readFile(p, (e, d) => {
      if (e) { res.writeHead(404); return res.end('nf'); }
      const ct = p.endsWith('.html') ? 'text/html; charset=utf-8' : p.endsWith('.js') ? 'text/javascript' : 'application/octet-stream';
      res.writeHead(200, { 'content-type': ct, 'cache-control': 'max-age=60' }); res.end(d);   // cacheable on purpose: bfcache-eligible
    });
  });
  return new Promise((r) => s.listen(PORT, '127.0.0.1', () => r(s)));
}
if (process.argv[1] === fileURLToPath(import.meta.url)) { await startServer(); console.log('fixtures on', A, B); }
