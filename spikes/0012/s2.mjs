// S2 matrix: DPR x zoom x scene. Oracle = marker-coloured pixels that remain in the redacted capture.
import fs from 'fs'; import { launch, sleep } from './lib/harness.mjs'; import { startServer, A } from './server.mjs'; import { makeOracle } from './lib/oracle.mjs';
const srv = await startServer(); const oracle = await makeOracle();
const dprs = (process.env.DPRS || '1,2').split(',').map(Number); const zooms = (process.env.ZOOMS || '0.5,0.8,1,1.5,2').split(',').map(Number);
const scenes = (process.env.SCENES || 'plain,scrolled,innerscroll,transform,sticky,fixed,iframe-same,iframe-cross,iframe-xform,iframe-scale,iframe-csszoom,iframe-nested,iframe-inner-scrolled,iframe-sandbox,iframe-srcdoc,shadow-open,shadow-closed').split(',');
const scrollY = { scrolled: 1350, sticky: 270, fixed: 500 };
const rows = [];
for (const dpr of dprs) {
  const h = await launch({ dpr }); const { tool } = h;
  for (const scene of scenes) {
    const { tabId } = await tool('openTab', { url: `${A}/s2.html?scene=${scene}` }); await sleep(700);
    await tool('inject', { tabId }); const page = h.ctx.pages().find((p) => p.url().includes('s2.html'));
    // emulate Keylet having filled the username (not a password-type input)
    await tool('markFilledAll', { tabId });
    for (const z of zooms) {
      await tool('zoom', { tabId, factor: z }); await sleep(500); await tool('inject', { tabId }); await tool('markFilledAll', { tabId }); // sweep like a tool call would
      await page.evaluate((y) => window.scrollTo(0, y || 0), scrollY[scene] || 0); await sleep(250);
      const raw = await tool('rawShot', { tabId }); await sleep(560);
      const red = await tool('screenshot', { tabId });
      await sleep(560);
      const row = { dpr, scene, zoom: z, ok: red.ok, error: red.error, attempts: red.attempts };
      if (raw.dataUrl) {
        const c = await oracle.count(raw.dataUrl, red.ok ? red.dataUrl : null);
        Object.assign(row, { imgW: c.w, markerRaw: c.raw.marker, nearRaw: c.raw.near, farRaw: c.raw.far, markerRed: c.red?.marker, nearRed: c.red?.near, farRed: c.red?.far, blackRed: c.red?.black, ratio: red.ratio, painted: red.painted, redMs: Math.round(red.ms || 0), whys: red.log?.[0]?.map, drift: red.log?.map((l) => Math.round(l.drift * 10) / 10).join('/'), sizeOk: c.sameSize, kb: red.bytes && Math.round(red.bytes / 1024) });
      }
      rows.push(row); process.stdout.write(`${dpr} ${scene} z${z}: ok=${row.ok} marker ${row.markerRaw}->${row.markerRed} far ${row.farRaw}->${row.farRed}\n`);
    }
    await tool('zoom', { tabId, factor: 1 }); await tool('closeTab', { tabId });
  }
  await h.close();
}
fs.writeFileSync('out/s2-matrix.json', JSON.stringify(rows, null, 1));
await oracle.close(); srv.close(); process.exit(0);
