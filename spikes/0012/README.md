# ADR 0012 spikes (throwaway)

Experiments for S1, S2, S3, S5 of `docs/adr/0012-agent-isolation.md`. **Not product code**; results and conclusions are in `docs/adr/0012-spike-results.md`.

- `ext/`: unpacked MV3 test extension. `agent.js` is the runtime (injected with `chrome.scripting.executeScript`), `background.js` exposes `tool(name, args)` (stands in for the app's `agent` events) and a localhost long-poll channel.
- `server.mjs`, `fixtures/`: local pages (127.0.0.1 and localhost on one port = two origins).
- `lib/harness.mjs` (Playwright persistent context, used for S2, S3, S5), `lib/plain.mjs` (Chrome with no automation flags, driven by long-poll; used for S1, bfcache, prerender), `lib/oracle.mjs` (pixel oracle).
- `s1*.mjs` real-site and local synthetic-input probes (the real-site scripts load third-party login pages; read-only, nothing submitted), `s2*.mjs` redaction, `s3*.mjs` injection coverage, `s5.mjs` permission warnings.
- `results/*.json` raw output. `out/` and `node_modules/` are git-ignored.

Needs Chrome for Testing 159 (set `CHROME=/path/to/binary`; default is the Playwright cache `chromium-1255`) and `npm install` (installs `playwright-core` only; no browser download).
