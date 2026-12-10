# ADR 0012 spike results: S1, S2, S3, S5

Run 2026-12-06 on branch `t3/adr-0012-agent-isolation-spikes`. Throwaway code and raw results: `spikes/0012/` (`README.md` there explains how to re-run). The ADR itself is not edited; §5 lists what I think must change.

## 0. Verdicts

| Spike | Verdict | One line |
|---|---|---|
| **S1** synthetic input | **Go, adjust** | Typing worked on 29/33 real login/sign-up pages and the other 4 are page-side (2 bot checks, 2 need a first click); clicks work, but popups, dialogs, CSS `:hover`, `Tab` and file/fullscreen cannot be done and mostly cannot be *seen* failing, so `needs_user` detection needs new design (§5.6). |
| **S2** redaction and frames | **Go, adjust** | 0 leaks in 238 pixel-checked captures (DPR 1/2, zoom 50–200 %, 17 scenes) once two things are added the ADR lacks: a render-settle step (without it 4/20 stale-frame leaks) and a different iframe mapping (`runtime.getFrameId` does not exist in Chromium). |
| **S3** injection coverage | **Go, adjust** | 23/23 sensitive fields found across every frame type, closed shadow roots, bfcache restores and prerender; needs fail-closed on unmapped frames, no secure-context-only APIs, and a snapshot that prunes only `display:none`. |
| **S5** permissions | **Go, one correction** | Optional permissions add no install-time warning; at request time only `tabGroups` adds a line ("View and manage your tab groups"). The request needs a user click inside an extension page, not the app. Web Store submission **not done** (cannot be from here). |

Per phase: **Phase 2a go** (with the §5 changes). **Phase 2b** unchanged by these spikes (depends on S4, not run). **Phases 1 and 3** unaffected.

## 1. Environment, harness and honest limits

- macOS arm64, **Chrome for Testing 159.0.8154.6** from the existing Playwright cache (`chromium-1255`). No Chrome/Chromium/Brave/Edge is installed in `/Applications`; nothing was downloaded and I created no Playwright cache. `playwright-core@1.63.0` is installed under `spikes/0012/node_modules` (13 MB, git-ignored, deleted at the end).
- The runtime under test uses only extension APIs: `chrome.scripting.executeScript`, `chrome.tabs.captureVisibleTab`, `chrome.dom.openOrClosedShadowRoot`, `chrome.webNavigation`, synthetic events. Commands are data; `tool(name,args)` in the service worker stands in for the app's sealed `agent` event.
- **Two launch modes, and why.** Playwright's pipe attaches CDP, which (a) sets `navigator.webdriver=true` (checked), (b) disables prerender (`PrerenderingDisabledByDevTools`, checked via CDP `Preload`), (c) ships `--disable-back-forward-cache` and `--disable-popup-blocking` by default. So S2 and the local half of S3 use Playwright (needed for the pixel oracle and for dismissing `alert`), but **S1 on real sites, bfcache and prerender run in a plain Chrome launched with no debugging flags** (`navigator.webdriver=false`) whose service worker long-polls the driver on localhost. That is the closest stand-in for the product's native-messaging channel and keeps sites from treating the run as automation.
- **Not tested:** Edge/Brave/Firefox, Windows/Linux, DPR other than 1 and 2, real accounts (nothing was submitted), the Web Store, S4/S6–S8, the equality filter, `sign_in`.
- **Site etiquette.** No credentials, no submission, no sign-ups. Each site got one initial page view; because the driver hung on some sites and I fixed bugs between passes, most sites were loaded 2–4 times in total (GitHub about 4) over about an hour, plus one navigation where an SSO link navigated. That is more than "a few views" for the busiest sites; I stopped re-running once the data was complete. The `github-signup` slider challenge (screenshot reviewed) is probably a consequence of that repetition.

### API facts the ADR marked "confirm"

| Question | Answer | Source |
|---|---|---|
| `captureVisibleTab` rate limit | `tabs.MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND = 2`. Empirically: after one call, the next 5 immediate calls failed with "This request exceeds the MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND quota". Needs `<all_urls>` or `activeTab`; returns a data URL; keeps working while a native `alert` is open. | Chrome reference (`tabs`), burst test in `results/s2b.json` |
| `runtime.getFrameId` | **Does not exist in Chromium.** `typeof chrome.runtime.getFrameId === 'undefined'` in a content-script world and in the service worker on 159; not in the Chrome extensions reference. (It is a Firefox WebExtensions API.) | probe, `results/s3-static.json` |
| Frame ids otherwise | `webNavigation.getAllFrames` works but **omits `blob:` iframes** (a blob frame was injected by `executeScript` and absent from the list), and its ids change per load. | `s3.mjs` |
| `chrome.dom.openOrClosedShadowRoot` | Works from an `executeScript`-injected isolated-world file, including closed-in-closed roots and a closed root that contains an iframe. | S3 |
| Optional-permission prompts | `chrome.management.getPermissionWarningsByManifest` (no permission needed) returns Chrome's own warning list; `permissions.request` prompts only when the warnings differ from what the user already accepted, and must run inside a user gesture. | Chrome reference (`management`, `permissions`), S5 |

## 2. S1: synthetic input coverage

**Method.** 33 public pages (31 login, 2 sign-up; list in `spikes/0012/s1-sites.mjs`), plain Chrome, one fresh browser profile per site. Per site: open, wait 7 s, inject the runtime into all frames, build a snapshot, then (a) type `keylet.spike.test@example.com` into the first username-like field with strategy A (native value setter plus `keydown/beforeinput/input/keyup` per character) and read back after 900 ms, (b) repeat with strategy B (`focus` + `select` + `document.execCommand('insertText')`), (c) confirm a `type` into a password field is refused by the runtime, (d) click a "show password" toggle, else a menu/popup button, and diff the snapshot, (e) click one SSO button/link ("Continue with Google/Apple…") and watch tabs and URL for 3 s. Nothing was submitted and no password field was typed into.

**Result: 29/33 typed with both strategies; 0/33 runtime failures on a field that was on screen.**

| Check | Result |
|---|---|
| Dummy value present 900 ms after typing, strategy A | 29/33 (React/Rails/custom frameworks alike: GitHub, Facebook, Instagram, X, LinkedIn, Reddit, Notion, Apple's iframe field…) |
| Same, strategy B (`execCommand`) | 29/33 |
| Framework reaction visible (submit button enable state changed) | 2 sites showed a state change (X "Continue" enabled, Coinbase); the rest never disable their button, so "value persisted" is the main evidence |
| `type` into password field refused by the runtime | 17/17 where a password field was on the first screen |
| Show-password / menu click changed the snapshot | 12/12 |
| SSO click that navigated the tab (links, or JS `location` change) | 11 of 18 |
| SSO click that opened a popup | **0 of 18** |
| SSO click with no visible effect | 7 of 18; for 3 of those (Dropbox, WordPress, Booking) a diagnostic hook proved the page called `window.open` and Chrome returned `null` (blocked: no user activation); Coinbase's passkey handler ran (untrusted click seen) with no navigation; X, Reddit, Pinterest could not be diagnosed (their CSP blocks my diagnostic hook) |
| No typeable field on first screen | 4: `github-signup` (slider bot check), `ebay` (redirected to `/splashui/captcha`), `medium` (form behind an email button), `openai` (interstitial with only a "Log in" button) |
| Captcha frame or bot text present (not necessarily blocking) | 13 sites show a captcha/bot-check frame or string (mostly invisible reCAPTCHA/hCaptcha); only the 2 above actually blocked |
| Runtime reached every frame | yes, except Chrome's own `google.com/search/warmup.html` frame on 4 sites (Reddit, Amazon, Dropbox, npm), which cannot be injected |

Full per-site table:

| site | kind | type A (setter+events) | type B (execCommand) | password typing refused | show-pw/menu click | SSO click | bot signal | frames (runtime/total) | note |
|---|---|---|---|---|---|---|---|---|---|
| github | login | ok | ok | yes | – | link/redirect worked | – | 1/1 |  |
| github-signup | signup | no-field | – | (no pw field on first step) | – | – | captcha frame | 3/3 | bot check (slider) before any form |
| google | login | ok | ok | (no pw field on first step) | – | – | – | 3/3 |  |
| microsoft | login | ok | ok | (no pw field on first step) | menu → DOM changed | – | – | 3/3 |  |
| facebook | login | ok | ok | yes | – | – | – | 1/1 |  |
| instagram | login | ok | ok | yes | – | – | – | 1/1 |  |
| x | login | ok | ok | yes | – | no effect | – | 3/3 | login is a modal over the app |
| linkedin | login | ok | ok | yes | menu → DOM changed | – | captcha frame | 6/6 |  |
| reddit | login | ok | ok | yes | show-password → DOM changed | no effect | captcha frame | 5/6 | 1 frame uninjectable (Chrome warmup.html) |
| amazon | login | ok | ok | (no pw field on first step) | – | – | – | 1/2 | 1 frame uninjectable (warmup.html) |
| paypal | login | ok | ok | (no pw field on first step) | – | – | captcha frame | 7/7 |  |
| netflix | login | ok | ok | yes | – | – | captcha | 5/5 |  |
| spotify | login | ok | ok | (no pw field on first step) | – | link/redirect worked | captcha | 4/4 |  |
| discord | login | ok | ok | yes | – | – | – | 2/2 |  |
| dropbox | login | ok | ok | (no pw field on first step) | – | no effect (window.open blocked) | captcha frame | 13/14 | 1 frame uninjectable (warmup.html) |
| slack | login | ok | ok | (no pw field on first step) | – | link/redirect worked | – | 7/7 | 1 closed shadow root found |
| salesforce | login | ok | ok | (no pw field on first step) | – | – | – | 3/3 |  |
| apple | login | ok | ok | yes | – | link/redirect worked | – | 3/3 | field is inside an iframe |
| ebay | login | no-field | – | (no pw field on first step) | menu → DOM changed | – | captcha frame | 4/4 | redirected to /splashui/captcha |
| stackoverflow | login | ok | ok | yes | menu → DOM changed | link/redirect worked | – | 1/1 |  |
| wordpress | login | ok | ok | yes | show-password → DOM changed | no effect (window.open blocked) | – | 3/3 |  |
| medium | login | no-field | – | (no pw field on first step) | – | link/redirect worked | captcha frame | 4/4 | form behind an "email" button (not clicked) |
| pinterest | login | ok | ok | yes | – | no effect | captcha frame | 6/6 |  |
| tumblr | login | ok | ok | yes | – | link/redirect worked | – | 4/4 |  |
| booking | login | ok | ok | yes | menu → DOM changed | no effect (window.open blocked) | – | 6/6 |  |
| zoom | login | ok | ok | (no pw field on first step) | menu → DOM changed | link/redirect worked | captcha | 5/5 |  |
| atlassian | login | ok | ok | (no pw field on first step) | menu → DOM changed | link/redirect worked | captcha frame | 4/4 |  |
| notion | login | ok | ok | yes | menu → DOM changed | – | – | 3/3 |  |
| npm | login | ok | ok | yes | show-password → DOM changed | – | – | 1/2 | 1 frame uninjectable (warmup.html) |
| gitlab | login | ok | ok | yes | show-password → DOM changed | link/redirect worked | – | 4/4 |  |
| yahoo | login | ok | ok | (no pw field on first step) | – | link/redirect worked | captcha frame | 31/31 |  |
| openai | login | no-field | – | (no pw field on first step) | – | – | – | 3/3 | interstitial with a Log in button only |
| coinbase | login | ok | ok | (no pw field on first step) | – | no effect (passkey) | – | 1/1 |  |

**A runtime bug the sites exposed (fixed in the spike).** My first snapshot found no field on X, Notion and LinkedIn although screenshots showed the forms. Cause: pruning a subtree when `checkVisibility({checkVisibilityCSS:true})` is false (a container with `visibility:hidden` and visible children), when `checkVisibility()` is false for `display:contents` (no box, children render), and when `aria-hidden="true"` (set on whole app roots). After pruning only on `display:none`/`content-visibility:hidden`, treating `display:contents` as transparent, and ignoring `aria-hidden`, the same pages typed. The ADR's "hidden nodes are left out (`display:none`, `aria-hidden`, zero-size)" would have shipped that bug (§5.3 change).

**Local probes** (`fixtures/s1-local.html`, `s1-local.mjs`, `s1-alert.mjs`): what synthetic input cannot do, one capability at a time.

| Capability | Result with `isTrusted:false` |
|---|---|
| `window.open` from a synthetic click | returns `null` (blocked); no tab opens |
| `input[type=file].click()` | click event fires; Chrome shows no chooser without user activation (the chooser itself is not observable from the page, so this is inferred, not seen) |
| `requestFullscreen()` | rejected (`TypeError`: needs activation) |
| `navigator.userActivation.isActive/hasBeenActive` after the click | `false/false` |
| CSS `:hover` menu after synthetic `mouseover/pointerenter/mousemove` | stays closed (`:hover` is not matched by synthetic events); only JS hover handlers work |
| `Tab` keydown | handlers see it; **focus does not move** |
| `Enter` keydown on a form field | does **not** submit; the runtime's `requestSubmit()` emulation does (as the ADR planned) |
| `<select>` value + `input`/`change` | works |
| `contenteditable` | needs a `textbox` role (my first snapshot omitted it) and `execCommand('insertText')`; that produces `input` events with **`isTrusted: true`** |
| Native `alert()` opened by a synthetic click | the page main thread blocks, so every runtime call times out (4 s ping timeout) while `tabs.get` and `captureVisibleTab` still answer; detection = timeout with a live tab, return `needs_user` |
| `clipboard.readText()` | never resolved (no prompt answer): keep clipboard out of the tool set, as the ADR does |

**What it means.** The tool set holds up for the actual goal (filling forms, navigating, menus, show-password). The gaps are exactly the ones the ADR guessed (popups, file pickers, fullscreen, bot checks), plus two it did not: CSS-only hover and `Tab`. The larger problem is **observability**: a blocked `window.open` or an ignored click returns success from the runtime and nothing visible changes, so the agent (and Keylet's `needs_user` rule) cannot tell "click did nothing" from "click was blocked". Q2's answer (no `debugger`, hand over) stands, but §5.2/§5.7 need a detection story (below).

## 3. S2: screenshot redaction and frames

**Method.** `screenshot` in the spike runtime: (1) every frame's runtime reports sensitive-field rects, found by BFS from the top frame over each runtime's `<iframe>` list and mapped to top-frame CSS px (iframe offset = border + padding + position; scale from the layout ratio; **any transformed, scaled or CSS-zoomed iframe ancestor → paint the whole iframe box**); (2) `captureVisibleTab`; (3) report again; (4) paint `union(report1, report2)` padded 8 px, opaque, on an `OffscreenCanvas` with `bitmap.width / innerWidth` as the scale; (5) retake up to 2 times if a rect moved by more than the pad, a rect appeared or vanished, a DOM mutation/layout-shift/running animation was seen, or any iframe element has no mapped responding runtime; else `failed`.

**Oracle.** Every sensitive field (password, six OTP boxes, card number and CVC, `-webkit-text-security` text, labelled contenteditable, and a plain text field marked "filled by Keylet") has a solid `#ff00ff` background. A separate headless Chromium decodes the raw capture and the redacted capture and counts marker-coloured pixels; the redacted count must be 0 while the raw count is > 0. A far-away green box measures over-redaction. Positive control: before I wired "filled by Keylet" into the test, the filled username stayed magenta (5 408 px) and the oracle reported it.

**Matrix.** 17 scenes: plain, page-scrolled, scrolled-inside-a-container (field half clipped), CSS rotate+scale, sticky header over the field, `position:fixed`, same-origin iframe, cross-origin iframe, cross-origin iframe in `rotate+scale`, in `scale(.7)`, in CSS `zoom:1.3`, nested cross→same→… iframes, iframe whose own document is scrolled, sandboxed (`allow-scripts`, opaque origin) iframe, `srcdoc` iframe, open shadow root, closed shadow root.

| Run | Combinations | Leaks | Failed (fail-closed) | Notes |
|---|---|---|---|---|
| DPR 1 and 2 × zoom 50/80/100/150/200 % × 17 scenes (pipeline before the settle fix) | 170 | **0** | 0 | median 70 ms per redacted capture |
| DPR 2 and 1 × zoom 80/125 % × 17 scenes (final pipeline) | 68 | **0** | 0 | median 108 ms, p95 168 ms, max 190 ms; 0 retakes |

`bitmap.width / innerWidth` equalled `devicePixelRatio × zoom` in every row, so the ADR's "CSS px × `devicePixelRatio`" is right (use `devicePixelRatio`, which already includes zoom). Cross-origin, nested, sandboxed, `srcdoc` and closed-shadow scenes all redacted correctly; frame mapping succeeded for all of them (§4). Over-redaction showed only in the CSS-`zoom` iframe scene (6 of 10 combinations lost the far decoy, because the whole iframe box plus padding is painted).

**Layout changing between report and capture** (`s2b.mjs`, `s2c.mjs`, DPR 2, animated page):

| Test | Result |
|---|---|
| One-shot change after the first report or after the capture: shift 5 / 12 / 60 px, 70 px DOM insertion, 40 px scroll (10 cases) | `retries:0` → `failed` 10/10 (never an image); `retries:2` → second attempt succeeds, **0 leaks** 10/10 |
| **Stale compositor frame**: scroll 40 px right after the capture, then the retake, 20 runs each | **without a render-settle step: 4/20 leaks (65 049 magenta px visible); with two `requestAnimationFrame`s before each report: 0/20** |
| Same with a 60 px shift | 0/20 either way |
| JS oscillation (translateY toggled every 60 / 90 ms), 30 captures each | rect compare only: 0 leaks (0 and 7 accepted); with mutation/animation/layout-shift signals: 0 leaks (2 and 5 accepted) |
| CSS keyframe animation, 25 captures | compare only: 1 accepted, 0 leaks; with `getAnimations()` signal: 0 accepted, 0 leaks |
| Before the settle fix (earlier run) | 1 leak among 4 accepted at 40 ms oscillation (compare only), 1 leak among 18 accepted at 150 ms (with signals); I attribute both to the same stale-frame cause, not proven separately |

I could not make rect-compare-only leak after the settle fix, but nothing prevents a state that reverts between the two reads (the hazard the ADR's "rect drift" rule misses), so keep the change signals: they cost nothing and fail closed.

**Timing and rate.** Median 127 ms per redacted capture (2200×1466 PNG, 90 KB; JPEG q0.8 42 KB). Back-to-back calls hit the 2/s quota, so a retake sequence of three captures costs about 1.2–1.7 s in practice; the same tool call with no spacing showed a p95 of 1 157 ms.

**What it means.** Redaction by rect works in all tested geometries, including cross-origin iframes. The pipeline is only safe with the two additions in §5.4: settle before reporting, and fail-closed mapping.

## 4. S3: injection coverage

**Method.** `s3.html` holds 23 sensitive fields in: top frame; `about:blank` (written by the parent, with and without `src`); `srcdoc`; sandboxed `srcdoc` (`allow-scripts`, and `sandbox=""`); sandboxed `src` (`allow-scripts`, `allow-same-origin`, and `sandbox=""`); same-origin and cross-origin; `data:`; `blob:`; nested `srcdoc` and cross-origin inside a same-origin frame; open shadow root; closed shadow root; closed-in-closed; an iframe inside a closed shadow root; four frames added late (+0.3, +1.5, +3.0 and +4.5 s, one of them about:blank-with-script-write and one sandboxed); and a frame that navigates after injection (+6 s). Two modes: initial `executeScript({allFrames:true, files})` only, and the same plus `webNavigation.onCommitted` re-injection per frame. The "found" count is by BFS over runtime-reported iframes, not by `getAllFrames`.

| Mode | Sensitive fields found | Missed |
|---|---|---|
| Initial inject at load only | 12 of 23 | navigated frame, 3 late frames, … |
| Initial inject + `onCommitted` re-inject | **23 of 23** | none |
| Initial inject only, then a sweep (`executeScript allFrames` again, idempotent) | 23 of 23 | none |

Observations:
- **Every frame type got the runtime**, including `sandbox=""` (no scripts), opaque-origin sandboxed frames and `srcdoc`. `onCommitted` fired for about:blank, srcdoc, data: and blob: frames; the runtime attached 12–21 ms after the late frames were created (localhost, includes load).
- **Two things broke before I fixed them**, both useful: (1) the `data:` frame ran the script but died because `crypto.randomUUID` is undefined in a non-secure context (it also lacks `crypto.subtle`; plain-`http` pages are the same): the runtime must not depend on secure-context-only APIs, and the equality filter's HMAC must be pure JS or live in the service worker; (2) `webNavigation.getAllFrames` omitted the `blob:` frame although `executeScript` injected into it, so a frame list from `getAllFrames` alone would have missed it.
- **Frame mapping.** With `getFrameId` absent, a postMessage handshake mapped all 20 child frames: the child's runtime registers a random nonce with the background (which learns `sender.frameId`) and posts it to `window.parent`; the parent matches `event.source === iframe.contentWindow` and reports the nonce next to the iframe element. Works for cross-origin, opaque-origin, `srcdoc`, `blob:`, `data:`, nested, and iframes inside closed shadow roots. A frame that cannot be mapped or has no responding runtime is painted over whole (that is what makes `data:`/`blob:`/Chrome-internal frames safe).
- **bfcache** (plain Chrome, 6 of 6 pages restored from bfcache, with and without the runtime): the runtime's `onMessage` listener does not prevent bfcache, the runtime instance survives (same nonce, refs stable), `webNavigation.onCommitted` fires on restore (`forward_back`, lifecycle `active`) and re-injection is a no-op through the guard symbol. One first-launch control run was not restored; I did not chase it.
- **Prerender** (plain Chrome only; Playwright/CDP disables it): Chrome prerendered the target; `onBeforeNavigate/onCommitted` fired with `documentLifecycle:"prerender"` in a separate frame id; `executeScript` into the prerendering frame succeeded; on activation `onCommitted` fired again for frame 0 and the already-injected runtime was still alive (`injections` 1→2, rects found). No gap.
- **Closed shadow roots:** 4/4 locally including nesting; Slack's login page had one closed root, found.
- **Real-site frames:** 4 of 33 login pages carry a Chrome-internal `google.com/search/warmup.html` frame the runtime can never reach.

**Snapshot cost** (spike snapshot: `checkVisibility`, role/name, sensitivity check per input; DOM of 5 element types per row; measured inside the runtime, warm = repeat call):

| DOM nodes | cap 4 000: first / warm | uncapped: first / warm (lines, KB) | rect report (all frames' sensitive fields) | whole-page sensitivity scan |
|---|---|---|---|---|
| 1 007 | 9 ms / 3 ms | 2 ms / 2 ms (601, 21 KB) | 2 ms | 3 ms |
| **10 007** | **227 ms / 17–19 ms** (4 000 lines, 148 KB) | 116 ms / 23 ms (6 001, 225 KB) | 15 ms | 12 ms |
| 50 007 | 998 ms / 18–23 ms | **6 535 ms** / 120–135 ms (30 001, 1 166 KB) | 69–80 ms | 67 ms |

The cold first call is dominated by the style/layout `checkVisibility` forces; warm calls are cheap. The 4 000-node cap keeps a cold 50k-node page at about 1 s; uncapped it would be 6.5 s. Message size under the cap is 148 KB, i.e. 3 chunks of ADR 0006's 64 KiB, per snapshot, so snapshots should be diffs where possible.

## 5. ADR changes I think are required (not applied)

1. **§5.3 / §11 S2, frame mapping.** `runtime.getFrameId` does not exist in Chromium; delete the "if available" branch. Specify the nonce handshake above (child registers nonce with the background and posts it to its parent; parent matches `event.source`). Do not map by URL (blob/data/srcdoc/about:blank are ambiguous or absent from `getAllFrames`).
2. **§5.4 fail closed, widen it.** (a) Every `<iframe>` element in any frame's report must map to a responding runtime, otherwise paint its box; this covers `data:`, `blob:` (missing from `getAllFrames`), Chrome-internal and uninjectable frames. (b) Any transformed, scaled, filtered or CSS-`zoom` ancestor of an iframe → paint the whole iframe (child coordinates cannot be mapped through rotation). (c) A frame whose `requestAnimationFrame` does not fire (hidden/throttled) → not rendering → fail closed.
3. **§5.4 add a settle step.** Before each rect report the runtime waits two animation frames (with a 300 ms timeout = fail closed). Without it `captureVisibleTab` returned a frame older than the DOM and leaked 4/20 times. Add "rect drift or mutation/layout-shift/running-animation signal between the two reads → retake" (the signals cost nothing; compare-only misses states that revert). Keep the 8 px pad.
4. **§5.4 timing.** State the cost: ~110–130 ms per capture, 2/s quota makes a 3-capture retake sequence 1.2–1.7 s; the `failed` result should be documented as a normal outcome on animated pages (CSS animation: 24 of 25 failed).
5. **§5.3 snapshot pruning.** Replace "hidden (`display:none`, `aria-hidden`, zero-size) nodes are left out". Prune only `display:none` and `content-visibility:hidden`; treat `display:contents` as transparent; do **not** prune on `visibility:hidden` containers or `aria-hidden` (both hid real login forms on X, Notion and LinkedIn). `contenteditable` gets role `textbox`. Skip `svg`/`script`/`style`.
6. **§5.7 runtime constraints.** (a) No `crypto.randomUUID`/`crypto.subtle` or other secure-context-only APIs in `agent.js` (not available in `data:` frames or plain-`http` pages); the equality filter's HMAC needs a pure-JS SHA-256 or must run in the service worker. (b) Injection: initial `allFrames` inject when a tab becomes controlled, `onCommitted` re-inject per frame (covers late frames, navigated frames, bfcache restore, prerender and activation, all verified), and a cheap idempotent sweep (10–26 ms for 18 frames) before every tool call and screenshot. (c) Take frame ids from `executeScript` results as well as `getAllFrames`. (d) bfcache: no change needed; the guard symbol makes re-injection a no-op.
7. **§5.2 / §5.6 `needs_user` needs a mechanism, not just a list.** The runtime cannot see a blocked `window.open` or a click that did nothing. Options: a small `world:"MAIN"` shim injected only into controlled tabs that records `window.open` calls and their `null` result (the product already injects a MAIN-world passkey shim); and "native dialog open" = runtime timeout while `tabs.get`/`captureVisibleTab` still answer. Add to the tool doc: `hover` works only for JS handlers (not CSS `:hover`), `press Tab` does not move focus (emulate or omit), `press Enter` needs the `requestSubmit` emulation (already planned), fullscreen/file-input/clipboard are `needs_user`. Note the `type` strategy: `execCommand('insertText')` yields `isTrusted:true` input events and is the right path for rich-text editors.
8. **§5.7 permissions text.** "Expected: no new install-warning line" is right for install time (all three are optional) but at **request time `tabGroups` adds "View and manage your tab groups"**; `webNavigation` and `browsingData` add no line while `<all_urls>` is present (§6). Also, `permissions.request` must run inside a user gesture in an extension page: the app's "turn on agent browsing" switch must open Keylet's popup/options page where the user clicks, it cannot trigger the prompt itself. If the extra tab-group warning is unwanted, use a plain window per agent and drop `tabGroups`.
9. **§10 tests.** Add: the pixel-oracle method (marker-colour fields, count after redaction), a stale-frame test (scroll after capture, then retake), and an unmapped-frame test (`data:`, `blob:`). Add a harness rule: tests for bfcache, prerender, popups and bot-check behaviour must run in a Chrome **without** CDP (Playwright disables prerender and bfcache, sets `navigator.webdriver`, and `--disable-popup-blocking`).
10. **§8 / §5.2 doc.** Chrome-internal frames (`google.com/search/warmup.html`) exist in 4/33 sites; list them in `[frame · not readable]`.

## 6. Re-running

`cd spikes/0012 && npm install`, then (Chrome for Testing path via `CHROME=…` if it is not the Playwright cache one): `node s3.mjs`, `node s3b.mjs`, `node s3c.mjs`, `node s2.mjs`, `node s2b.mjs`, `node s2c.mjs`, `node s5.mjs`, `node s1-local.mjs`, `node s1-alert.mjs` (these start the fixture server on 127.0.0.1:4101), and `node s1.mjs` / `node s1b.mjs` for the real-site pass (hits real sites: keep the etiquette above). Raw results are in `spikes/0012/results/`.
