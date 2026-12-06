# ADR 0012 — Agent isolation: the agent drives the browser through Keylet (follows ADR 0009)

Status: **Accepted** (owner 2026-12-06; spikes S1–S3, S5 gate the build). Was **Proposed**, revised 2026-12-06 after the owner's decisions (§3). Design only, no code. Needs the spikes (§11), the owner's answers (§12) and a security review before any phase is built. Opus decision.

## 1. Goal and the bar
- **Owner's goal (ADR 0009 §7):** "the AI never sees any data, all handled by Keylet."
- **Meaning here:** no **vault secret** reaches anything the agent can read. Vault secrets: password, TOTP seed **and the current code**, passkey private key, card number/CVC, hidden custom fields, and the username unless the grant allows usernames (ADR 0009 §2). Outside the goal: what the site shows after sign-in (reading it is the agent's job) and what the agent *does* with a session it was allowed (authority: ADR 0009 grants and audit log).
- **Why v1 can't reach it (ADR 0009 review B1):** `content/fill.ts` `setValue` writes the secret into a DOM the agent can script (Playwright `evaluate`, an agent extension), into a network stack it can read (CDP `Network`), and an agent with a shell can read the pairing key and call the ADR 0006 `fill` op itself.
- **Design rule:** the agent touches the browser **only through tools Keylet owns**. Keylet decides what each tool returns, fills secrets itself, and offers no tool that runs script or reads storage or network. Where the agent has another way in (CDP, another extension, a shell), Keylet detects what it can (strict mode) and the OS must fence the rest (sandbox).

## 2. Threat model
**Attacker:** the agent, assumed prompt-injected; it wants a vault secret in its context or sent somewhere. **Trusted:** the user (present, honest), the Keylet app, the OS, the browser binary, and the site's own server and page script **for that site's own secret**.

| Class | Examples | What it can do |
|---|---|---|
| **A1 Keylet tools only** | Claude Desktop / Claude Code with only Keylet's MCP tools, browser tools included | Calls tools, reads their results. The target of the Phase 2 guarantee. |
| **A2 extension agent** | Claude in Chrome, a browser's built-in agent, in the same profile | `scripting` in any frame (main world too), reads `input.value`, wraps `fetch`, `chrome.debugger` on tabs, screenshots. Cannot read Keylet's isolated world or service worker. |
| **A3 raw CDP** | Playwright, Puppeteer, Chrome DevTools MCP | All of A2, plus `Runtime.evaluate` in **any target including Keylet's service worker**, so it can send `fill` for any origin over Keylet's paired session without a grant ("the extension can be driven via CDP"). Reaches the browser via `--remote-debugging-pipe/port` with a non-default `--user-data-dir` (Chrome 136+ [1]) or, from Chrome 144, the real profile through auto-connect after a Chrome dialog [2]. |
| **A4 computer use** | screen-and-input agents | Screen pixels and OS input; sees what the user sees (masked fields show dots). |
| **A5 shell, same account** | Claude Code, Cursor, Codex | Reads every user file (profiles, pairing key, cookies, MCP configs), launches a browser with any flags or `SSLKEYLOGFILE`; on Windows can inject into same-user processes. |

An agent often holds several classes (Claude Code + Playwright MCP = A3 + A5). A run gets the guarantee of the **weakest class it holds**.

## 3. Owner decisions (2026-12-06)
1. **Make the Keylet extension agentic.** The agent connects to Keylet (MCP, ADR 0009 bridge) and drives the browser through Keylet's extension tools, as agentic browsers do. This replaces the CDP-driven "Keylet Browser". A Keylet-owned profile in the installed browser stays as an **option** for isolation from the user's tabs (§5.8).
2. **No TLS interception.** The placeholder-proxy phase is dropped.
3. **Installed browser** (Chrome/Edge/Brave), no bundled Chromium.
4. Earlier questions answered: strict mode **without** the `debugger` permission; **warn, then refuse** unsandboxed shell agents; **clear the site's cookies and storage from the agent profile when a grant ends**. Profile per agent vs shared: recommendation in §5.8, still open as Q1.

## 4. Options (kept for the record)
| # | Option | Verdict |
|---|---|---|
| O1a | Fill at the last moment, submit at once, clear after | Hygiene inside `sign_in` (§5.5). Not a boundary. |
| O1b | declarativeNetRequest body rewrite | Not possible: DNR modifies headers only [3]. |
| O1c | `chrome.debugger` `Fetch` late binding | Weak: secret moves into the browser where A3 reads it; needs `debugger`. Rejected. |
| O1d | Placeholder + local TLS proxy | **Dropped by the owner** (no TLS interception). |
| O2 | Keylet launches a browser and holds CDP itself | Replaced by O6: needs a CDP client and a separate browser; the extension can enforce the same rules with no CDP at all. |
| O3 | Detect automation, then go strict | Signals only take trust away. Phase 1 (§6). |
| O4 | Passkeys / OAuth device flow | Prefer wherever it exists, every phase. |
| O5 | OS sandbox for shell agents | The only answer to A5. Phase 3 (§7). |
| **O6** | **Agentic Keylet extension**: Keylet's own tools, masked outputs, no script tool | **Chosen.** Phase 2 (§5). Prior art: 1Password + Browserbase deliver credentials into a provider-controlled browser the agent can't script [4]; O6 does the same in the user's own browser. |

## 5. Phase 2: the agentic Keylet extension
### 5.1 Shape
- **Path:** agent → `keylet-agent` (MCP stdio, ADR 0009) → app socket → app → sealed event `{"ev":"agent", id, tool, args}` on the extension's ADR 0006 session → background service worker → agent runtime in the tab → result back as `{"op":"agent_result", id, part, of, data}`. Results are chunked under ADR 0006's 64 KiB app-bound limit (screenshots).
- **Which browser:** the first browser tool call of a connection asks the user (Touch ID / Hello, scope "this session"): "Let <agent> use a Keylet window in <browser · profile label>?", listing the paired extension connections. The app routes that connection's commands to that extension only.
- **Commands are data.** The extension interprets a fixed set of tool names with typed arguments; no code ever arrives from the agent (also keeps MV3's no-remote-code rule [8]).

### 5.2 Tool set
| Tool | Args | Returns | Rules |
|---|---|---|---|
| `browser_open` | `url?` | `{tab, snapshot}` | Opens a tab in the agent's window/group (§5.6). |
| `navigate` | `tab, url` / `back` / `reload` | snapshot diff | `http:`/`https:` only (and `about:blank`). Refuses `javascript:`, `data:`, `blob:`, `file:`, `filesystem:`, `view-source:`, `chrome:`, `chrome-extension:`, `devtools:`, `edge:`, `brave:`. |
| `snapshot` | `tab, ref?` | tree (§5.3) | Whole page or a subtree. |
| `click` / `hover` | `tab, ref` | snapshot diff | Synthetic pointer + mouse events, then `el.click()`. |
| `type` | `tab, ref, text, submit?` | diff | Agent-supplied text only; refused into a sensitive field after Keylet filled anything in that document (§5.5). |
| `press` | `tab, key` | diff | Synthetic keyboard; Enter on a form → `requestSubmit()`. |
| `select` / `check` | `tab, ref, value` | diff | Sets the value, fires `input`/`change`. |
| `scroll` | `tab, ref? \| dx,dy` | diff | |
| `wait` | `tab, text? \| ref? \| load? , timeout ≤ 30 s` | diff | |
| `screenshot` | `tab, ref?` | JPEG | Redacted (§5.4). |
| `tabs` | – | `[{tab, url, title}]` | Agent tabs only; never the user's. URL and title pass the equality filter (§5.3). |
| `close` | `tab` | – | Agent tabs only. |
| `sign_in` | `tab, ref?, grant_id?` | `{state: signed_in \| needs_user \| failed \| denied}` | Keylet fills and submits itself (§5.5). |

**Not offered, by design:** evaluate/run JS, console, cookies, `localStorage`/IndexedDB, network requests or bodies, downloads, devtools, extension management, clipboard. File upload and `sign_up` (generate + save) are later work. Native JS dialogs (`alert`/`confirm`) can't be answered without `debugger`: the tool returns `needs_user`.

### 5.3 What a snapshot contains, and masking
- **Built from the DOM** by the agent runtime in the extension's isolated world (`chrome.automation` is ChromeOS-only): role, accessible name (aria-label, labelledby, `<label>`, placeholder, title, text), value for non-sensitive controls, states (checked, disabled, expanded, focused, required, invalid), visible text, link `href` (`javascript:` links shown as `javascript:…`), `ref`. Hidden (`display:none`, `aria-hidden`, zero-size) nodes are left out. Capped at 4 000 nodes; deeper calls use `snapshot(ref)`.
- **Refs:** `e12` in the top frame, `f3e7` in frame 3. A `WeakMap` element → id per frame; a ref stays valid while its element is connected. Refs are never derived from page content.
- **Sensitive fields** (always masked, value never read into a result):
  - `input[type=password]`, and any input that **was ever** `type=password` in this document (a `MutationObserver` on `type` catches "show password" toggles);
  - inputs styled `-webkit-text-security` other than `none` (custom password boxes);
  - OTP fields (`autocomplete=one-time-code`, Keylet's detector's OTP groups), card fields (`autocomplete=cc-number|cc-csc|cc-exp*`, or name/id/label matching the detector's card patterns);
  - **every element Keylet filled** (a `WeakSet` in the runtime, including the username unless the grant allows it);
  - contenteditable elements whose accessible name or label matches the password/OTP/card patterns.
  - Rendered as `textbox "Password" [password · filled by Keylet]` / `[password · empty]` / `[masked]`. No length, no strength.
- **Equality filter (catches echoes):** at the start of an agent session the app sends the extension a random 256-bit key `k` and `HMAC-SHA-256(k, s)` for each secret `s` (≥ 6 chars) of (a) items granted on this connection and (b) logins matching the agent tab's registrable domain (Q4). Before any string leaves the runtime (values, names, text nodes, placeholders, titles, tab URL and title), the runtime hashes the whole string and each token (whitespace-split; URL path segments, query values and fragment, URL-decoded) and replaces a match with `[masked]`. A page that replaces a password field with a new `type=text` field holding the value is caught here. Substrings and transformed copies (base64, reversed) are not (§8).
- **Contenteditable** not matching the above is reported as text, through the equality filter.
- **Shadow DOM:** open roots via `shadowRoot`, closed roots via `chrome.dom.openOrClosedShadowRoot` [9]. Masking applies inside.
- **Iframes:** the runtime runs in every frame of an agent tab (§5.7). Each frame builds its own subtree; the background stitches them under the parent's `<iframe>` ref (element ↔ `frameId` mapping: spike S2). An unmappable frame is appended as `frame <origin>`. Frames the extension can't inject (other extensions' pages, the PDF viewer, error pages) appear as `[frame · not readable]`. Keylet's own menu/save/passkey iframes appear as `[Keylet]` and the agent can't reach them: they are cross-origin extension frames and synthetic events can't cross into them.

### 5.4 Screenshots
- `chrome.tabs.captureVisibleTab` on the agent window (the agent tab is the active tab there; ≤ 2 captures/s by Chrome's limit) [10].
- **Redact by rects, no DOM change:** just before capture every frame's runtime reports the rects of sensitive fields, filled fields, equality-filter hits (`Range.getClientRects` for text) and Keylet's own iframes, mapped to top-frame CSS pixels × `devicePixelRatio`. The background captures, asks for the rects **again**, and paints the union, padded 8 px, opaque on an `OffscreenCanvas`. If any rect moved more than the padding between the two reads, it retakes (max 2) and otherwise returns `failed`, never an unredacted image.
- **Fail closed:** a frame with a sensitive field whose element can't be mapped to a rect in the top frame → every iframe rect in the viewport is painted over.
- Before capture the background closes Keylet's inline menu in that tab (it is refused in agent tabs anyway, §5.6).

### 5.5 `sign_in` and the ADR 0009 grants
- `sign_in(tab, ref?, grant_id?)` needs a grant for the **exact origin** of the tab's top frame, taken by the extension at fill time from `chrome.tabs`, https only, top frame only, never `force` (ADR 0009 §2 amended). Without `grant_id`, Keylet raises the `request_access` prompt itself for the item(s) matching that origin and waits up to 60 s. TOTP needs its own grant (review S7). Rate limits, prompt-text rules, notification "<agent> signed in to <origin>" and the audit log follow ADR 0009.
- **Keylet fills, not the agent:** the runtime (not `content.js`) runs the detector, calls the normal `fill` op through the background, fills with the same `setValue` code (bundled into the runtime), records the elements in its filled-set, and **submits at once** (O1a). Multi-step flows (username page → password page → TOTP page) are followed for 60 s while the top-frame origin stays equal to the grant's.
- **Defence in depth:** refuse the fill if the form's resolved `action` is a different registrable domain; never fill into a field the agent typed into first.
- **No oracle:** after Keylet filled anything in a document, `type`/`press`/`select` into any sensitive field of that document are refused until it navigates (stops guessing against a "passwords match" indicator).
- **Passkeys:** when the page calls `navigator.credentials.get`, the shim (ADR 0006 §7) routes to the app; for an agent tab the app needs the grant **and** Touch ID / Hello on the first assertion of each grant. Prefer passkeys whenever the item has one (O4).
- `needs_user`: captcha, push approval, SMS or a native dialog. Keylet focuses the agent window with "Keylet is signing in to <origin> for <agent>. Finish here." and the tool returns when the page leaves the sign-in state.

### 5.6 Agent tabs vs the user's tabs
- **Where:** one browser window per agent connection, its tabs in a tab group titled "<agent label> · Keylet" [11]. Popups opened from an agent tab (`openerTabId`) join the group.
- **Indicator:** the group title and colour, the toolbar badge "AI" on agent tabs (`action.setBadgeText({tabId})`), a system notification when an agent starts, and the popup's header "Controlled by <agent>" with **Take over** and **Stop**. Nothing is injected into the page as an indicator (page script could hide it).
- **Membership:** only the background's set of controlled tab ids (kept in `chrome.storage.session`) counts. The user dragging a tab out of the group revokes it at once; a tab dragged in, or "Let <agent> use this tab" in the popup, counts only after a confirm click in the popup. The agent can never list, read or act on other tabs.
- **Take over:** any trusted user input (`isTrusted` pointer or key events, seen by the runtime in the capture phase) or **Take over** pauses the agent on that tab; tools return `paused_by_user` until **Give back**.
- **Stop:** the popup, Settings › Agents Disconnect, the vault lock or the bridge connection closing ends the agent's browser session: the group is ungrouped, tabs stay open for the user, runtimes go inert.
- **Keylet's own UI in agent tabs:** the background refuses `openMenu` and drops `saveOffer` for controlled tabs (the mechanism ADR 0006 §9 uses for blocked sites; zero bytes in `content.js`), so vault titles never render where a screenshot could catch them. Paused tabs get it back.

### 5.7 MV3 implementation
- **Not in `content.js`** (24 969 / 25 000 bytes). A separate bundle `agent.js` (own size budget, target ≤ 40 KB) is injected **on demand** with `chrome.scripting.executeScript({target:{tabId, allFrames:true}, files:["agent.js"]})` in the isolated world, **only into controlled tabs** [12]. It re-injects on `webNavigation.onCommitted` for those tabs (new documents, late iframes) and is idempotent (a guard symbol). Commands go by `chrome.tabs.sendMessage(tabId, msg, {frameId})`; the runtime also checks with the background that its tab is still controlled before acting.
- **Input is synthetic** (`isTrusted:false`, no user activation): `window.open`, file pickers, fullscreen and some bot checks won't work; those return `needs_user` (spike S1, Q2).
- **Permissions:** existing `tabs`, `scripting`, `<all_urls>`, `nativeMessaging`, `storage`. New, as `optional_permissions` requested when the user turns on agent browsing in the app: `tabGroups`, `webNavigation`, and `browsingData` (agent profile only, §5.8) [13]. No `debugger`, no `cookies`, no `webRequest`, no `management`. Expected: no new install-warning line (`webNavigation` maps to the "browsing history" line `tabs` already shows); confirm in S5 [14].
- **Web Store:** remote code is not an issue (commands are data, all code bundled). Expect questions on single purpose ("lets AI agents sign in with Keylet without seeing passwords" is the justification), and the privacy form must disclose that **website content of agent tabs** (snapshots, screenshots) goes to the local app and on to the user's agent. The feature is off until enabled in the app. Submit an unlisted build early (S5).

### 5.8 Option: a Keylet agent profile in the installed browser
- **Why:** in the user's own profile, agent tabs carry every session the user has and share the profile with any other extensions (A2). A separate profile has neither.
- **How:** Keylet launches the installed Chrome/Edge/Brave with `--user-data-dir=<Keylet data>/agent-profiles/<id>` and no debugging flags. The first time, the user installs Keylet from the Web Store in that profile (`--load-extension` is gone from branded Chrome 137+ [5]) and pairs it (SAS, ADR 0006 §2); the app marks that pairing `profile: agent`. Spike S4.
- **Grant end** (expiry, lock, Disconnect, connection closed): the extension calls `browsingData.remove({origins:[grant origin]}, {cookies, localStorage, indexedDB, cacheStorage, serviceWorkers})` in that profile only, and the audit log records it. Never in the user's own profile, where it would sign the user out.
- **Per agent or shared:** recommend **one profile per connected agent** (no agent inherits another's sessions; costs one extension install + pairing per agent). Q1.

## 6. Phase 1: strict mode in the user's browser (MV3, no `debugger`)
- **`keylet-nm` checks its parent** (the browser that launched it): `KERN_PROCARGS2` on macOS, the process command line on Windows, `/proc/<ppid>/cmdline` on Linux. `automation:true` when it finds `--remote-debugging-port/pipe`, `--enable-automation`, `--headless` or `--load-extension` (absent from branded Chrome 137+, so its presence means a non-branded or tampered browser).
- **Extension hints** (isolated world): `navigator.webdriver`. Hints only; no `chrome.debugger.getTargets` (owner: no `debugger` permission).
- **Under automation the app refuses** agent fills, agent `sign_in`, and the `fill`/`copy` ops for that connection, unless the user clicks in Keylet's iframe **and** confirms with Touch ID / Hello. CDP can click the iframe; it can't reach the OS biometric sheet.
- **macOS peer checks:** the app checks the socket peer's code signature (`LOCAL_PEERTOKEN` audit token → `SecCode`, Keylet team ID); `keylet-nm` checks its parent is a browser signed by a known vendor team (today: uid only, ADR 0009 B2).
- O1a hygiene for user-driven fills; passkeys first.

## 7. Phase 3: OS isolation for shell agents (A5)
- **"Connect an agent"** writes sandbox rules where the client supports them; for Claude Code, its OS sandbox (Seatbelt / bubblewrap) [6] with `denyRead` on every Chromium profile folder (the user's and Keylet's agent profiles), Keylet's data, container and sockets, and `failIfUnavailable: true`.
- **macOS:** keep every Keylet secret file inside the app container, which Sonoma's app-data protection covers [7]. The extension pairing key in a browser profile is not covered, so the sandbox rule matters.
- **Windows:** DPAPI and pipe DACLs give no boundary against same-user code; the honest options are AppContainer/LPAC, a separate standard account, or WSL2/VM without the Windows profile (S7).
- **Linux:** bubblewrap via the agent's sandbox, or a separate user.
- **Warn, then refuse (owner):** from Phase 3's first release every prompt for a shell-capable agent says "sandboxed by Keylet's rules" or "not sandboxed: this agent can read your browser's files"; from the following release Keylet **refuses** tools to a shell-agent connection whose sandbox it can't confirm (the client reports its sandbox config; Keylet checks the rules it wrote are present).

## 8. What still breaks the guarantee
| Hole | Why | Mitigation / stated |
|---|---|---|
| Agent also has CDP (A3) | `Runtime.evaluate` in Keylet's service worker calls `fill` directly; reads the DOM and network | Strict mode (§6) refuses fills without biometrics when it can see automation; Chrome 144 auto-connect sets no flag, so Chrome's own dialog is the only defence. **Stated**: outside the Phase 2 promise. |
| Agent also has an extension in the profile (A2), or the browser's built-in agent | Reads the DOM after Keylet fills | Agent profile (§5.8) has no other extensions. **Stated** for the user's profile. |
| Agent has an unsandboxed shell (A5) | Reads the pairing key and calls `fill`; reads cookies | Phase 3 sandbox, warn then refuse. **Stated**. |
| Same-origin XSS or user content on the granted origin | Attacker script runs in the page Keylet fills | Exact origin, top frame, form-`action` check, prompt shows the origin. Same risk as for a human user. **Stated**. |
| The site's own scripts | They hold the password by design; may echo it into the DOM, the URL, a canvas | Equality filter catches whole-string and token echoes in text, values, URL and title; screenshots redact matched text. Transformed copies and pixels drawn on a canvas are not caught. **Stated**. |
| Agent types a secret it learned elsewhere | It already has it; Keylet can't un-know it | Not Keylet's secret to protect. Equality filter still masks it in results. |
| Agent misuses an approved session | Authority, not secrecy | ADR 0009 grants, audit log, cookie clearing in the agent profile, Q3 site rules. |
| User tabs' sessions in the user's profile | Agent tabs are signed in wherever the user is | Agent profile option; Q3. |
| Hash set in the extension | An A3/A5 agent could guess weak passwords offline against it | Only reachable by agents already outside the promise. |

## 9. Phases and the honest guarantee of each
| Phase | Scope | The one sentence it may claim |
|---|---|---|
| 0 (v1, ADR 0009) | Tools return no secrets; grants; audit log | "Keylet's tools never give an agent a password, but an agent that controls your browser or has a shell on your account can still read a password Keylet fills." |
| 1 (strict mode) | §6 | "Keylet won't fill for an agent into a browser it can see is automated without your Touch ID / Hello each time; an agent that hides its automation or reads your files can still get a filled password." |
| 2a (agentic extension, your profile) | §5.1–§5.7 | "When an agent uses only Keylet's browser tools, your passwords, codes, passkeys and card numbers never appear in anything it receives, because Keylet fills them itself and gives the agent no way to run script or read the page's storage or network; an agent that also drives your browser another way, or reads your files, can still get them." |
| 2b (agent profile) | §5.8 | "In a Keylet agent profile the agent also can't use your other signed-in sites, and the site's session is removed when your approval ends." |
| 3 (OS isolation) | §7 | "An agent running in the sandbox Keylet set up can't read Keylet's files, your browser profiles or Keylet's sockets; Keylet refuses agents with a shell it can't see sandboxed." |

The owner's full goal holds for **Phase 2 + Phase 3 together**, for vault secrets, when the agent's only browser access is Keylet's tools.

## 10. Tests
- **Canary transcript test (the main one):** a vault with a random 32-char canary password, TOTP and card; a scripted agent calls every tool on fixture pages, including hostile ones that echo the password into a text node, `value` of a new text field, `placeholder`, `title`, `aria-label`, `location.hash`, `document.title` and a canvas. Assert the canary, its URL-encoded and base64 forms, and the TOTP code never appear in any tool result or decoded screenshot text (OCR on screenshots in CI); the canvas case is the documented exception.
- **Masking unit tests** (runtime, jsdom + a real Chrome): password, toggled to text, replaced element, `-webkit-text-security`, OTP group, card autocomplete, labelled contenteditable, closed shadow root, same- and cross-origin iframes, Keylet iframes.
- **Screenshot redaction:** fixture fields filled with a unique colour; assert those pixels are absent at DPR 1/2, zoom 50–200 %, scrolled, CSS-transformed, animated (retake/fail path).
- **Tool surface:** snapshot test of the MCP tool list and argument schemas (no evaluate/cookie/network tool can appear unnoticed); navigation refusal table.
- **Tab boundary:** the agent can't address a user tab (ids guessed, dragged in without confirm); Take over/Stop; runtime inert after leaving the group.
- **Grants:** exact origin, http refused, cross-origin frame refused, TOTP without its grant refused, form `action` mismatch refused, oracle typing refused, rate limits.
- **Size guard:** `content.js` ≤ 25 000 bytes unchanged; `agent.js` budget enforced in `build.mjs`.
- **Strict mode:** `keylet-nm` parent-flag detection per OS; biometric required under automation.

## 11. Work order and spikes
**Spikes first (no product code until S1–S3 and S5 pass):**
- **S1 Synthetic input coverage:** on 30 common sites (sign-in flows, React/Angular/Vue forms, SPAs, consent banners), what share of click/type/select/press succeed with `isTrusted:false` events, and what fails (activation-gated popups, file pickers, bot checks).
- **S2 Redaction and frames:** `captureVisibleTab` + rect redaction across DPR, zoom, scroll, transforms; rect drift between reads; iframe element ↔ `frameId` mapping (`runtime.getFrameId` if available, else `webNavigation.getAllFrames`).
- **S3 Injection coverage:** `executeScript` `allFrames` into `about:blank`/`srcdoc`/sandboxed frames, late frames via `webNavigation`, bfcache restores, prerendered pages; `chrome.dom.openOrClosedShadowRoot` on real sites; snapshot cost on large pages.
- **S4 Agent profile:** installed Chrome/Edge/Brave with `--user-data-dir`, Web Store install there, pairing, window identity; what happens if a shell relaunches that profile with debugging flags (singleton; `keylet-nm` catches the flag).
- **S5 Permissions and Web Store:** warnings for optional `tabGroups`/`webNavigation`/`browsingData`; unlisted Web Store submission with the agent feature.
- **S6** Can an A2 agent's `chrome.debugger` attach to Keylet's extension pages or its OOPIF iframes in pages?
- **S7** Windows AppContainer/LPAC launcher for Claude Code / Cursor shells; what breaks. **S8** macOS: does `connect()` to Keylet's container socket raise the app-data prompt for other-team processes?

**Then:** (1) Phase 1: `keylet-nm` parent check, macOS peer code-signature checks. (2) Phase 2a: `ev: agent` routing in the app and `keylet-agent`, `agent.js` runtime (snapshot, masking, equality filter, actions), screenshot redaction, `sign_in`, window/group/badge/take-over. (3) Phase 2b: agent profile launcher, `browsingData` clearing. (4) Phase 3: sandbox rule writers per client, warn-then-refuse, Windows principal design. Security review before each release.

## 12. Questions for the owner
- **Q1.** Agent profile: one per connected agent (recommended: no shared sessions between agents; one install + pairing each) or one shared Keylet agent profile?
- **Q2.** Some sites need trusted input (popups, file pickers, bot checks). Keep synthetic input only and hand those steps to the user (recommended, consistent with "no `debugger`"), or add `debugger` as an *optional* permission for trusted input only, with Chrome's "is debugging this browser" bar while it's on?
- **Q3.** In your own profile, agent tabs are signed in wherever you are. Ask before an agent opens a new site (per registrable domain, remembered for the session; recommended), or allow any site?
- **Q4.** Equality filter scope: secrets of granted items plus logins for the agent tab's site (recommended), or every password in the vault (catches more echoes; keeps a keyed hash of the whole vault in the extension's memory during agent sessions)?

## Sources
[1] Chrome for Developers, "Changes to remote debugging switches to improve security" (Chrome 136): https://developer.chrome.com/blog/remote-debugging-port
[2] Chrome for Developers, "Connect your AI agent to your personal browser with auto-connect" (Chrome 144): https://developer.chrome.com/docs/devtools/agents/use-cases/auto-connect
[3] Chrome for Developers, `declarativeNetRequest`: https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
[4] 1Password, "Closing the credential risk gap for AI agents using a browser" (Oct 2025): https://1password.com/blog/closing-the-credential-risk-gap-for-browser-use-ai-agents
[5] Chromium Extensions PSA, "Removing `--load-extension` flag in Chrome branded builds" (Chrome 137): https://groups.google.com/a/chromium.org/g/chromium-extensions/c/1-g8EFx2BBY
[6] Claude Code docs, Sandboxing: https://code.claude.com/docs/en/sandboxing
[7] App container protection in macOS 14: https://jhftss.github.io/CVE-2023-42929-Why-Do-We-Need-The-App-Container-Protection
[8] Chrome Web Store, MV3 requirements (no remote code): https://developer.chrome.com/docs/webstore/program-policies/mv3-requirements
[9] `chrome.dom.openOrClosedShadowRoot`: https://developer.chrome.com/docs/extensions/reference/api/dom
[10] `chrome.tabs.captureVisibleTab`: https://developer.chrome.com/docs/extensions/reference/api/tabs
[11] `chrome.tabGroups`: https://developer.chrome.com/docs/extensions/reference/api/tabGroups
[12] `chrome.scripting.executeScript`: https://developer.chrome.com/docs/extensions/reference/api/scripting
[13] `chrome.permissions` (optional permissions), `chrome.browsingData`: https://developer.chrome.com/docs/extensions/reference/api/permissions , https://developer.chrome.com/docs/extensions/reference/api/browsingData
[14] Permission warnings: https://developer.chrome.com/docs/extensions/develop/concepts/permission-warnings

## Owner answers (2026-12-06)
- Q1: one agent profile **per connected agent**.
- Q2: simulated input only; steps that need real input are **handed to the user** (no `debugger` permission).
- Q3: in the user's own profile, **ask once per new site**, remembered for the session.
- Q4: echo filter covers **granted items + logins for the current site**.
Next: spikes S1, S2, S3, S5 before any product code (per §8).

## Amendments from the spikes (2026-12-06, see `0012-spike-results.md`)
These override the body where they conflict:
1. **Frame ids:** `runtime.getFrameId` does not exist; map frames with a postMessage nonce handshake (covers sandboxed, `srcdoc`, `blob:`, `data:`, nested). `webNavigation.getAllFrames` omits `blob:` frames.
2. **Screenshot redaction (§5.4):** wait two animation frames before each rect report; watch change signals (DOM mutation, layout shift, running animation); fail closed on any iframe without a responding runtime; paint the whole box for transformed or zoomed iframes.
3. **Snapshot pruning (§5.3):** prune only `display:none`; never prune `aria-hidden` / `visibility:hidden` containers; treat `display:contents` as transparent.
4. **Echo filter crypto:** the in-page runtime can't rely on `crypto.subtle`/`randomUUID` (absent in `data:` frames and plain-http pages): compute the keyed hash in pure JS or in the service worker.
5. **`needs_user` detection:** a small main-world shim in agent-controlled tabs reports blocked popups / no-op clicks; "runtime times out while `tabs.get` answers" signals a native dialog. Hover menus, Tab focus, Enter submit, fullscreen and file pickers are handed to the user.
6. **Optional permissions:** `permissions.request` must be triggered by a click in an extension page, not by the app. No install-time warning; `tabGroups` adds one line at request time.
7. **Tests** for bfcache, prerender and popups must run without CDP (Playwright's CDP sets `navigator.webdriver` and disables prerender).
