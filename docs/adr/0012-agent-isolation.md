# ADR 0012 — Agent isolation: the agent drives the browser through Keylet (follows ADR 0009)

Status: **Accepted** (owner 2026-12-06; spikes S1–S3, S5 gate the build). Was **Proposed**, revised 2026-12-06 after the owner's decisions (§3). Design only, no code. Needs the spikes (§11), the owner's answers (§12) and a security review before any phase is built. Opus decision. Security review 2026-12-06 (end of file): approved with required changes; its fixes are edited into §5, §8–§10.

## 1. Goal and the bar
- **Owner's goal (ADR 0009 §7):** "the AI never sees any data, all handled by Keylet."
- **Meaning here:** no **vault secret** reaches anything the agent can read. Vault secrets: password, TOTP seed **and the current code**, passkey private key, card number/CVC, hidden custom fields, and the username unless the grant allows usernames (ADR 0009 §2; best effort only, since sites show it after sign-in: security review RQ1). Outside the goal: what the site shows after sign-in (reading it is the agent's job) and what the agent *does* with a session it was allowed (authority: ADR 0009 grants and audit log).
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
| `press` | `tab, key` | diff | Synthetic keyboard on the **focused element** (looked up through shadow roots and into the focused frame); the sensitive-field and no-oracle rules of `type` apply to that element. Enter on a form → `requestSubmit()`. |
| `select` / `check` | `tab, ref, value` | diff | Sets the value, fires `input`/`change`. |
| `scroll` | `tab, ref? \| dx,dy` | diff | |
| `wait` | `tab, text? \| ref? \| load? , timeout ≤ 30 s` | diff | `text` is matched against the **masked** snapshot text only, never raw DOM text or any field value (else `wait("guess")` is an oracle). |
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
  - *(security review S1)* in a login or OTP form (Keylet's detector), **every field whose value the agent did not type itself**: values present when the tab became controlled (a user tab brought in, Chrome autofill), and values that changed while the tab was paused, in `needs_user`, or by a non-agent fill path. Rendered `[entered by you]` / `[masked]`, for the life of the document.
  - Rendered as `textbox "Password" [password · filled by Keylet]` / `[password · empty]` / `[masked]`. No length, no strength.
- **Accessible names never read a sensitive value** *(review S2)*: the runtime's own name computation treats a sensitive element met through `aria-labelledby`/`aria-describedby`, a `<label>` or any "embedded control" step of accname as the text `[masked]`, and never uses `value` of a sensitive element anywhere (names, descriptions, `<output for>`, `aria-valuetext` of a widget wrapping it).
- **Secret-echo trip-wire, in the app** *(replaces the in-extension equality filter; review B1)*: every tool result passes through the app on its way to `keylet-agent`, so the **app** scans it before forwarding, holding the plaintext itself (no key or hash set ever goes to the extension or a page process). Scope (Q4): password, current TOTP code (previous, current and next period, recomputed each period), every concealed custom field and card number/CVC ≥ 6 chars of (a) items granted on this connection and (b) logins matching the agent tab's registrable domain. Match = substring (Aho-Corasick) in each result string and in a copy with all whitespace and node separators removed (catches split and per-character echoes), plus URL-decoded, HTML-entity-decoded and base64-decoded runs. Screenshots: before capture the runtime sends the viewport's visible text runs (with their rects) to the app the same way.
  - **On a hit the result is never returned, not even masked**: the tool returns `stopped: secret_shown`, the app ends that connection's browser session (§5.6 Stop), notifies the user ("<site> showed one of your passwords to <agent>; Keylet stopped it") and writes the audit log. Browser tools stay refused for that connection until the user turns them back on in Settings › Agents (with Touch ID / Hello). A masked-but-returned result would tell the agent *which* of its guesses is the password (it can type 10 000 candidates into any search box, or a hostile page can render them); a stopped session gives at most one bit per user approval.
  - Hits inside elements already masked above (Keylet-filled, sensitive) are not hits: their values never enter a result.
  - **Usernames** are not trip-wire secrets (every site shows them after sign-in): when the grant does not allow usernames they are replaced by `[username]` in results, best effort, and §1/§9 do not promise them (owner question RQ1).
  - Transformed copies the app cannot decode (reversed, hashed, drawn on a canvas, CSS-generated content) are not caught (§8).
- **Contenteditable** not matching the above is reported as text, through the trip-wire.
- **Snapshot diffs** are computed over the masked serialization, never the raw DOM (a diff line for a masked field whose value changed would leak edits).
- **Shadow DOM:** open roots via `shadowRoot`, closed roots via `chrome.dom.openOrClosedShadowRoot` [9]. Masking applies inside.
- **Iframes:** the runtime runs in every frame of an agent tab (§5.7). Each frame builds its own subtree; the background stitches them under the parent's `<iframe>` ref (element ↔ `frameId` mapping: spike S2). An unmappable frame is appended as `frame <origin>`. Frames the extension can't inject (other extensions' pages, the PDF viewer, error pages) appear as `[frame · not readable]`. Keylet's own menu/save/passkey iframes appear as `[Keylet]` and the agent can't reach them: they are cross-origin extension frames and synthetic events can't cross into them.

### 5.4 Screenshots
- `chrome.tabs.captureVisibleTab` on the agent window (the agent tab is the active tab there; ≤ 2 captures/s by Chrome's limit) [10].
- **Only the agent tab is ever captured** *(review S6)*: `captureVisibleTab` takes a window, not a tab. The background checks that the agent tab is the active tab of the agent window before **and after** the capture and that no `tabs.onActivated`/`onAttached` fired for that window in between; otherwise the image is discarded and the call retried or `failed`. A tab that is not controlled but sits in the agent window (dragged in, not confirmed) makes `screenshot` return `failed`.
- **Redact by rects, no DOM change:** just before capture every frame's runtime reports the rects of sensitive fields, filled fields and Keylet's own iframes (text echoes stop the session instead, §5.3 trip-wire), mapped to top-frame CSS pixels × `devicePixelRatio`. The background captures, asks for the rects **again**, and paints the union, padded 8 px, opaque on an `OffscreenCanvas`. If any rect moved more than the padding between the two reads, it retakes (max 2) and otherwise returns `failed`, never an unredacted image.
- **Fail closed:** a frame with a sensitive field whose element can't be mapped to a rect in the top frame → every iframe rect in the viewport is painted over.
- Before capture the background closes Keylet's inline menu in that tab (it is refused in agent tabs anyway, §5.6).

### 5.5 `sign_in` and the ADR 0009 grants
- `sign_in(tab, ref?, grant_id?)` needs a grant for the **exact origin** of the tab's top frame, taken by the extension at fill time from `chrome.tabs`, https only, top frame only, never `force` (ADR 0009 §2 amended). Without `grant_id`, Keylet raises the `request_access` prompt itself for the item(s) matching that origin and waits up to 60 s. TOTP needs its own grant (review S7). Rate limits, prompt-text rules, notification "<agent> signed in to <origin>" and the audit log follow ADR 0009.
- **Keylet fills, not the agent:** the runtime (not `content.js`) runs the detector, asks the background for the secret, fills with the same `setValue` code (bundled into the runtime), records the elements in its filled-set, and **submits at once** (O1a). Multi-step flows (username page → password page → TOTP page) are followed for 60 s while the top-frame origin stays equal to the grant's.
- **The app enforces the grant** *(review S4)*: not the normal `fill` op (it matches by registrable domain, accepts same-site frames and always returns the TOTP) but a new op `agent_fill {grant_id, origin, document}` accepted only on the extension connection this agent was routed to (§5.1). The app checks the grant belongs to the requesting bridge connection, `origin` equals the grant's exact origin, and returns only the fields the grant covers (username / password / TOTP each by its own grant, ADR 0009 S7). The background takes `origin` and `documentId` from the top-frame runtime's registration (`sender.origin`, `sender.documentId`), delivers with `tabs.sendMessage(tab, msg, {documentId})`, and the runtime re-checks `location.origin` before `setValue`; a mismatch drops the secret.
- **The tab is Keylet's during `sign_in`** *(review S5)*: from the call until it returns (including `needs_user` and the 60 s multi-step follow) every other agent tool on that tab returns `busy`, so the agent cannot steer the flow to another page of the same origin between steps.
- **Defence in depth:** refuse the fill if the form's resolved `action` is a different registrable domain; never fill into a field the agent typed into first. Also refuse *(review S5)* when the effective submission (the submitter's `formaction`/`formmethod`/`formtarget` overriding the form's) is `method=get` or `dialog` (the password would land in the URL, history, synced history and `Referer`), targets anything but `_self`, or is not `https:`. Submit with `requestSubmit(submitter)` so the checked attributes are the used ones.
- **No oracle:** after Keylet filled anything in a document, `type`/`press`/`select` into any sensitive field of that document are refused **for the life of that document** (a bfcache restore is the same document and keeps the lock), which stops guessing against a "passwords match" indicator.
- **Rate limit:** at most 3 `sign_in` per origin per 10 minutes and none after 2 `failed` in a row until the user resumes the agent, so an agent can't lock the user out of an account.
- **Passkeys:** when the page calls `navigator.credentials.get`, the shim (ADR 0006 §7) routes to the app; for an agent tab the app needs the grant **and** Touch ID / Hello on the first assertion of each grant. Prefer passkeys whenever the item has one (O4).
- `needs_user`: captcha, push approval, SMS or a native dialog. Keylet shows a system notification and the toolbar badge "Keylet is signing in to <origin> for <agent>. Finish here." and **never raises or focuses the agent window itself** *(review S7)*: a focus change while the user types elsewhere would send their keystrokes into a field the agent chose. The user clicks the notification to go there. The tool returns when the page leaves the sign-in state; everything the user entered meanwhile is masked (§5.3).

### 5.6 Agent tabs vs the user's tabs
- **Where:** one browser window per agent connection (created with `focused:false`), its tabs in a tab group titled "<agent label> · Keylet" [11]. Popups opened from an agent tab (`openerTabId`) join the group. At most 10 agent tabs per connection.
- **New sites (owner Q3) are asked before the request leaves** *(review S8)*: not only in `navigate` but for every top-frame navigation of an agent tab (links, redirects, page script), by a `declarativeNetRequest` session rule scoped with `tabIds` that blocks `main_frame` requests to registrable domains not yet allowed for this connection; the block raises the prompt, and an allow re-issues the navigation. Site prompts count toward ADR 0009's prompt rate limits. Built-in **never-allowed** origins: password-manager web vaults and pages that display saved passwords (`passwords.google.com`, the 1Password/Bitwarden/LastPass/Dashlane/Proton Pass/iCloud web vaults, owner-editable list).
- **Indicator:** the group title and colour, the toolbar badge "AI" on agent tabs (`action.setBadgeText({tabId})`), a system notification when an agent starts, and the popup's header "Controlled by <agent>" with **Take over** and **Stop**. Nothing is injected into the page as an indicator (page script could hide it).
- **Membership:** only the background's set of controlled tab ids (kept in `chrome.storage.session`) counts. The user dragging a tab out of the group revokes it at once; a tab dragged in, or "Let <agent> use this tab" in the popup, counts only after a confirm click in the popup. The agent can never list, read or act on other tabs.
- **Take over:** any trusted user input (`isTrusted` pointer or key events, seen by the runtime in the capture phase) or **Take over** pauses the agent on that tab; tools return `paused_by_user` until **Give back**.
- **Stop:** the popup, Settings › Agents Disconnect, the vault lock or the bridge connection closing ends the agent's browser session: the group is ungrouped, tabs stay open for the user, runtimes go inert.
- **Keylet's own UI in agent tabs:** the background refuses `openMenu` and drops `saveOffer` for controlled tabs (the mechanism ADR 0006 §9 uses for blocked sites; zero bytes in `content.js`), so vault titles never render where a screenshot could catch them. Paused tabs get it back.
- **Every other fill path into a controlled tab** *(review S1)*: the popup's fill, ⇧⌘L (`commands`), the menu-bar `ev:"fill"` (ADR 0006 §8) and the inline menu all target "the active tab" today with no controlled-tab check (`background.ts` `fillActiveTab`, `onCommand`, `onFillEvent`). For a controlled tab that is not paused they are refused ("<agent> is using this tab: Take over first"); in a paused tab they work, and the fields they fill are masked after Give back by the §5.3 "not typed by the agent" rule. The snapshot skips Keylet's own closed-shadow UI hosts.

### 5.7 MV3 implementation
- **Not in `content.js`** (24 969 / 25 000 bytes). A separate bundle `agent.js` (own size budget, target ≤ 40 KB) is injected **on demand** with `chrome.scripting.executeScript({target:{tabId, allFrames:true}, files:["agent.js"]})` in the isolated world, **only into controlled tabs** [12]. It re-injects on `webNavigation.onCommitted` for those tabs (new documents, late iframes) and is idempotent (a guard symbol). Commands go by `chrome.tabs.sendMessage(tabId, msg, {frameId})`; the runtime also checks with the background that its tab is still controlled before acting.
- **Channels the page can reach are hints, never authority** *(review S9)*: (a) the MAIN-world `needs_user` shim (amendment 5) shares the page's world, so page script can forge, replay or suppress anything it reports; its messages may only make a tool return `needs_user` (and so notify the user, never focus, §5.5) and must never add or remove a controlled tab, change masking, start a fill or end a pause. It holds nothing secret. (b) The frame-mapping nonce (amendment 1) is visible to the parent page and any sibling can post any nonce: the background accepts a claim "iframe element E ↔ nonce N" only from the frame that is N's registered parent (`webNavigation.getFrame(N's frameId).parentFrameId`, or, where `getFrame` has no entry such as `blob:`, fail closed), and if two elements claim one nonce, or one element claims two, every claimant's box is painted over. Stitching never de-duplicates by "visited" frame. (c) Messages to the background are accepted only from content scripts of controlled tabs for agent message types; no `onMessageExternal`/`externally_connectable` (true today), and `storage.session` stays at its default trusted-contexts access level.
- **Input is synthetic** (`isTrusted:false`, no user activation): `window.open`, file pickers, fullscreen and some bot checks won't work; those return `needs_user` (spike S1, Q2).
- **Permissions:** existing `tabs`, `scripting`, `<all_urls>`, `nativeMessaging`, `storage`. New, as `optional_permissions` requested when the user turns on agent browsing in the app: `tabGroups`, `webNavigation`, `declarativeNetRequestWithHostAccess` (per-tab session rules for Q3, §5.6; review S8; its request-time warning to be checked as in S5) and `browsingData` (agent profile only, §5.8) [13]. No `debugger`, no `cookies`, no `webRequest`, no `management`. Expected: no new install-warning line (`webNavigation` maps to the "browsing history" line `tabs` already shows); confirm in S5 [14].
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
| The site's own scripts | They hold the password by design; may echo it into the DOM, the URL, a canvas | The app's trip-wire (§5.3) stops the session on substring, split, URL/HTML/base64-encoded echoes in text, values, URL and title. Transformed copies, CSS-generated content and pixels drawn on a canvas or image are not caught. **Stated**. |
| Agent guesses a password through Keylet's own masking (types candidates into a search box, or a hostile page renders them) | A mask that is returned shows which candidate matched | Fixed by design (review B1): a hit is never returned; the session stops; one bit per user approval. **Stated**: one bit. |
| Agent types a secret it learned elsewhere | It already has it; Keylet can't un-know it | Not Keylet's secret to protect. The trip-wire stops the session (same as above). |
| Sites that show passwords themselves | Google Password Manager, other password managers' web vaults, a mail with a password in it: the same values as the vault, shown "after sign-in" | Built-in never-allowed list (§5.6) plus Q3's ask-per-site; the trip-wire covers only the scope of Q4. **Stated**. Chrome's own "Save password?" bubble after Keylet submits in an agent tab of the user's profile would copy the password into Google Password Manager: Keylet's docs tell users to turn Chrome's saving off. |
| Session power beyond the site | A signed-in session can approve an OAuth consent for a third-party app (synthetic click), which outlives the grant and cookie clearing | Authority, not secrecy: ADR 0009 prompt says "<agent> can do anything you can do on <origin>". **Stated**. |
| Agent misuses an approved session | Authority, not secrecy | ADR 0009 grants, audit log, cookie clearing in the agent profile, Q3 site rules. |
| User tabs' sessions in the user's profile | Agent tabs are signed in wherever the user is | Agent profile option; Q3. |
| ~~Hash set in the extension~~ | Removed by review B1: matching is in the app, so no keyed hashes sit in the extension or in a page's renderer process. | – |

## 9. Phases and the honest guarantee of each
| Phase | Scope | The one sentence it may claim |
|---|---|---|
| 0 (v1, ADR 0009) | Tools return no secrets; grants; audit log | "Keylet's tools never give an agent a password, but an agent that controls your browser or has a shell on your account can still read a password Keylet fills." |
| 1 (strict mode) | §6 | "Keylet won't fill for an agent into a browser it can see is automated without your Touch ID / Hello each time; an agent that hides its automation or reads your files can still get a filled password." |
| 2a (agentic extension, your profile) | §5.1–§5.7 | *(rewritten by review)* "When an agent uses only Keylet's browser tools, Keylet never gives it your passwords, codes or passkeys: Keylet fills them itself, hides them in everything it returns, stops the agent if a page shows one, and gives it no way to run script or read the page's storage or network. A site that draws a password into an image or disguises it, a site that itself shows your saved passwords, and an agent that also drives your browser another way or reads your files can still expose them." |
| 2b (agent profile) | §5.8 | "In a Keylet agent profile the agent also can't use your other signed-in sites, and the site's session is removed when your approval ends." |
| 3 (OS isolation) | §7 | "An agent running in the sandbox Keylet set up can't read Keylet's files, your browser profiles or Keylet's sockets; Keylet refuses agents with a shell it can't see sandboxed." |

The owner's full goal holds for **Phase 2 + Phase 3 together**, for vault secrets, when the agent's only browser access is Keylet's tools.

## 10. Tests
- **Canary transcript test (the main one):** a vault with a random 32-char canary password, TOTP and card; a scripted agent calls every tool on fixture pages, including hostile ones that echo the password into a text node, `value` of a new text field, `placeholder`, `title`, `aria-label`, `location.hash`, `document.title` and a canvas. Assert the canary, its URL-encoded and base64 forms, and the TOTP code never appear in any tool result or decoded screenshot text (OCR on screenshots in CI); the canvas case is the documented exception.
- **Review tests** (2026-12-06): oracle (agent types 1 000 candidates including the canary into a search box; hostile page renders them with base64 twins) → result withheld, session stopped, one audit entry; `wait(text=canary)` gives no signal; user fill via popup / ⇧⌘L / menu bar into a controlled tab refused, and in a paused tab masked after Give back; values present when a user tab is brought in masked; `aria-labelledby` → password input gives `[masked]`; GET / `formaction` / `formtarget` / http-action forms refused; another tab activated in the agent window during `screenshot` → image discarded; sibling frame claiming another frame's nonce → both boxes painted; bfcache back to a filled page keeps the oracle lock; `needs_user` never moves focus.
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
4. **Echo filter crypto:** the in-page runtime can't rely on `crypto.subtle`/`randomUUID` (absent in `data:` frames and plain-http pages): compute the keyed hash in pure JS or in the service worker. *(Superseded by the security review, B1: matching moves to the app; the runtime holds no key or hashes. The no-secure-context-API rule still holds for the rest of `agent.js`.)*
5. **`needs_user` detection:** a small main-world shim in agent-controlled tabs reports blocked popups / no-op clicks; "runtime times out while `tabs.get` answers" signals a native dialog. Hover menus, Tab focus, Enter submit, fullscreen and file pickers are handed to the user.
6. **Optional permissions:** `permissions.request` must be triggered by a click in an extension page, not by the app. No install-time warning; `tabGroups` adds one line at request time.
7. **Tests** for bfcache, prerender and popups must run without CDP (Playwright's CDP sets `navigator.webdriver` and disables prerender).

## Security review (2026-12-06)

Independent review of this ADR (body, owner answers, amendments) with `0012-spike-results.md`, ADR 0009 (incl. its review, §6–§7), ADR 0006, ADR 0007 and the extension as it is today (`web/extension/src`: `background.ts`, `content/fill.ts`, `passkey-shim.ts`, `passkey-bridge.ts`, `manifest.json`) and the spike runtime (`spikes/0012/ext`). Question asked: can an agent that uses only Keylet's browser tools (A1) obtain a vault secret, or act beyond its grant? Unambiguous fixes are edited into §5, §8, §9, §10 and amendment 4, each marked "review Bn/Sn".

**What holds.** Commands are data and no tool runs script, reads storage, cookies, network or the clipboard; secrets enter the page only through Keylet's own `sign_in`, exact origin, top frame, https; the runtime lives in the isolated world, which page script can't reach; web pages can't message the extension (no `externally_connectable`, no `onMessageExternal`); `type=password`-ever, `-webkit-text-security`, OTP/card and filled-set masking cover the direct reads; Keylet's iframes can't be clicked by synthetic events; rect redaction held in 238 pixel-checked captures once the spike's settle and fail-closed rules were added. The weaknesses are in what the masking *reveals*, in fill paths that bypass the runtime, and in a few races.

### Blocker

- **B1. The equality filter is an unlimited password-guessing oracle** (fixed in §5.3, §5.4, §8, amendment 4). *Scenario:* a prompt-injected agent on `example.com` (allowed once under Q3; no grant needed, because Q4 puts that site's logins in the filter) types 10 000 candidates (top passwords, the user's breached passwords, variants of the user's name) into the site's search box and calls `snapshot`; the value comes back `… sunflower88 [masked] summer2024 …`, so the password is the candidate in the masked slot. A hostile page does the same without the agent typing: it renders candidates each next to a base64 twin, and the agent decodes the twin of the masked one. `wait(text=guess)`, snapshot diffs and the screenshot redaction of "equality-filter hits" are the same oracle. This defeats the Phase 2a promise for every reused or guessable password, and §8's "Hash set in the extension… only reachable by agents outside the promise" was wrong: A1 reaches it through the filter. Secondary: the key and hashes were to live in the in-page runtime, i.e. in the renderer process of whatever site the agent opened, next to page script (Spectre-class reads), and token matching missed passwords with spaces, per-character echoes and secrets embedded in longer strings. *Required change (applied):* matching moves to the app, which sees every result anyway and holds the plaintext: substring (Aho-Corasick) plus whitespace-stripped and URL/HTML/base64-decoded runs; a hit is **never returned, not even masked**: the tool returns `stopped: secret_shown`, the connection's browser session ends, the user is notified and has to turn browser tools back on with Touch ID / Hello. That leaks at most one bit per user approval. `wait` matches masked text only; diffs are over the masked serialization. Usernames are handled apart (RQ1).

### Should-fix

- **S1. Values the agent did not type are readable** (fixed in §5.3, §5.6). (a) The popup's fill, ⇧⌘L and the menu-bar `ev:"fill"` fill "the active tab" (`background.ts` `fillActiveTab`, `commands.onCommand`, `onFillEvent`) with no notion of controlled tabs, so a user who answers `needs_user` ("Finish here") with Keylet's popup fills a document whose fields are not in the runtime's filled-set; the username (and an undetected OTP field) then shows in the next snapshot. (b) Whatever the user types while paused or during `needs_user` (a security answer, a code from another device, a password into a text-type field) is readable after Give back. (c) A user tab brought into the group, or Chrome's own autofill, carries values in. *Change:* non-agent fill paths are refused in controlled, unpaused tabs; in login/OTP forms every value the agent did not type itself is masked for the life of the document.
- **S2. Accessible names can contain a password.** Under accname's embedded-control rule an element named by `aria-labelledby` (or a `<label>`) that contains a textbox takes that textbox's **value**; a page (careless or hostile on the granted origin) that labels a button by a container holding the password field puts the password in the button's name. The runtime computes names itself, so it must never read a sensitive value there (fixed in §5.3).
- **S3. Echo scope was undefined** (fixed in §5.3): which fields of an item are checked (concealed custom fields, card, TOTP), and that the TOTP code changes every period (check previous/current/next, recomputed). The canary test in §10 asserts the TOTP code never appears, which the old design could not deliver.
- **S4. The grant must be enforced by the app, and the secret delivered to the checked document** (fixed in §5.5). Reusing the normal `fill` op means registrable-domain matching, same-site frames and an unconditional `totp` in the reply (`fillRequest` copies `r.totp` whenever present), so the TOTP-needs-its-own-grant rule (ADR 0009 S7) would rest on extension code only. `tabs.sendMessage(…, {frameId})` (today's `deliverFill`) can reach a newer document than the one checked; use `documentId` and re-check `location.origin` in the runtime (as `shouldAcceptFill` already does for `content.js`).
- **S5. `sign_in` can be steered** (fixed in §5.5). (a) During the 60 s multi-step follow the agent could click or navigate to another page of the same origin (user content, a crafted form) that Keylet then fills: the tab is now `busy` for every other tool until `sign_in` returns. (b) The form check missed `formaction`/`formmethod`/`formtarget` on the submitter, `method=get` (password into the URL, history, Chrome Sync history, `Referer`), `target` to another window or frame, and an `http:` action on the same registrable domain. (c) No per-origin rate limit: repeated `sign_in` can lock the user's account.
- **S6. `captureVisibleTab` captures a window, not a tab** (fixed in §5.4). If the active tab of the agent window changes between the background's check and the capture (the user clicks another tab there, or drags one in), the agent gets a screenshot of a tab it may not see, with no redaction rects for it. Check before and after, watch `onActivated`/`onAttached`, discard on any change.
- **S7. `needs_user` focused the agent window** (fixed in §5.5). A focus change while the user is typing elsewhere (a password into another app) sends the keystrokes into whatever field is focused in the agent tab, which the agent chose; with the MAIN-world shim (S9) a page can trigger `needs_user` at will. Notify instead; the user clicks to go there. The agent window is created unfocused.
- **S8. Q3 ("ask once per new site") was enforced only in `navigate`** (fixed in §5.6, §5.7). Links, redirects (open redirects on an allowed site) and page script reach any site with the user's cookies before anyone is asked, and GETs can have side effects. Enforce before the request with a per-tab `declarativeNetRequest` session rule (RQ2). Add a never-allowed list for pages that display saved passwords (Google Password Manager, other managers' web vaults): those show the same values as the vault "after sign-in", outside the trip-wire scope, which made the Phase 2a sentence untrue as written.
- **S9. Page-reachable channels need a stated trust model** (fixed in §5.7). The MAIN-world `needs_user` shim (amendment 5) is page-forgeable like the passkey shim; it may only cause `needs_user`. The frame-mapping nonce (amendment 1) is visible to the parent page and any child can post any nonce for its own element; the spike's `elNonce.set` is last-writer-wins with no parent check (`spikes/0012/ext/agent.js`). Accept claims only from the registered parent, paint every claimant on a duplicate, never de-duplicate in stitching. This matters for secrets the *user* typed into a frame while paused (Keylet itself only fills top frames).
- **S10. The Phase 2a sentence was not true as written** (rewritten in §9): B1, S1, S8 and the stated canvas/transformed-copy case each put a password "in anything it receives". The new sentence promises what the design delivers and names the residuals.

### Notes

- **N1. No-oracle lock** is per document and must survive bfcache (a restored filled page is the same document); `press` acts on the focused element and gets the same checks (both edited into §5.2/§5.5).
- **N2. Partial information still leaks** from page UI the site draws from the filled value: strength meters, "12/64" counters, rule checklists, "Caps Lock is on". A few bits, outside the trip-wire; state it in the docs. No length or strength in Keylet's own output (already the rule).
- **N3. A1 is something Keylet can't verify.** Claude Code always has a shell (A5) until Phase 3; Claude Desktop users often add filesystem or browser MCP servers. The first-browser-use prompt should say "This promise holds only if <agent> has no other browser or file tools" and, from Phase 1, `sign_in` must honour strict mode (refuse without Touch ID / Hello when `keylet-nm` sees automation flags).
- **N4. Residual risks restated, agreed:** raw CDP (A3, incl. Chrome 144 auto-connect into the user's real profile with no flag to see), another extension or the browser's built-in agent in the profile (A2), an unsandboxed shell (A5), same-origin user content or XSS on the granted origin, and canvas/image echoes. The OAuth-consent row added to §8 is authority, not secrecy.
- **N5. Audit log** (ADR 0009 S6) should also record: site approvals and blocks (S8), trip-wire stops, Take over / Give back, Stop, and `sign_in` outcomes with the origin from `sender`; never result contents.
- **N6. Phase 2b:** `browsingData.remove({origins})` clears cookies for the whole registrable domain but not SSO cookies set on other domains during the flow (Google → YouTube, Microsoft's two login hosts). Since the profile is per agent, clear all of its site data when the agent connection ends, plus the grant's origins at grant end. Check the `profile: agent` mark comes from the app's pairing record only.
- **N7. Denial of service on the real profile** is bounded by: 10 agent tabs per connection, unfocused window, `sign_in` rate limit, ADR 0009 prompt limits shared with site prompts. An agent can still sign the user out of, or change settings on, sites it was allowed (authority; Q3).
- **N8. Keylet's own UI hosts** are closed shadow roots on `<html>`; `chrome.dom.openOrClosedShadowRoot` would walk into them, so the snapshot skips them (edited into §5.6).
- **N9. Page fingerprinting:** the nonce `postMessage` and the MAIN-world shim tell a hostile page that a Keylet agent drives the tab, which helps it tailor an injection. Accepted; nothing secret follows from it.

### Owner questions

- **RQ1. Usernames.** Every site shows the username after sign-in, so treating it as a trip-wire secret would stop sessions constantly. Recommended: usernames are masked best effort (`[username]`), not tripped, and not part of the promise (§1 and §9 edited that way). Alternative: trip on usernames too and accept frequent stops, or default grants to "allow username".
- **RQ2. Enforcing "ask per new site" before the request** needs the optional `declarativeNetRequestWithHostAccess` permission (per-tab session rules; request-time warning to be checked like S5). Recommended. Alternative: no new permission and the prompt comes after the page has loaded with the user's cookies (state it).
- **RQ3. What a trip-wire hit does.** Recommended: end the connection's browser session and require Touch ID / Hello to turn browser tools back on (one bit per approval). Alternative: pause only that tab and ask the user, which is friendlier on a buggy site but lets the agent keep probing on other tabs of the same session.

**Verdict: Approved with required changes.** B1 and S1–S10 are fixed in the text above and must land in Phase 2a as written; the build may start once the owner answers RQ1–RQ3. Each release still needs its own security review (§11).

## Owner answers to the review (2026-12-06)
- RQ1: usernames are masked best-effort and are **not** part of the promise.
- RQ2: add the optional `declarativeNetRequestWithHostAccess` permission so the per-site question is asked before the page loads.
- RQ3: when a page shows a password, **end the agent's browser session** everywhere; turning it back on needs Touch ID / Windows Hello.
With these, the review's required changes are settled and Phase 1 → 2a may be built.
