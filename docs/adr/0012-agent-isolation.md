# ADR 0012 — Agent isolation: the agent drives, Keylet holds the secret (follows ADR 0009)

Status: **Proposed** 2026-12-06. Design only, no code. Needs the owner's answers (§9), the spikes in §8 and a security review before any phase is built. Opus decision.

## 1. Goal and the bar
- **Owner's goal (ADR 0009 §7):** "the AI never sees any data, all handled by Keylet."
- **What that means here:** no **vault secret** reaches anything the agent can read. Vault secrets are the password, the TOTP seed, the passkey private key and hidden custom fields. Outside the goal:
  - what the site shows after sign-in (reading it is the agent's job);
  - the one-time 6-digit TOTP code (§3 O1d);
  - what the agent *does* with a session it was allowed to have (that is a matter of authority, covered by ADR 0009's grants and audit log).
- **Why v1 can't reach it (ADR 0009 review B1):** the secret passes through surfaces the agent controls:
  - the DOM: `content/fill.ts` `setValue` writes it into `input.value`;
  - the browser's network stack;
  - the extension itself: an extension holds no vault, but its paired session can ask the app for `fill` (ADR 0006 §4), and that op returns `{username, password, totp}`;
  - the pairing key on disk (a "non-extractable" `CryptoKey` is only non-extractable through WebCrypto; it sits in the profile's IndexedDB files).
- **Design rule this ADR follows:** a secret must never be inside a page, process, request or file the agent can script or read. Either Keylet inserts it **outside** what the agent controls, or the agent drives a browser it **cannot script**.

## 2. Threat model
**Attacker:** the agent itself, assumed prompt-injected. It wants a vault secret in its context, or sent somewhere. **Trusted:**
- the user, who is present for approvals and honest;
- the Keylet app, the OS, the browser binary;
- the site's own server, for that site's secret.

The browser's page script is trusted only on the item's own origin, and only when no agent can run script there.

| Class | Examples | What it can do |
|---|---|---|
| **A1 MCP only** | Claude Desktop with only Keylet's tools | Calls tools and reads their results. Nothing else. |
| **A2 extension agent** | Claude in Chrome and similar, in the user's own profile | `scripting` in any frame (main world too): reads `input.value`, wraps `fetch`/XHR, adds listeners before a fill. `chrome.debugger` on tabs (CDP `Runtime`, `Network`, `Fetch`). Takes screenshots. Can't attach to another extension's pages (Chrome policy, spike S1). |
| **A3 raw CDP driver** | Playwright, Puppeteer, browser-use, Chrome DevTools MCP | Everything A2 can do, and also: `Runtime.evaluate` in **any** target, **including Keylet's extension service worker**, so it can send `fill` for any origin over Keylet's paired session without a grant. `Network.getRequestPostData`, `Storage.getCookies`, the `WebAuthn` virtual authenticator, trusted `Input.*` events (so it can "click" Keylet's own menu). It reaches the browser by `--remote-debugging-pipe/port` with a non-default `--user-data-dir` (Chrome 136+ ignores these switches on the default profile [1]), or, from Chrome 144, the user's real profile through chrome://inspect auto-connect after a Chrome permission dialog [2]. |
| **A4 computer use** | screen-and-input agents | Screen pixels and synthetic OS input. Sees what the user sees; masked fields show dots. |
| **A5 shell, same OS account** | Claude Code, Cursor, Codex | Reads every file the user can: browser profiles (IndexedDB pairing key, cookies), Keylet's files outside protected containers, MCP configs. Launches any process, including a browser with any flags or with `SSLKEYLOGFILE` set (decrypts that browser's TLS). On Windows it can also inject into same-user processes. Out of scope in THREAT_MODEL §6 for malware; here we invite it in. |

An agent often holds several classes at once (Claude Code with Playwright MCP is A3 + A5). The guarantee for a run is that of the weakest class it holds.

## 3. Options evaluated
Each was checked against the extension as it is today: permissions `nativeMessaging, storage, tabs, scripting, activeTab`, `<all_urls>` hosts, no `debugger` and no `webRequest`; fills through `content/fill.ts`; the ADR 0006 `fill` op.

| # | Option | Defeats | Does not defeat | Breaks / costs | Verdict |
|---|---|---|---|---|---|
| O1a | **Fill at the last moment, clear after** (fill on the submit click, wipe the field on `submit`/navigation) | Reading the DOM afterwards (a snapshot after the fill) | Any listener or `fetch` wrapper installed before the fill (A2, A3); `Network` body reads; A5 | Little. Some sites validate on blur, so the fill must come before the click. | Hygiene only. Not a boundary. |
| O1b | **declarativeNetRequest rewrite** of the outgoing body | — | — | DNR can block, redirect and modify **headers** only. Blocking `webRequest` survives in MV3 only for policy-installed extensions [3], and it could never rewrite bodies anyway. | **Not possible** in MV3. |
| O1c | **In-browser late binding with `chrome.debugger` `Fetch`**: the page gets a placeholder, and Keylet's extension swaps it in `Fetch.continueRequest(postData)` [4] | Page script, A2 DOM/`fetch` wrappers (they see the placeholder) | A3: the secret is now in the extension's memory and the browser's network stack, both readable over raw CDP. Whether a second CDP client sees the original or the rewritten `postData` is undocumented (spike S2). A5. | `debugger` permission (install warning); a permanent "Keylet started debugging this browser" bar; clashes with agents using `chrome.debugger` on the same tab; requests from a site's service worker need auto-attach | Weak. Moves the secret from the page into the browser, where A3 still reaches it. |
| O1d | **Out-of-browser late binding**: the page and agent get a single-use placeholder, and a **Keylet local proxy** swaps it in the TLS stream to the approved origin (prior art: CyberArk Secretless Broker [5]) | A2, A3, page script, `Network` reads, screenshots. The secret never enters the browser. | A5 (unless §5 holds). Sites that hash or encrypt the password in JS **fail to sign in instead of leaking** (fail closed). | Keylet must terminate TLS for **granted origins only** (everything else is tunnelled untouched); a per-profile CA via `--ignore-certificate-errors-spki-list`; `--disable-quic`; Keylet verifies upstream certificates (rustls with the platform verifier). Only works in a browser Keylet launched (proxy and CA flags). | Strong. The fallback for in-tab sign-ins (Phase 3). |
| O2 | **Keylet Browser**: Keylet launches a Chromium profile, holds the CDP pipe itself, and the agent drives only through Keylet's high-level browser tools. Sign-in happens in a **sealed context** and only the session is handed over. | A2 (no foreign extensions in that profile), A3 (no raw CDP for the agent), page script, A4 (sealed window shows dots) | A5 reading the Keylet profile on disk (no vault secret is ever written there; cookies are; §5). The agent's authority over the session it receives. | A raw CDP *filtering* proxy is rejected: Playwright needs `Runtime.evaluate`/`callFunctionOn` for nearly every action, and allowing them means allowing arbitrary JS. So agents must use Keylet's tools, not their own Playwright. Session handoff fails where sessions aren't cookies (tokens in memory or IndexedDB) or are device-bound (DBSC, spike S4). | **The boundary.** Phase 2. |
| O3 | **Detect automation, then go strict** | Careless or unhidden automation | Anything that hides itself: `navigator.webdriver` is spoofable over CDP; Chrome 144 auto-connect sets no launch flag; A5 | Detection with `chrome.debugger.getTargets().attached` [4] needs the `debugger` permission, and `chrome.management` needs `management` | Signals may only **take trust away** (refuse fills), never grant it. Phase 1. |
| O4 | **Passkeys / OAuth / session handoff** ("no secret to see") | Every browser class, for the credential itself. A passkey assertion is origin- and challenge-bound and single-use; the private key stays in core (CRYPTO §12). | Coverage (few sites); the resulting session; A3 with a WebAuthn virtual authenticator can't *extract* Keylet keys but could request assertions, so each agent-asked assertion needs user presence | Little. Keylet already is a passkey provider (ADR 0006 §7). OAuth device flow (RFC 8628 [6]) gives API agents a scoped, expiring token instead of a password; still a bearer secret, but not a vault secret. | Prefer wherever it exists, in every phase. |
| O5 | **OS isolation for shell agents** | A5, when the agent runs as another principal or in a sandbox that denies the profiles, Keylet's files and sockets | An unsandboxed same-user agent. Nothing Keylet does in-process fixes that. | Per-OS work; developer friction | Required for any guarantee against A5. Phase 4. |

**Prior art.** 1Password's *Secure Agentic Autofill* with Browserbase (Oct 2025) delivers credentials over an end-to-end-encrypted channel into a *provider-controlled* browser at runtime, after a human approves. The agent and the LLM never handle them [7]. O2 is the same shape on the user's own machine, with no cloud browser.

## 4. Recommended architecture for v2
**Keylet Browser** (O2) as the boundary. Inside it, **sealed sign-in with session handoff** (O4) is the main path, **passkeys** are used where the item has one, and the **placeholder proxy** (O1d) is the fallback for in-tab sign-ins. Around it: strict mode in the user's normal browser (O3) and sandboxed shell agents (O5).

### 4.1 Keylet Browser
- **Launch:** Keylet starts the user's installed Chromium-based browser (Q2) with:
  - its own `--user-data-dir` under Keylet's data folder;
  - `--remote-debugging-pipe`: CDP over inherited file descriptors 3/4, so no port and no other process can attach;
  - `--disable-quic`, `--no-first-run`;
  - in Phase 3, `--proxy-server=<Keylet>` and `--ignore-certificate-errors-spki-list=<per-profile CA>`.
  - **No Keylet extension and no native-messaging pairing in this profile**, so no `fill` op and no pairing key exist there.
- **Window:** a visible window badged "Keylet Browser · <agent label>", so the user can watch. One profile per connected agent (Q6), which keeps the agents' sessions apart.
- **Agent tools** (added to `keylet-agent`, ADR 0009): `browser_open`, `navigate`, `snapshot`, `click(ref)`, `type(ref, text)`, `press`, `select`, `scroll`, `screenshot`, `wait`, `tabs`, `sign_in(grant_id)`. Their shape follows common agent browser tools.
  - `type` takes only text the agent supplies.
  - `navigate` refuses `javascript:`, `file:`, `chrome:`, `devtools:`, `data:` top-level documents and `view-source:`.
  - There is no `evaluate`, no network bodies, no cookie or storage reads, and no extension install.
  - Downloads go to one folder the agent may read.
- **Redaction:**
  - `snapshot` (accessibility tree) and `screenshot` mask every element Keylet filled, any `type=password` element (also after the page switches it to `text` with a "show password" toggle), and any text node equal to a live placeholder.
  - Belt and braces: Keylet also refuses clicks on elements labelled as reveal buttons next to a filled field.
- **Sealed sign-in** (`sign_in`, after an ADR 0009 grant for the exact origin):
  1. Keylet opens the item's URL in a **separate browser context** (`Target.createBrowserContext`). The agent's tools never list or touch it.
  2. Keylet fills there with the real value (the only script on that page is the site's own, trusted for its own secret), submits, and types the TOTP code.
  3. If the site needs a human (captcha, push approval, SMS), Keylet brings that window to the front: "Keylet is signing in to <origin> for <agent>. Finish here." The agent waits.
  4. On success, Keylet copies the cookies for the approved site from the sealed context into the agent's context (`Storage.getCookies`/`setCookies`). Partitioned cookies stay partitioned. `localStorage` is copied for that exact origin only.
  5. Keylet closes the sealed context.
  - **Passkey items:** the sealed context signs in with Keylet as the authenticator (CRYPTO §12), user verification by Touch ID / Hello on the first use of each grant.
- **Grant end** (expiry, lock, Disconnect, connection closed; ADR 0009 Notes): Keylet deletes that site's cookies and storage from the agent context (Q5). The audit log records the handoff and the clearing.

### 4.2 Placeholder proxy (O1d) for in-tab sign-ins
- **When:** the session can't be handed over, or the agent's flow hits a sign-in inside its own tab (step-up re-auth, a single-page app keeping tokens in memory).
- **How:**
  - `fill_in_browser` in the Keylet Browser writes a **placeholder** instead of the password: 32 random characters with mixed classes, so client-side checks pass.
  - The local proxy swaps it for the secret in the **first** request body that contains it, if that request goes to the **exact approved origin**, uses POST/PUT/PATCH, and its path is the item's pinned sign-in endpoint. The endpoint is learned the first time with the user present and stored as a local-only record (CRYPTO §5.7).
  - After that the placeholder is dead.
  - Responses from that origin are scrubbed of the secret as defence in depth (ADR 0009: scrubbing alone is not a boundary).
  - A body that contains no placeholder, or a hashed one, goes out unchanged. The sign-in fails, and Keylet offers the sealed path.
- **TOTP codes** are typed as is: a 30-second code for an origin the agent is already allowed to sign in to adds nothing. The seed never leaves core.
- **Placeholder abuse is bounded:** a prompt-injected agent that posts the placeholder to a same-origin "echo" endpoint (a comment form) gets nothing. The path doesn't match the pinned endpoint, so no swap happens.

### 4.3 Strict mode in the user's normal browser (Phase 1, MV3 today)
- **`keylet-nm` checks its parent** (the browser that launched it). It reads the parent's command line: `KERN_PROCARGS2` on macOS, the process command line on Windows, `/proc/<ppid>/cmdline` on Linux. It reports `automation:true` when it finds `--remote-debugging-port/pipe`, `--enable-automation`, `--load-extension` (removed from branded Chrome 137+ [8], so its presence means a non-branded or tampered browser) or `--headless`.
- **The app then refuses, for that connection:** agent fills (`ev: fill` from ADR 0009) and the `fill`/`copy` ops, unless the user clicks in the extension's iframe **and** confirms with Touch ID / Hello in the app. Synthetic CDP clicks can reach the iframe; they can't reach the OS biometric sheet.
- **The extension's own signals** (read in the isolated world):
  - `navigator.webdriver` = true sets the same state;
  - optionally `chrome.debugger.getTargets()` (Q3).
  - These are hints only.
- **Agent fills in the normal browser keep the ADR 0009 v1 promise.** The approval prompt adds: "For a stronger guarantee, let <agent> use the Keylet Browser."
- **On macOS** the app checks the socket peer's code signature (`LOCAL_PEERTOKEN` audit token → `SecCode`, Keylet team ID, `keylet-nm`/`keylet-agent`). Today it checks the uid only (ADR 0009 B2). `keylet-nm` checks its parent is a browser signed by a known vendor team.

### 4.4 Shell agents (O5)
- **"Connect an agent"** (ADR 0009 §2) writes sandbox rules where the client supports them. For Claude Code that is the OS sandbox (Seatbelt / bubblewrap) [9] with `denyRead` on:
  - every Chromium profile folder;
  - Keylet's data, its container and sockets;
  - the Keylet Browser profile.
  It also sets `failIfUnavailable: true`.
- **macOS:** Keylet's sandbox container is covered by Sonoma's app-data protection (TCC `SystemPolicyAppData`): other teams' processes get a consent prompt [10]. Keep every Keylet secret file inside it. The extension pairing key in Chrome's profile is *not* covered, so the sandbox rule matters.
- **Windows:** DPAPI and pipe DACLs are per-user and give no boundary against same-user code. The honest options are:
  - the agent in an AppContainer/LPAC, or in a separate standard account;
  - WSL2 / a VM with no access to the Windows profile (spike S6).
- **Linux:** bubblewrap via the agent's sandbox, or a separate user.
- **The bridge states the sandbox status in the approval prompt:** "sandboxed by Keylet's rules" / "not sandboxed: this agent can read your browser's files". Whether Keylet refuses unsandboxed agents is Q4.

## 5. Residual risks (all phases)
- **Authority, not secrecy:** an agent with a handed-off session can do anything the user can on that site, such as change the password, add its own passkey, or read and export data. Grants, exact origins, the audit log and Q5 clearing bound this; secrecy does not.
- **The Keylet Browser profile on disk:** cookies are in it, encrypted with the browser's OS-keyed storage. A5 without a sandbox can take them: a session, not a vault secret.
- **A compromised site origin** (same-origin XSS, user-content pages on the exact host) can read what is filled in the agent's tab (O1d placeholders excepted) or in the sealed context. That is the same as for a human user.
- **Chrome auto-connect (144+)** sets no flag. The user's per-connection Chrome dialog is the only defence. Detecting it needs `debugger` (Q3).
- **Users can ignore the prompts.** Phase 1 strict mode needs biometrics per fill under automation, so it is annoying by design.

## 6. Phases and the honest guarantee of each
| Phase | Scope | The one sentence it may claim |
|---|---|---|
| 0 (v1, ADR 0009) | Tools return no secrets, grants, audit log | "Keylet's tools never give an agent a password, but an agent that controls your browser or has a shell on your account can still read a password Keylet fills." |
| 1 (MV3, user's browser) | §4.3 strict mode, O1a hygiene, passkeys first, macOS code-signature checks, sandbox rules written at Connect | "Keylet won't fill for an agent into a browser it can see is automated without your Touch ID / Hello each time, and passkey sign-ins never give an agent a reusable secret; an agent that hides its automation or reads your files can still get a filled password." |
| 2 (Keylet Browser) | §4.1 Keylet-launched profile, agent tools without script access, sealed sign-in and session handoff, passkeys | "In the Keylet Browser, your password, TOTP seed and passkey never enter a page, process or request the agent can see; the agent gets a signed-in session for the site you approved and nothing more, unless it also has an unsandboxed shell on your account." |
| 3 (proxy) | §4.2 placeholder proxy for in-tab sign-ins | "When an agent signs in inside its own Keylet Browser tab, the page and the agent see only a single-use placeholder that Keylet replaces on the way to the approved site; a site that processes the password in the page fails to sign in rather than leaking it." |
| 4 (OS isolation) | §4.4 sandbox by default, sandbox status in prompts, Windows principal separation | "An agent running in the sandbox Keylet set up cannot read Keylet's files, your browser profiles or Keylet's sockets; an agent running unsandboxed as you is outside any promise Keylet can make." |

The owner's full goal ("the AI never sees any data") holds for **Phase 2 + Phase 4 together**, for vault secrets, with the agent driving only the Keylet Browser.

## 7. Work (after approval)
1. Spikes (§8).
2. `keylet-nm` parent check and the app's peer code-signature check (Phase 1).
3. Keylet Browser launcher and CDP pipe client in Rust (`keylet-agent` side), browser tools, redaction, sealed context and cookie handoff (Phase 2).
4. Proxy with per-origin TLS interception, placeholder store (local-only), endpoint pinning (Phase 3).
5. Sandbox rule writers per client; the Windows principal design (Phase 4).
6. Security review per phase before release.

## 8. Spikes
- **S1** Can an A2 agent's `chrome.debugger` attach to `chrome-extension://` targets of *other* extensions, and to OOPIF extension frames inside pages (menu, passkey iframes)?
- **S2** With two CDP clients on a tab, does `Network.requestWillBeSent` / `getRequestPostData` show the body before or after another client's `Fetch.continueRequest(postData)`? (This only decides whether O1c is ever worth anything.)
- **S3** `--remote-debugging-pipe` with the installed branded Chrome/Edge/Brave and a non-default profile: does it work, and does it show an infobar? Can a second process attach in any way?
- **S4** Session handoff success on 30 common sites (cookie vs token sessions, DBSC, bot checks that bind to the context).
- **S5** `--ignore-certificate-errors-spki-list` without `--user-data-dir` warnings, HSTS-preloaded hosts, HTTP/2 through the proxy.
- **S6** Windows: AppContainer/LPAC launcher for Claude Code / Cursor shells; what breaks.
- **S7** macOS: does `connect()` to a Unix socket inside Keylet's container trigger the app-data TCC prompt for other-team processes?

## 9. Questions for the owner
- **Q1.** Accept that the strong guarantee holds **only in the Keylet Browser**? Agents would then use Keylet's browser tools instead of their own Playwright or Claude in Chrome. In the normal browser they keep the v1 promise plus Phase 1 strict mode.
- **Q2.** Which browser should the Keylet Browser run on: the user's installed Chrome/Edge/Brave with a Keylet-owned profile (no download; subject to vendor flag changes), or a Keylet-managed Chrome for Testing / Chromium download (about 150 MB, our own update duty)? Recommend: installed browser first, download as a fallback.
- **Q3.** Add the `debugger` permission to the public extension for detection only? It brings an install warning, and Web Store review is likelier to ask questions. Recommend **no**: rely on `keylet-nm`'s parent check and on the Keylet Browser.
- **Q4.** For shell agents, should Keylet **refuse** to connect an agent it can't see running in its sandbox rules, or only warn in every prompt? Recommend warn in v2.0, refuse in a later version.
- **Q5.** When a grant ends, clear the handed-off site's cookies and storage from the agent's profile? (Recommended. The agent then signs in again next time.)
- **Q6.** One Keylet Browser profile per connected agent (isolation, more sign-ins), or one shared agent profile?
- **Q7.** Phase 3 makes Keylet a TLS-intercepting proxy for granted origins. Acceptable, or stop at Phase 2 and send sites that need in-tab sign-in back to the v1 promise?

## Sources
[1] Chrome for Developers, "Changes to remote debugging switches to improve security" (Chrome 136): https://developer.chrome.com/blog/remote-debugging-port
[2] Chrome for Developers, "Connect your AI agent to your personal browser with auto-connect" (Chrome 144): https://developer.chrome.com/docs/devtools/agents/use-cases/auto-connect
[3] Chrome for Developers, "Replace blocking web request listeners" (MV3; policy-installed exception): https://developer.chrome.com/docs/extensions/develop/migrate/blocking-web-requests ; DNR actions: https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
[4] Chrome for Developers, `chrome.debugger` (`getTargets`, `TargetInfo.attached`, Fetch domain, flat sessions): https://developer.chrome.com/docs/extensions/reference/api/debugger
[5] CyberArk Secretless Broker: https://github.com/cyberark/secretless-broker
[6] RFC 8628, OAuth 2.0 Device Authorization Grant: https://www.rfc-editor.org/rfc/rfc8628
[7] 1Password, "Closing the credential risk gap for AI agents using a browser" (Oct 2025): https://1password.com/blog/closing-the-credential-risk-gap-for-browser-use-ai-agents ; Browserbase: https://www.browserbase.com/1password
[8] Chromium Extensions PSA, "Removing `--load-extension` flag in Chrome branded builds" (Chrome 137): https://groups.google.com/a/chromium.org/g/chromium-extensions/c/1-g8EFx2BBY
[9] Claude Code docs, Sandboxing (Seatbelt / bubblewrap, `denyRead`, `failIfUnavailable`): https://code.claude.com/docs/en/sandboxing
[10] App container protection in macOS 14 (TCC `SystemPolicyAppData`): https://jhftss.github.io/CVE-2023-42929-Why-Do-We-Need-The-App-Container-Protection ; Apple Developer Forums thread 742147: https://developer.apple.com/forums/thread/742147
