# ADR 0009 — Agent Bridge: let AI agents use credentials without reading them (round 8 #42)

Status: **Accepted for v1 with the reduced promise** by the owner 2026-12-06 (see §7). Originally proposed 2026-12-05. Security review 2026-12-05: not approved, owner decision needed (see the end). Needs threat-model review before code.

## 1. Goal
Developers and users run AI agents (Claude Code, browser agents, scripts) that must log in to sites, call APIs or use SSH. The agent may **use** a credential but must **never see** its plaintext: not in its context, logs, tool results or files it can read.

## 2. Shape
- **Keylet Agent Bridge**: a local MCP server (`keylet-agent`, stdio) shipped with the desktop apps and installed from Settings › Agents ("Connect an agent" writes the MCP config for Claude Code / Claude Desktop / Cursor, with one click per client).
- It talks to the running Keylet app over the same owner-only local channel the browser host uses (ADR 0006/0007: Unix socket / named pipe, peer credential check, paired session key). The bridge itself holds no vault.
- **Tools exposed to the agent** (all return handles and metadata, never secrets):
  - `list_credentials(site?)` → `[{ref, title, site, username_hint}]` (username masked as `m•••@g•••.com` unless the grant allows usernames).
  - `request_access(ref, purpose, scope)` → triggers a Keylet approval prompt; returns a `grant_id` or "denied".
  - `fill_in_browser(grant_id, tab/origin)` → the Keylet **browser extension** fills the field in the agent-driven browser. *Amended by the 2026-12-05 review:* stricter than normal autofill — the grant names one **exact origin** (scheme + host + port) chosen in the approval prompt from the item's URLs; the fill goes only to the **top frame** of a tab whose origin, read by the extension from `chrome.tabs`/`sender` at the moment of the fill (never from the agent or the page), equals it; https only; no registrable-domain or `www.` fallback, no same-site frames, never `force`. It reuses the ADR 0006 §8 menu-bar path (`ev: fill` → the extension re-checks the active tab's origin → normal `fill` op). Every fill shows a system notification "<agent> filled <item> on <origin>". Only works in a browser profile that has the paired Keylet extension; a fresh automation profile (Playwright, Puppeteer) has none.
  - `type_into_app(grant_id, target)` → OS-level paste/typing into the focused native window (Mac Accessibility / Windows UI Automation), with the clipboard restored and cleared.
  - `run_with_secret(grant_id, command, env_name)` → Keylet launches the command itself with the secret in one env var or stdin; stdout/stderr returned to the agent are **scrubbed** of the secret (exact, base64, URL-encoded forms).
  - `http_request(grant_id, request_template)` → Keylet sends the request, substituting `{{secret}}` in a header/body; the response is scrubbed.
  - `totp_fill(grant_id, ...)` same as fill for 2FA codes.
- No tool returns plaintext. There is deliberately no `get_password`.

## 3. Approval and grants
- Every new grant needs the user at the device: a Keylet prompt showing agent name, item, site, purpose text from the agent, scope; approve with Touch ID / Windows Hello.
- Scopes: one use · for 15 min · for this session · always for this agent+item (revocable). Default: one use.
- *Amended by the review:* grants are bound to **one bridge connection** (the socket session of one `keylet-agent` process, checked with the peer credentials on every request) and end when that connection closes, the vault locks (locally or by ADR 0008 Lock all), or the scope expires. The **agent identity** (a random id written into the MCP config at "Connect an agent", plus the display name chosen there) is a *label* for the prompt, the audit log and Disconnect, not an authentication: any process running as the user can read the config and launch the bridge. Agent records and grants are **local-only** records (CRYPTO §5.7), never op-log items.
- Settings › Agents lists connected agents, active grants, and an **audit log** (time, agent, item, action, origin), with Revoke and Disconnect. The vault lock revokes session grants.

## 4. Threats
| Threat | Mitigation |
|---|---|
| Prompt-injected agent asks for everything | Per-item approval with purpose; no "always" grants (§6); at most 3 pending prompts per connection and 10 per hour, then "Paused: <agent> asked too often" until the user resumes it. |
| Agent exfiltrates via `fill_in_browser` to an attacker page | Exact-origin, top-frame, https-only fill checked by the extension at fill time (§2 amended). Same-origin pages that host user content (forms, gists, user subdomains already excluded by exact host) remain a risk; the prompt shows the exact origin. |
| Agent reads the filled value (DOM `input.value`, a page script it injected before the fill, CDP `Network`, a webRequest-capable extension) | **Not prevented.** Any agent that can run script in, or observe the network of, the browser it drives can read what Keylet fills. Stated in the prompt and docs (review B1). |
| Agent with a shell (Claude Code, Cursor) bypasses the bridge | **Not prevented.** It runs as the user: it can read the extension's pairing key from the browser profile and call the ADR 0006 `fill` op directly, which returns the password. Same-user code is out of scope (THREAT_MODEL §6); the bridge protects transcripts, not against such an agent (review B1). |
| `run_with_secret` command echoes the secret | Output scrubbing; command shown in the approval prompt; scrubbing is defence in depth, not a guarantee — documented. |
| Another local process impersonates the bridge or the agent | Owner-only socket with a **uid** check only (that is all `keylet-ext-host` `peer_ok` and the Swift `ExtensionSocketServer` do today; Windows relies on the pipe DACL); there is no PID or code-signature check, and one would only prove the caller is `keylet-agent`, which any process can launch. Grants are bound to the connection that requested them, so another process must get its own approval. Same-user malware is out of scope (THREAT_MODEL §6). |
| Agent reads the clipboard | v1 never uses the clipboard (`type_into_app` deferred, §6). |
| Spoofed approval prompt | Agent-supplied text (purpose, agent's self-reported MCP `clientInfo.name`) is shown as quoted untrusted text: one line, ≤ 120 chars, control and bidi characters stripped, below the trusted fields (connection label chosen at Connect, item title, exact origin, scope). The OS biometric sheet's reason string carries the item and origin. |

## 5. Work
1. Core: grant model + audit log records (encrypted, local-only). 2. App: approval UI, Settings › Agents. 3. `keylet-agent` MCP server (Rust, stdio). 4. Extension: fill-by-grant message. 5. Docs + a demo with Claude Code. Security review before release.

## 6. Owner decisions (2026-12-05)
- **v1 tools:** `list_credentials`, `request_access`, `fill_in_browser`, `totp_fill` only. `run_with_secret`, `http_request` and `type_into_app` are deferred (they rely on output scrubbing or OS input permissions); revisit after v1 ships.
- **Grant scopes:** one use · 15 min · this session (until lock). **No "always" grant** in v1.
- Still required before code: the threat-model review of §2–§4 with the reduced tool set.

## Security review (2026-12-05)

Independent threat-model review of §2–§4 with the v1 tool set of §6 (`list_credentials`, `request_access`, `fill_in_browser`, `totp_fill`; scopes one use · 15 min · this session). Checked against THREAT_MODEL.md (A6, §6), CRYPTO §5.7 and §10, ADR 0006 (§4 `fill` and origin rules, §8 menu-bar fill), ADR 0007 and the code (`keylet-ext-host/src/server.rs` `peer_ok`, `apple/.../ExtensionSocketServer.swift`). Unambiguous fixes are edited into §2–§4 above.

**Blockers**
- **B1. The goal in §1 ("must never see its plaintext") is not achievable for the agents this ADR targets, and the ADR must say what it does guarantee before code.** Two independent bypasses, both outside anything the bridge can control:
  1. *The browser it drives.* `fill_in_browser` puts the password into the DOM of a page the agent controls. Browser tools that agents use (Playwright/CDP `evaluate`, Claude-in-Chrome-style extensions) can read `input.value`, inject a MAIN-world listener before the fill, or read the POST body from the `Network` domain / `webRequest`. A prompt-injected model calls `evaluate("…value")`, and the secret is in its context. Fill-then-submit or clearing the field afterwards does not help against a listener installed beforehand.
  2. *Its shell.* Claude Code and Cursor run commands as the user. That is "local malware (user-level)" (A6), declared out of scope in THREAT_MODEL §6, but here we invite it in and then treat it as untrusted. It can read the extension's static pairing key from the browser profile and open its own ADR 0006 session, whose `fill` op **returns** `{username, password, totp}` for any item matching an origin it names, with no user step. It can also read the MCP config "identity" and launch `keylet-agent` itself.
  
  What v1 *can* honestly promise: no Keylet tool ever returns a secret, so secrets stay out of tool results, transcripts, logs and the model provider's context **for an agent that does not go looking**, and every use is approved by the user, scoped and logged. *Required change:* restate §1 accordingly, keep the two new rows in §4, and put one sentence in the approval prompt ("<agent> will be able to sign in to <origin> as <user>. An agent that can run scripts in that browser can also read the password."). Whether that reduced promise is still worth shipping is the owner's call (Q1). Recommend also (not required for v1): document running agents in a sandbox that denies the browser profile and the Keylet socket path, the only real boundary.
- **B2. §4 claimed a "peer PID/code-signature check (as the native-messaging host)" that does not exist** (fixed): both socket servers check only the peer uid; Windows only the pipe DACL. And the "pinned key created at connect time" for a stdio server launched by the client authenticates nothing: it lives in a config file every same-user process can read. Fixed by binding grants to the requesting connection and calling the identity a label.

**Should-fix**
- **S1. Origin rule for agent fills was the autofill matcher** (fixed): ADR 0006's `matches` falls back to the same registrable domain, and `fill` accepts same-site frames and `force`. For a prompt-injected agent that can navigate anywhere, that widens the target to every subdomain of the item's site (user-content hosts, marketing subdomains with forms). Now exact origin, top frame, https, no `force`, origin taken by the extension at fill time (closes the navigate-between-check-and-fill race, since the content script runs in the frame that is filled).
- **S2. Approval UX spoofing** (fixed in §4): the purpose text and the MCP `clientInfo.name` are attacker-controlled; rendering rules now specified. Also required: the prompt has a timeout (60 s → denied) and no default button bound to Return; Linux has no Windows Hello — approval there is the master password or polkit `pkcheck` with user interaction (as ADR 0007 §5 quick unlock); state which.
- **S3. Approval fatigue** (fixed in §4): concrete rate limits replace "suspicious bursts paused".
- **S4. Grant storage contradiction** (fixed): §3 said "stored in the vault as an encrypted record" (which syncs to every device), §5 said local-only. Grants and agent records are now CRYPTO §5.7 local-only records; a grant must never sync.
- **S5. `list_credentials` sends vault metadata to a third party.** Titles, sites and the masked username's first letters go into the agent's context and so to its model provider. Titles can be sensitive ("Bank – divorce", ADR 0011 §11). Required: listing needs an approved connection (a one-time "Allow <label> to see the names and sites of your logins?" at Connect), and returns only items matching a required `site` argument (no whole-vault enumeration) unless the owner decides otherwise (Q2). Username hints are omitted, not masked.
- **S6. Audit log integrity.** Record what the *extension* reported (frame origin from `sender`, tab id, time) and what the user approved, not the agent's claims; store as local-only records; keep at least 90 days. Same-user code can delete it (out of scope); no hash chain needed in v1.
- **S7. `totp_fill`** follows exactly the `fill_in_browser` rules and needs its own grant (a password grant does not imply the TOTP), so a user can approve "password only".

**Notes**
- Locked vault: tools answer `locked`; `request_access` must not raise an unlock prompt on its own (prompt-injection spam); the user unlocks from the app.
- A grant ends on lock, on ADR 0008 Lock all, on Disconnect and when its bridge connection closes; "this session" therefore means "this agent run and this unlock".
- `run_with_secret`, `http_request`, `type_into_app` stay deferred; output scrubbing is not a security boundary (the old §4 row says so) and must not come back without its own review.

**Owner questions**
- **Q1.** Accept the restated guarantee of B1 ("secrets stay out of the agent's tools and transcripts; an agent that drives the browser or has a shell can obtain any password it is allowed to fill") and ship v1 with it, or wait for a design with a real boundary (for example a Keylet-launched browser profile the agent can drive only through Keylet, or OS-level sandboxing)?
- **Q2.** `list_credentials`: require a `site` argument (proposed), or allow listing the whole vault after a one-time consent?

**Verdict: Not approved** — B1 needs the owner's decision (Q1) and the §1 rewrite; the rest of the text as amended above is acceptable.

## 7. Owner decisions after the security review (2026-12-06)
- **Build v1 with the honest promise** (review B1): Keylet's tools never return a secret, every use is approved and logged; the app and docs say plainly that an agent which controls the browser or has a shell on the same account could still read what is filled. The review's text fixes (exact origin, top frame, https, no forced fill; grants bound to one bridge connection, device-local; prompt-text rules; rate limits) are part of v1.
- **`list_credentials`:** the agent may list titles and sites of the whole vault **after a one-time consent per agent connection** (revocable in Settings › Agents); without that consent it must pass `site`. Never usernames unmasked, never secrets.
- **Next:** the owner wants the stronger guarantee, "the AI never sees any data, all handled by Keylet", pursued through the extension and Keylet itself (isolation rather than promises). Designed separately in ADR 0012 before v2.

## 8. Build notes (v1, 2026-12-06)
**Promise (in the app and docs):** "Keylet's tools never give an agent a password, but an agent that controls your browser or has a shell on your account can still read a password Keylet fills."

**Pieces:**
- `core/keylet-agent-host` is the sans-IO broker. It holds grants, prompts, rate limits, the audit log and `list` consent, and is shared by every platform. The Mac drives it through `AgentBroker` (keylet-ffi).
- `core/keylet-agent` is the stdio MCP server. It speaks the legacy `initialize` handshake and the 2026-07-28 per-request era. It has the four tools and talks to the app over `ag.sock`, framed u32 big-endian plus JSON.
- On the Mac, `ag.sock` sits next to `kx.sock` in the container, with the same-user check. The peer's audit token (`LOCAL_PEERTOKEN`) is also checked against the designated requirement of the `keylet-agent` embedded in the app. With ad-hoc signing that requirement is its cdhash. DEBUG builds without the helper fall back to the uid check only, marked unverified.

**Fill path (security review of ADR 0012: S4, S5, S1):**
1. The broker emits `Fill`.
2. The app picks the extension connection whose latest `active_site` is exactly the granted origin. Strict mode asks for Touch ID first.
3. The app routes the call to that connection and sends `{"ev":"agent","call":"fill",…}`.
4. The extension's background finds the active tab on that origin and inspects its top document:
   - https only.
   - For every form holding the fields, and for every submit button's `formaction`/`formmethod`/`formtarget`: no `get` or `dialog` method, target `_self` only, an https action. "Same site" is not judged in the extension (it ships no public suffix list, and a short guess treats `a.github.io` and `b.github.io` as one site): it sends the distinct submit-target origins as `actions` with `agent_fill`, and the app compares each with the granted origin by registrable domain (the public suffix list the rest of Keylet uses; IP literals, `localhost` and bare suffixes match only the identical origin). `actions` is required (missing → `bad_request`), at most 64.
5. Only then does the extension send `agent_fill {call_id, origin, actions, tab_id}`. The app refuses with `form_refused` (the agent hears it too) before it reads the secret if any target is off the granted site. It releases the secret only to the routed connection, and only the granted fields: the TOTP code needs its own `totp_fill` call and a grant that covers it.
6. The extension delivers to that `documentId`; content.js re-checks the origin. The extension then reports `agent_result`.

The owner's own fill paths (popup, ⇧⌘L, menu bar) are unchanged, and no agent path reaches them.

**Limits:**
- 3 pending prompts per connection.
- 10 prompts per agent per hour; past that the agent pauses until the owner resumes it.
- 3 fills per agent, per origin, per kind every 10 minutes, counted when the secret is released.
- Prompts time out after 60 s in the UI (75 s in the broker). A call times out after 90 s.

**Deviations from the text above:**
- `list_credentials` shows masked usernames (`m•••@g•••.com`) rather than none.
- A one-use grant also expires after 15 min.
- Strict mode gates agent fills only.
- The extension's form check compares registrable domains with its own small suffix list, not the app's PSL.
- Windows has the whole bridge (Win wave 5, `round8-w5-win-agents`): the app listens on an owner-only named pipe (`keylet-ag-<SID>`, DACL limited to the current user, as the extension's), shows the approval prompt in its window (agent label, login, exact site, the agent's reason and name quoted, one use by default, no button on Enter, denied after 60 s), confirms an Allow with Windows Hello or the master password, and runs the broker's limits, the app's full-PSL form check, strict mode (`keylet-nm` reads the browser's command line and sends the host frame), Settings › Agents (connect, grants, revoke, disconnect, resume, encrypted activity log) and the config writer with Windows paths (`%USERPROFILE%\.claude.json`, `%APPDATA%\Claude\claude_desktop_config.json`, `%USERPROFILE%\.cursor\mcp.json`; `keylet-agent.exe` beside the app). Windows differences: approval is Windows Hello, not Touch ID, in the app's own words; the strings that live in the shared core (`keylet-agent`'s tool descriptions and error advice, and the activity-log detail for a strict-mode fill) still say "Touch ID". Fill notifications are Windows toasts (best effort, unverified). Not verified here: a real Windows Hello approval, a real Claude Code or Cursor session, and strict mode with a real automated browser. Linux still has the broker, `keylet-agent` and the host frame, but no app-side server or UI.

