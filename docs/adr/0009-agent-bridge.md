# ADR 0009 — Agent Bridge: let AI agents use credentials without reading them (round 8 #42)

Status: **Proposed** (2026-12-05). Needs threat-model review before code.

## 1. Goal
Developers and users run AI agents (Claude Code, browser agents, scripts) that must log in to sites, call APIs or use SSH. The agent may **use** a credential but must **never see** its plaintext: not in its context, logs, tool results or files it can read.

## 2. Shape
- **Keylet Agent Bridge**: a local MCP server (`keylet-agent`, stdio) shipped with the desktop apps and installed from Settings › Agents ("Connect an agent" writes the MCP config for Claude Code / Claude Desktop / Cursor, with one click per client).
- It talks to the running Keylet app over the same owner-only local channel the browser host uses (ADR 0006/0007: Unix socket / named pipe, peer credential check, paired session key). The bridge itself holds no vault.
- **Tools exposed to the agent** (all return handles and metadata, never secrets):
  - `list_credentials(site?)` → `[{ref, title, site, username_hint}]` (username masked as `m•••@g•••.com` unless the grant allows usernames).
  - `request_access(ref, purpose, scope)` → triggers a Keylet approval prompt; returns a `grant_id` or "denied".
  - `fill_in_browser(grant_id, tab/origin)` → the Keylet **browser extension** fills the field in the agent-driven browser (origin must match the item's URLs, same rules as normal autofill).
  - `type_into_app(grant_id, target)` → OS-level paste/typing into the focused native window (Mac Accessibility / Windows UI Automation), with the clipboard restored and cleared.
  - `run_with_secret(grant_id, command, env_name)` → Keylet launches the command itself with the secret in one env var or stdin; stdout/stderr returned to the agent are **scrubbed** of the secret (exact, base64, URL-encoded forms).
  - `http_request(grant_id, request_template)` → Keylet sends the request, substituting `{{secret}}` in a header/body; the response is scrubbed.
  - `totp_fill(grant_id, ...)` same as fill for 2FA codes.
- No tool returns plaintext. There is deliberately no `get_password`.

## 3. Approval and grants
- Every new grant needs the user at the device: a Keylet prompt showing agent name, item, site, purpose text from the agent, scope; approve with Touch ID / Windows Hello.
- Scopes: one use · for 15 min · for this session · always for this agent+item (revocable). Default: one use.
- Grants are per **agent identity** (the MCP client's pinned key created at connect time, stored in the vault as an encrypted record) — a new agent install must be approved again.
- Settings › Agents lists connected agents, active grants, and an **audit log** (time, agent, item, action, origin), with Revoke and Disconnect. The vault lock revokes session grants.

## 4. Threats
| Threat | Mitigation |
|---|---|
| Prompt-injected agent asks for everything | Per-item approval with purpose; rate limit; "always" grants only per item; suspicious bursts paused. |
| Agent exfiltrates via `fill_in_browser` to an attacker page | Fill only on origins matching the item URLs (same matcher as autofill, never on mismatch). |
| `run_with_secret` command echoes the secret | Output scrubbing; command shown in the approval prompt; scrubbing is defence in depth, not a guarantee — documented. |
| Another local process impersonates the bridge | Owner-only socket, peer PID/code-signature check (as the native-messaging host), paired session key. |
| Agent reads the clipboard | `type_into_app` restores and clears the clipboard immediately; prefers direct typing over paste where possible. |

## 5. Work
1. Core: grant model + audit log records (encrypted, local-only). 2. App: approval UI, Settings › Agents. 3. `keylet-agent` MCP server (Rust, stdio). 4. Extension: fill-by-grant message. 5. Docs + a demo with Claude Code. Security review before release.

## 6. Owner decisions (2026-12-05)
- **v1 tools:** `list_credentials`, `request_access`, `fill_in_browser`, `totp_fill` only. `run_with_secret`, `http_request` and `type_into_app` are deferred (they rely on output scrubbing or OS input permissions); revisit after v1 ships.
- **Grant scopes:** one use · 15 min · this session (until lock). **No "always" grant** in v1.
- Still required before code: the threat-model review of §2–§4 with the reduced tool set.
