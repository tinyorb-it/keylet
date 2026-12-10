# Keylet for AI agents

Keylet's tools never give an agent a password, but an agent that controls your browser or has a shell on your account can still read a password Keylet fills.

The Agent Bridge (ADR 0009) lets an AI agent sign in to a website with one of your logins, after you approve it. Claude Code, Claude Desktop and Cursor are supported. The agent asks Keylet; Keylet asks you; the Keylet browser extension fills the form. No Keylet tool returns a password, a one-time code or a full username.

## Connect an agent (Mac)
1. Open Keylet › Settings › Agents › **Connect an Agent…**
2. Pick the app (Claude Code, Claude Desktop or Cursor) and the name you want to see in prompts. Click **Connect**.
3. Keylet shows the exact MCP config. Either:
   - copy it into the app's config yourself, or
   - click **Add to …**: Keylet asks first, then opens the file in a save panel, adds its own entry and keeps everything else in the file.
4. For Claude Code you can instead run the command Keylet shows:
   ```
   claude mcp add --scope user keylet -- "/Applications/Keylet.app/Contents/Helpers/keylet-agent" --agent <id>
   ```
5. Restart the agent app.

The agent needs a browser with the Keylet extension paired. The sign-in page must be the active tab.

## Connect an agent (Windows)
The same steps in Keylet › Settings › Agents. The helper is `keylet-agent.exe`, next to Keylet.exe, and Keylet shows these config files:
- Claude Code: `%USERPROFILE%\.claude.json` (or run the `claude mcp add` command Keylet shows)
- Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`
- Cursor: `%USERPROFILE%\.cursor\mcp.json`

On Windows, "Touch ID" below is Windows Hello. Keylet asks Windows Hello, or your master password when Hello isn't set up or you decline it.

## What the agent can do
- **`list_credentials`**
  - With `site`, it lists the logins for that site.
  - It can list every login's title and site only after you allow that once per connection, or turn on "May list all logins" for that agent.
- **`request_access(ref, purpose)`** opens a prompt on your Mac. The prompt shows:
  - the agent's name;
  - the login;
  - the exact website;
  - how long the grant lasts: one use, 15 minutes, or until Keylet locks;
  - the purpose the agent wrote (shown in quotes, because the agent wrote it).

  Allow needs Touch ID, or your master password. Without an answer it is denied after 60 seconds.
- **`fill_in_browser(grant_id, origin)`** fills the login into the top page of the active tab on exactly that origin. It only works on https, and only for a form that sends the password to the same site by POST.
- **`totp_fill(grant_id, origin)`** fills the one-time code. The grant must include the code.

Every fill shows a notification and goes in Settings › Agents › Activity, which is stored encrypted on this Mac only.

## Limits
- At most 3 prompts can wait at once.
- After 10 prompts in an hour the agent is paused until you resume it.
- At most 3 fills per site every 10 minutes, so an agent can't lock your account.
- Locking Keylet ends every grant.

## Strict mode
If the browser was started for automation (a debugging port, `--enable-automation`, headless, or an unpacked extension on the command line), every agent fill into it needs Touch ID, each time.

## The honest limit
An agent that drives your browser can run script in the page and read a field after Keylet fills it. An agent with a shell can read your browser's files. Keylet keeps passwords out of the agent's tools and transcripts, and asks you before every use. It can't stop an agent that goes looking. For a real boundary, run agents in a sandbox that can't read your browser profile or Keylet's folder (ADR 0012).
