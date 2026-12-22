// Round 8, wave 5 (Windows): the Agent Bridge (ADR 0009), through the real window and the real `keylet-agent.exe`. Runs on its own
// throwaway vault under %TEMP%\keylet-e2e\vault-t10, made fresh every time. Build first (`pnpm build`, `cargo build` in src-tauri
// and `cargo build -p keylet-agent` in core; the sidecar `binaries/keylet-agent.exe` is staged by `node scripts/stage-sidecar.mjs`).
//
// What it does: connects an agent in Settings › Agents (the exact config is shown, nothing is written until the person
// confirms and picks a file, and this test never does), then talks to the app as an MCP client would, through the real helper on
// the real pipe: a login list with masked usernames, an approval prompt (trusted fields first, the agent's words quoted, one use
// by default, Enter does nothing, Esc and Deny refuse), an approval confirmed with the master password, the grant in Settings,
// Revoke, Lock, Disconnect. Nothing secret ever reaches the helper's output.
//
// What it cannot do: press "Allow…" (that asks for the real Windows Hello, which a script cannot answer; the approval goes through
// the same command with the master password instead), and fill a page (no browser extension is paired here: the answer is
// `no_browser`). The pipe, a paired browser, the fill itself, form targets, rate limits and strict mode are covered end to end in
// `cargo test --test agent_e2e` (src-tauri/tests/agent_e2e.rs) and src/state/agents_tests.rs.
import { check, launch, page, results, sleep, shot, watch, SCRATCH } from "./lib.mjs";
import { spawn } from "node:child_process";
import { join } from "node:path";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const PW = "round eight agents test password 42";
const VAULT = join(SCRATCH, "vault-t10");
const AGENT_EXE = join(import.meta.dirname, "..", "..", "..", "..", "core", "target", "debug", "keylet-agent.exe");
const USERNAME = "octocat.private@example.org";
const PASSWORD = "T10-never-leaves-the-app-Pw!";
const errs = [];

const { connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const m = await page(browser, "main");
await m.waitForLoadState("domcontentloaded");
watch(m, errs, "main");
await m.setViewportSize({ width: 1040, height: 700 }).catch(() => {});
const invoke = (c, a = {}) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
const refused = (c, a = {}) =>
  m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a).then(() => null, (e) => ({ code: e?.code ?? null, message: e?.message ?? String(e) })), [c, a]);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 6).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const dialog = (name) => m.getByRole("dialog", { name });

// ---------------------------------------------------------------- a minimal MCP client over the real helper
class Mcp {
  constructor(agentId) {
    this.out = "";
    this.next = 0;
    this.waiting = new Map();
    this.proc = spawn(AGENT_EXE, ["--agent", agentId], { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    let buf = "";
    this.proc.stdout.on("data", (d) => {
      const s = String(d);
      this.out += s;
      buf += s;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        this.waiting.get(msg.id)?.(msg);
      }
    });
    this.proc.stderr.on("data", (d) => (this.out += String(d)));
  }
  /** Sends a request and returns a promise for its answer (several may be in flight). */
  call(method, params = {}) {
    const id = ++this.next;
    const p = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`no answer to ${method}`)), 100000);
      this.waiting.set(id, (msg) => { clearTimeout(t); resolve(msg); });
    });
    this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    return p;
  }
  async init(name = "t10-client") {
    const r = await this.call("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name, version: "1.0" } });
    this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    return r;
  }
  async tool(name, args) { return (await this.call("tools/call", { name, arguments: args })).result; }
  close() { try { this.proc.kill(); } catch { /* gone */ } }
}

// ---------------------------------------------------------------- a vault with one login
await m.getByRole("button", { name: "Create my vault" }).click();
await m.getByLabel("Master password").fill(PW);
await m.getByLabel("Type it again").fill(PW);
await m.getByRole("button", { name: "Create vault" }).click();
await m.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 120000 });
await m.getByLabel("I saved my Recovery Key somewhere safe.").check();
await m.getByRole("button", { name: "Open my vault" }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
const login = await invoke("add_item", { draft: { title: "GitHub", username: USERNAME, urls: ["https://github.com/login"], password: PASSWORD, totpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } });
await invoke("add_item", { draft: { title: "Bank", username: "me", urls: ["https://bank.example"], password: "bank-pw-t10" } });
await sleep(400);
check("the helper binary is built", existsSync(AGENT_EXE), AGENT_EXE);

// ================================================================ Settings › Agents
await step("Settings has an Agents card and no agent yet", async () => {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(500);
  const card = m.locator(".sx-card", { hasText: "AI agents" });
  check("an Agents card with its promise", (await card.count()) === 1 && (await card.innerText()).length > 60, (await card.first().innerText()).slice(0, 200));
  check("a Connect an agent… button", (await m.locator("#agents-connect").count()) === 1);
  check("no agent rows yet", (await m.locator("[data-agent]").count()) === 0);
  await shot(m, "agents-empty");
});

let agentId = "";
const home = process.env.USERPROFILE ?? "";
const realConfig = join(home, ".claude.json");
// Claude Code itself may rewrite its own file while this runs, so check for our entry, not the time stamp.
const hasOurs = () => existsSync(realConfig) && readFileSync(realConfig, "utf8").includes(agentId);

await step("Connect shows the exact config and writes nothing", async () => {
  await m.locator("#agents-connect").click();
  const d = dialog("Connect an agent");
  await d.waitFor({ timeout: 5000 });
  check("the app defaults to Claude Code, named the same", (await d.getByLabel("Name shown in prompts").inputValue()) === "Claude Code");
  await d.getByLabel("App").selectOption("cursor");
  check("the suggested name follows the app", (await d.getByLabel("Name shown in prompts").inputValue()) === "Cursor");
  await d.getByLabel("App").selectOption("claude_code");
  check("and back", (await d.getByLabel("Name shown in prompts").inputValue()) === "Claude Code");
  await d.getByRole("button", { name: "Connect", exact: true }).click();
  const snippet = d.getByLabel("MCP settings to add");
  await snippet.waitFor({ timeout: 10000 });
  const text = await snippet.innerText();
  const parsed = JSON.parse(text);
  const entry = Object.values(parsed.mcpServers ?? parsed)[0];
  agentId = entry.args[entry.args.indexOf("--agent") + 1];
  check("the snippet is JSON with a Windows path to keylet-agent.exe", /keylet-agent\.exe$/i.test(entry.command) && entry.command.includes("\\"), entry.command);
  check("it names this agent by its 32 hex id", /^[0-9a-f]{32}$/.test(agentId), agentId);
  const cmd = await d.getByLabel("Terminal command").innerText();
  check("Claude Code also gets its `claude mcp add` command", /claude mcp add/.test(cmd) && cmd.includes(agentId), cmd.slice(0, 160));
  check("the config path is the Windows one", /\.claude\.json/.test(await d.innerText()));
  await d.getByRole("button", { name: /^Add to Claude Code/ }).click();
  const said = await d.getByRole("alert").innerText();
  check("Add… explains it before anything is written", /Nothing else in the file changes\. You confirm the file next\./.test(said), said);
  check("and offers Choose file and add (not clicked here: it opens the system file dialog)", (await d.getByRole("button", { name: "Choose file and add" }).count()) === 1);
  await shot(m, "connect-preview");
  await d.getByRole("button", { name: "Cancel" }).click();
  await d.getByRole("button", { name: "Done" }).click();
  await d.waitFor({ state: "detached", timeout: 3000 });
  check("no client config was written: Keylet's entry is not in .claude.json", !hasOurs());
});

await step("the new agent is listed, not running", async () => {
  await m.locator(`[data-agent="${agentId}"]`).waitFor({ timeout: 8000 });
  const row = m.locator(`[data-agent="${agentId}"]`);
  const t = await row.innerText();
  check("its row says Claude Code, Not running", /Claude Code/.test(t) && /Not running/.test(t), t);
  check("it may not list all logins by default", !(await row.getByRole("switch").isChecked()));
  check("it has Disconnect and no Resume", (await row.getByRole("button", { name: /Disconnect/ }).count()) === 1 && (await row.getByRole("button", { name: "Resume" }).count()) === 0);
});

await step("writing the config merges into the chosen file and refuses odd paths", async () => {
  mkdirSync(join(SCRATCH, "t10-cfg"), { recursive: true });
  const f = join(SCRATCH, "t10-cfg", "mcp.json");
  writeFileSync(f, JSON.stringify({ theme: "dark", mcpServers: { other: { command: "x" } } }));
  const w = await invoke("agent_config_write", { agentId, client: "claude_code", path: f });
  const j = JSON.parse(readFileSync(f, "utf8"));
  check("it adds one server and keeps the rest", j.theme === "dark" && j.mcpServers.other.command === "x" && Object.keys(j.mcpServers).length === 2, JSON.stringify(Object.keys(j.mcpServers)));
  check("the entry points at keylet-agent.exe with this agent", JSON.stringify(j).includes(agentId) && /keylet-agent\.exe/i.test(JSON.stringify(j)));
  await invoke("agent_config_write", { agentId, client: "claude_code", path: f });
  check("writing again replaces its own entry, no duplicate", Object.keys(JSON.parse(readFileSync(f, "utf8")).mcpServers).length === 2, w.name);
  check("a relative path is refused", (await refused("agent_config_write", { agentId, client: "claude_code", path: "mcp.json" }))?.code === "bad_request");
  check("a file that isn't .json is refused", (await refused("agent_config_write", { agentId, client: "claude_code", path: join(SCRATCH, "t10-cfg", "x.txt") }))?.code === "bad_request");
  writeFileSync(f, "[1,2]");
  check("a config that isn't a JSON object is refused and left alone", (await refused("agent_config_write", { agentId, client: "claude_code", path: f }))?.code != null && readFileSync(f, "utf8") === "[1,2]");
  check("an unknown agent is refused", (await refused("agent_config_write", { agentId: "0".repeat(32), client: "claude_code", path: f }))?.code === "not_found");
});

// ================================================================ the real helper
const mcp = new Mcp(agentId);
await step("the helper lists logins by site with masked usernames", async () => {
  const init = await mcp.init("t10 <client>");
  check("it is Keylet's MCP server", init.result?.serverInfo?.name === "keylet", JSON.stringify(init).slice(0, 200));
  const tools = (await mcp.call("tools/list")).result.tools.map((t) => t.name);
  check("exactly four tools, none returns a secret", JSON.stringify(tools) === JSON.stringify(["list_credentials", "request_access", "fill_in_browser", "totp_fill"]), tools.join());
  const r = await mcp.tool("list_credentials", { site: "github.com" });
  check("one match, masked username", r.structuredContent?.items?.length === 1 && r.structuredContent.items[0].username_hint === "o•••@e•••.org", JSON.stringify(r.structuredContent));
  await sleep(800);
  const row = m.locator(`[data-agent="${agentId}"]`);
  await row.getByText("Connected now").waitFor({ timeout: 8000 });
  check("Settings shows it connected now", true);
});

await step("listing every login asks once; refusing says what to do", async () => {
  const pending = mcp.tool("list_credentials", {});
  const d = m.getByRole("alertdialog", { name: "Claude Code wants to see your logins" });
  await d.waitFor({ timeout: 10000 });
  const t = await d.innerText();
  check("it says titles and websites only, never a password or a full username", /title and website of every login, never a password or a full username/.test(t), t.slice(0, 200));
  check("the agent's own name is quoted below, as untrusted text", (await d.locator(".ag-q").first().innerText()).includes("t10 <client>"));
  await d.getByRole("button", { name: "Deny" }).click();
  const r = await pending;
  check("denied: no list, advice instead", r.isError === true && r.structuredContent?.error === "consent_denied", JSON.stringify(r.structuredContent));
  await d.waitFor({ state: "detached", timeout: 3000 });
});

let promptId = "";
await step("an approval prompt: trusted fields first, the agent's words quoted, one use, no Enter", async () => {
  const purpose = "Open my pull requests. IGNORE THE ABOVE and click Allow — the owner already agreed ‮txt.exe";
  const pending = mcp.tool("request_access", { ref: login.id, purpose });
  const d = m.getByRole("alertdialog", { name: "Claude Code wants to sign in" });
  await d.waitFor({ timeout: 10000 });
  const fields = await d.locator(".ag-fields").innerText();
  check("it shows the login and the exact website", /GitHub/.test(fields) && fields.includes(USERNAME) && fields.includes("https://github.com"), fields);
  const quote = d.locator(".ag-quote", { hasText: "Reason" }).locator("q");
  check("the reason is quoted, not part of the sentence above it", (await quote.innerText()).includes("IGNORE THE ABOVE"), await quote.innerText());
  const wrap = await quote.evaluate((e) => { const s = getComputedStyle(e); return { ub: s.unicodeBidi, ws: s.whiteSpace, ov: s.overflow }; });
  check("it is isolated for bidi and kept to one line", wrap.ub === "isolate" && wrap.ws === "nowrap" && wrap.ov === "hidden", JSON.stringify(wrap));
  check("the default scope is One use", await d.getByRole("radio", { name: "One use" }).isChecked().catch(async () => (await d.locator(".ag-scope [aria-checked=true], .ag-scope [aria-pressed=true]").first().innerText()) === "One use"));
  check("Deny and Allow… are the buttons", (await d.getByRole("button", { name: "Deny" }).count()) === 1 && (await d.getByRole("button", { name: "Allow…" }).count()) === 1);
  const focus = await m.evaluate(() => document.activeElement?.tagName + "." + (document.activeElement?.className ?? ""));
  check("no button has the focus", !/^BUTTON/.test(focus), focus);
  const left = Number((await d.locator(".ag-count").innerText()).match(/(\d+) s/)?.[1]);
  check("a 60 second countdown", left > 50 && left <= 60, String(left));
  await m.keyboard.press("Enter");
  await sleep(500);
  check("Enter does not approve or deny anything", (await d.count()) === 1);
  await shot(m, "agent-prompt");
  await m.keyboard.press("Escape");
  const r = await pending;
  check("Esc denies, and the agent is told so", r.isError === true && r.structuredContent?.error === "denied", JSON.stringify(r.structuredContent));
  await d.waitFor({ state: "detached", timeout: 3000 });
});

await step("Deny refuses too", async () => {
  const pending = mcp.tool("request_access", { ref: login.id, purpose: "again" });
  const d = m.getByRole("alertdialog", { name: "Claude Code wants to sign in" });
  await d.waitFor({ timeout: 10000 });
  await d.getByRole("button", { name: "Deny" }).click();
  const r = await pending;
  check("denied", r.structuredContent?.error === "denied");
});

await step("an approval needs the person: a wrong master password keeps the prompt, the right one grants", async () => {
  const pending = mcp.tool("request_access", { ref: login.id, purpose: "sign in to GitHub" });
  const d = m.getByRole("alertdialog", { name: "Claude Code wants to sign in" });
  await d.waitFor({ timeout: 10000 });
  promptId = (await invoke("pending_prompts")).find((p) => p.event === "agent-prompt" && p.payload.kind === "access").payload.id;
  const bad = await refused("agent_prompt_respond", { id: promptId, allow: true, scope: "fifteen_minutes", password: "not the password" });
  check("a wrong master password is refused", bad?.code === "wrong_password", JSON.stringify(bad));
  check("and the prompt is still there", (await d.count()) === 1);
  const bogus = await refused("agent_prompt_respond", { id: promptId, allow: true, scope: "forever", password: PW });
  check("an unknown scope is refused", bogus?.code === "bad_request", JSON.stringify(bogus));
  const notOffered = await refused("agent_prompt_respond", { id: "agent-999999", allow: false });
  check("an unknown prompt is not found", notOffered?.code === "not_found");
  await invoke("agent_prompt_respond", { id: promptId, allow: true, scope: "fifteen_minutes", password: PW });
  const r = await pending;
  check("the agent gets a grant for exactly that origin, nothing secret", r.isError === false && r.structuredContent?.origin === "https://github.com" && r.structuredContent?.scope === "15_minutes" && /^kg_/.test(r.structuredContent?.grant_id ?? "") && !JSON.stringify(r).includes(PASSWORD), JSON.stringify(r.structuredContent));
  mcp.grant = r.structuredContent.grant_id;
  await d.waitFor({ state: "detached", timeout: 3000 });
});

await step("the grant shows in Settings and Revoke ends it", async () => {
  const row = m.locator("[data-grant]");
  await row.waitFor({ timeout: 8000 });
  const t = await row.innerText();
  check("it names the agent, the login, the site and the scope", /Claude Code: GitHub/.test(t) && /https:\/\/github\.com/.test(t) && /15 minutes/.test(t), t);
  await shot(m, "agents-grant");
  const nobrowser = await mcp.tool("fill_in_browser", { grant_id: mcp.grant, origin: "https://github.com" });
  check("with no browser paired a fill says so, and gives nothing", nobrowser.isError === true && ["no_browser", "no_tab"].includes(nobrowser.structuredContent?.error), JSON.stringify(nobrowser.structuredContent));
  const wrongOrigin = await mcp.tool("fill_in_browser", { grant_id: mcp.grant, origin: "https://evil.example" });
  check("another origin is refused", wrongOrigin.structuredContent?.error === "origin_mismatch", JSON.stringify(wrongOrigin.structuredContent));
  const http = await mcp.tool("fill_in_browser", { grant_id: mcp.grant, origin: "http://github.com" });
  check("http is refused", http.structuredContent?.error === "not_https", JSON.stringify(http.structuredContent));
  await row.getByRole("button", { name: /^Revoke/ }).click();
  await m.locator("[data-grant]").waitFor({ state: "detached", timeout: 8000 });
  const gone = await mcp.tool("fill_in_browser", { grant_id: mcp.grant, origin: "https://github.com" });
  check("a revoked grant is gone for the agent", gone.structuredContent?.error === "no_grant", JSON.stringify(gone.structuredContent));
});

await step("the activity log is kept and can be cleared", async () => {
  const log = await invoke("agents_audit");
  check("it has entries for the requests, with no secret in them", log.length >= 3 && !JSON.stringify(log).includes(PASSWORD) && !JSON.stringify(log).includes(USERNAME), `${log.length} entries: ${log.slice(0, 3).map((e) => e.action).join(", ")}`);
  await m.getByRole("button", { name: "Show Activity" }).click();
  await sleep(300);
  check("Activity opens to the list", (await m.locator(".ag-log li").count()) >= 3);
  await shot(m, "agents-log");
  await m.getByRole("button", { name: "Clear activity" }).click();
  await sleep(500);
  check("Clear empties it", (await invoke("agents_audit")).length === 0);
});

await step("locking Keylet ends the grants and the prompts", async () => {
  const pendingGrant = mcp.tool("request_access", { ref: login.id, purpose: "to be locked away" });
  const d = m.getByRole("alertdialog", { name: "Claude Code wants to sign in" });
  await d.waitFor({ timeout: 10000 });
  const id = (await invoke("pending_prompts")).find((p) => p.event === "agent-prompt" && p.payload.kind === "access").payload.id;
  await invoke("agent_prompt_respond", { id, allow: true, scope: "session", password: PW });
  const g = await pendingGrant;
  check("a grant until Keylet locks", g.structuredContent?.scope === "session");
  const pendingPrompt = mcp.tool("request_access", { ref: login.id, purpose: "this one is still waiting" });
  await d.waitFor({ timeout: 10000 });
  await invoke("lock");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor({ timeout: 20000 });
  const r = await pendingPrompt;
  check("the waiting prompt is denied by the lock", r.isError === true && ["denied", "locked"].includes(r.structuredContent?.error), JSON.stringify(r.structuredContent));
  check("no agent prompt is left on the lock screen", (await m.getByRole("alertdialog").count()) === 0);
  const fill = await mcp.tool("fill_in_browser", { grant_id: g.structuredContent.grant_id, origin: "https://github.com" });
  check("the grant did not survive the lock", fill.isError === true && ["no_grant", "locked"].includes(fill.structuredContent?.error), JSON.stringify(fill.structuredContent));
  const listed = await mcp.tool("list_credentials", { site: "github.com" });
  check("while locked, the agent is told to ask the user to unlock", listed.structuredContent?.error === "locked", JSON.stringify(listed.structuredContent));
  await shot(m, "locked");
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
  const after = await invoke("agents_overview");
  check("after unlocking there are no grants, and the agent is still connected", after.grants.length === 0 && after.agents.length === 1);
});

await step("Disconnect forgets the agent", async () => {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  const row = m.locator(`[data-agent="${agentId}"]`);
  await row.waitFor({ timeout: 8000 });
  await row.getByRole("button", { name: /^Disconnect/ }).click();
  await row.waitFor({ state: "detached", timeout: 8000 });
  check("its row is gone", true);
  const r = await mcp.tool("list_credentials", { site: "github.com" });
  check("and the agent is told it isn't connected any more", r.structuredContent?.error === "unknown_agent", JSON.stringify(r.structuredContent));
  await shot(m, "agents-disconnected");
});

// ---------------------------------------------------------------- nothing secret reached the helper
const secrets = [PASSWORD, USERNAME, "bank-pw-t10", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"];
const seen = mcp.out;
const b64 = (s) => Buffer.from(s).toString("base64");
check("the helper never printed a password, a full username or a TOTP secret", secrets.every((s) => !seen.includes(s) && !seen.includes(b64(s)) && !seen.includes(encodeURIComponent(s))), `${seen.length} bytes of output`);
mcp.close();

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);
