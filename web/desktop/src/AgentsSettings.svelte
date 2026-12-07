<script lang="ts">
  // Settings › Agents (ADR 0009 section 8): connect an agent, see what it may do right now, revoke a grant,
  // disconnect it, let a paused one ask again, and read the encrypted activity log. The same rows as the Mac's.
  import { onMount } from "svelte";
  import {
    agentClearLog, agentDisconnect, agentResume, agentRevoke, agentSetMayListAll, agentsAudit, agentsOverview, onAgentsChanged,
    type AgentAudit, type AgentGrant, type AgentInfo, type AgentsOverview, type AgentScopeId,
  } from "./api.ts";
  import { friendly } from "./store.ts";
  import ConnectAgent from "./ConnectAgent.svelte";
  import SettingsCard from "./SettingsCard.svelte";
  import SettingsRow from "./SettingsRow.svelte";

  let { onerror }: { onerror: (message: string) => void } = $props();

  let o = $state<AgentsOverview | null>(null);
  let log = $state<AgentAudit[]>([]);
  let connecting = $state(false);
  let logOpen = $state(false);

  const SCOPE_WORDS: Record<AgentScopeId, string> = { one_use: "one use", fifteen_minutes: "15 minutes", session: "until Keylet locks" };

  async function refresh() {
    try {
      const [ov, l] = await Promise.all([agentsOverview(), agentsAudit().catch(() => [])]);
      o = ov;
      log = l;
    } catch {
      // Locked, or no vault: there is nothing to show.
      o = null;
    }
  }
  async function act(fn: () => Promise<void>) {
    try {
      await fn();
    } catch (e) {
      onerror(friendly(e));
    }
    await refresh();
  }
  const status = (a: AgentInfo) => (a.paused ? "Paused: it asked too often. Resume to let it ask again." : a.connected ? "Connected now" : "Not running");
  const grantWhat = (g: AgentGrant) => (g.totp ? (g.password ? "login and code" : "code") : "login");
  const when = (ms: number) => new Date(ms).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const logDetail = $derived(log.length === 0 ? "Nothing yet." : `${log.length} ${log.length === 1 ? "entry" : "entries"}, kept on this PC, encrypted.`);

  onMount(() => {
    void refresh();
    const off = onAgentsChanged(() => void refresh());
    // Grants expire and connections come and go: keep the page current while it is open.
    const t = setInterval(() => void refresh(), 5000);
    return () => {
      clearInterval(t);
      void off.then((f) => f());
    };
  });
</script>

{#if o}
  <SettingsCard title="Agents">
    <SettingsRow icon="spark" hue="indigo" title="AI agents" detail={o.promise} data-testid="agents-row">
      {#snippet trailing()}
        <button type="button" class="secondary small" id="agents-connect" onclick={() => (connecting = true)}>Connect an agent…</button>
      {/snippet}
    </SettingsRow>
    {#each o.agents as a (a.id)}
      <SettingsRow icon="terminal" hue="purple" title={a.label} detail={status(a)} warn={a.paused} data-agent={a.id}>
        {#snippet trailing()}
          <div class="ag-trail">
            <label class="ag-may" title="Without this, the agent must name a site, or ask once per connection.">
              <span class="switch"><input type="checkbox" role="switch" checked={a.mayListAll} aria-label="{a.label} may list all logins"
                onchange={(e) => act(() => agentSetMayListAll(a.id, e.currentTarget.checked))} /><span class="sw-track" aria-hidden="true"></span></span>
              <span>May list all logins</span>
            </label>
            {#if a.paused}<button type="button" class="secondary small" data-act="resume" onclick={() => act(() => agentResume(a.id))}>Resume</button>{/if}
            <button type="button" class="secondary small danger" data-act="disconnect" aria-label="Disconnect {a.label}" onclick={() => act(() => agentDisconnect(a.id))}>Disconnect</button>
          </div>
        {/snippet}
      </SettingsRow>
    {/each}
    {#each o.grants as g (g.id)}
      <SettingsRow icon="shield-check" hue="green" title="{g.agentLabel}: {g.itemTitle}" detail="{g.origin} · {grantWhat(g)} · {SCOPE_WORDS[g.scope]}" data-grant={g.id}>
        {#snippet trailing()}
          <button type="button" class="secondary small danger" data-act="revoke" aria-label="Revoke {g.agentLabel} on {g.itemTitle}" onclick={() => act(() => agentRevoke(g.id))}>Revoke</button>
        {/snippet}
      </SettingsRow>
    {/each}
    <SettingsRow icon="history" hue="teal" title="Activity" detail={logDetail} disclose bind:expanded={logOpen}>
      {#snippet drawer()}
        {#if log.length}
          <ul class="ag-log">
            {#each log.slice(0, 100) as e, i (i)}
              <li><span class="ag-when">{when(e.atMs)}</span><span class="trunc">{[e.agentLabel, e.action, e.itemTitle, e.origin].filter(Boolean).join(" · ")}</span></li>
            {/each}
          </ul>
          <div class="sx-actions"><button type="button" class="secondary small" onclick={() => act(agentClearLog)}>Clear activity</button></div>
        {/if}
      {/snippet}
    </SettingsRow>
  </SettingsCard>
{/if}

{#if connecting}
  <ConnectAgent onclose={() => { connecting = false; void refresh(); }} />
{/if}
