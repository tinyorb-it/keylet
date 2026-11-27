<script lang="ts">
  import { onMount } from "svelte";
  import { ClientError, onState, popup } from "./client.ts";
  import type { ActiveTabMatches, UiState } from "./types.ts";

  let ui = $state<UiState | null>(null);
  let matches = $state<ActiveTabMatches | null>(null);
  let error = $state("");

  async function loadMatches() {
    matches = null;
    if (ui?.phase !== "ready") return;
    try {
      matches = await popup.matchesForActiveTab();
    } catch (e) {
      error = e instanceof ClientError ? e.code : "error";
    }
  }
  async function act(fn: () => Promise<unknown>) {
    error = "";
    try {
      await fn();
    } catch (e) {
      error = e instanceof ClientError ? e.code : "error";
    }
  }
  onMount(() => {
    const off = onState((s) => {
      const was = ui?.phase;
      ui = s;
      if (s.phase === "ready" && was !== "ready") void loadMatches();
    });
    act(async () => {
      ui = await popup.getState();
      await loadMatches();
    });
    return off;
  });
</script>

<main>
  <h1>Keylet</h1>
  {#if !ui}
    <p>Connecting…</p>
  {:else if ui.phase === "noapp"}
    <p>Keylet is not running.</p>
    <button onclick={() => act(popup.launchApp)}>Open Keylet</button>
  {:else if ui.phase === "unpaired"}
    <p>Connect this browser to Keylet.</p>
    <button onclick={() => act(popup.pair)}>Connect</button>
    {#if ui.pairError}<p class="err">Pairing failed: {ui.pairError}</p>{/if}
  {:else if ui.phase === "pairing"}
    <p>Confirm in Keylet. It should show:</p>
    <p class="sas">{ui.sas ?? "…"}</p>
  {:else if ui.phase === "locked"}
    <p>Keylet is locked.</p>
    <button onclick={() => act(popup.unlock)}>Unlock</button>
  {:else}
    {#if matches?.origin && !matches.secure}<p class="err">Not secure</p>{/if}
    {#if matches && matches.items.length}
      <ul>
        {#each matches.items as item (item.id)}
          <li>
            <span>{item.title} <small>{item.username}</small></span>
            <button onclick={() => act(() => popup.fillActiveTab(item.id))}>Fill</button>
          </li>
        {/each}
      </ul>
    {:else}
      <p>No logins for this site.</p>
    {/if}
  {/if}
  {#if error}<p class="err">{error}</p>{/if}
</main>

<style>
  main { min-width: 280px; padding: 16px; background: var(--tuck-paper); color: var(--tuck-ink); font: 14px/1.4 var(--tuck-font-ui); }
  h1 { margin: 0 0 8px; font-size: 15px; }
  ul { list-style: none; margin: 0; padding: 0; }
  li { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 6px 0; }
  small { color: var(--tuck-ink-2); }
  .sas { font-size: 24px; font-variant-numeric: tabular-nums; }
  .err { color: var(--tuck-danger); }
</style>
