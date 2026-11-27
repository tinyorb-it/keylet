<script lang="ts">
  import { onMount } from "svelte";
  import { ClientError, menu } from "./client.ts";
  import type { MatchItem } from "./types.ts";

  const token = menu.token();
  let items = $state<MatchItem[]>([]);
  let error = $state("");
  onMount(async () => {
    try {
      items = (await menu.matches(token)).items;
    } catch (e) {
      error = e instanceof ClientError ? e.code : "error";
    }
  });
</script>

<main>
  {#if error}
    <p>{error}</p>
  {:else}
    {#each items as item (item.id)}
      <button onclick={() => menu.fill(token, item.id)}>{item.title} · {item.username}</button>
    {:else}
      <p>No logins</p>
    {/each}
  {/if}
</main>

<style>
  main { padding: 8px; background: var(--tuck-paper); color: var(--tuck-ink); font: 13px/1.4 var(--tuck-font-ui); }
  button { display: block; width: 100%; text-align: left; }
</style>
