<script lang="ts">
  import { onMount } from "svelte";
  import { savebar } from "./client.ts";
  import type { SaveInfo } from "./types.ts";

  const token = savebar.token();
  let info = $state<SaveInfo | null>(null);
  onMount(async () => {
    try {
      info = await savebar.info(token);
    } catch {
      /* token expired */
    }
  });
</script>

<main>
  {#if info}
    <span>{info.state === "new" ? "Save" : "Update"} {info.username} for {info.host} in Keylet?</span>
    <button onclick={() => savebar.commit(token)}>{info.state === "new" ? "Save" : "Update"}</button>
    <button onclick={() => savebar.dismiss(token)}>Not now</button>
  {/if}
</main>

<style>
  main { display: flex; gap: 8px; align-items: center; padding: 8px 12px; background: var(--tuck-paper); color: var(--tuck-ink); font: 13px/1.4 var(--tuck-font-ui); }
</style>
