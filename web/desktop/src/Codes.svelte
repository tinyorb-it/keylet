<script lang="ts">
  import { onMount } from "svelte";
  import { copyField, totpCodes, type TotpCode } from "./api.ts";
  import { friendly, groupCode } from "./store.ts";
  import Icon from "./Icon.svelte";
  import Mono from "./Mono.svelte";
  import Ring from "./Ring.svelte";

  let codes = $state<TotpCode[]>([]);
  let loaded = $state(false);
  let error = $state("");
  let copied = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function refresh() {
    try {
      codes = await totpCodes();
      error = "";
    } catch (e) {
      error = friendly(e);
    }
    loaded = true;
  }
  async function copy(id: string) {
    try {
      await copyField(id, "totp");
      copied = id;
      clearTimeout(timer);
      timer = setTimeout(() => (copied = null), 1600);
    } catch (e) {
      error = friendly(e);
    }
  }
  onMount(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 1000);
    return () => (clearInterval(t), clearTimeout(timer));
  });
</script>

<section class="codes-view" aria-label="Codes">
  <header class="pane-head"><h2 class="dlg-title">Codes</h2></header>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  {#if loaded && codes.length === 0 && !error}
    <div class="empty">
      <p class="empty-title">No codes yet</p>
      <p class="muted">Add a one-time code to a login and it shows up here.</p>
    </div>
  {:else}
    <ul class="code-grid">
      {#each codes as c (c.itemId)}
        <li>
          <button class="code-tile" onclick={() => copy(c.itemId)} aria-label="Copy code for {c.title}">
            <Mono title={c.title} size={32} />
            <span class="ct-text"><span class="row-title trunc">{c.title}</span><span class="code">{groupCode(c.code)}</span></span>
            <Ring remaining={c.remaining} period={c.period} />
            <span class="ct-copy" class:done={copied === c.itemId}><Icon name={copied === c.itemId ? "check" : "copy"} /></span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</section>
