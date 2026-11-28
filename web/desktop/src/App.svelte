<script lang="ts">
  import { onMount } from "svelte";
  import { extPairRespond, onPairRequest, onVaultLocked, onVaultUnlocked } from "./api.ts";
  import { pairRequest, refreshStatus, status } from "./store.ts";
  import Main from "./Main.svelte";
  import Pocket from "./Pocket.svelte";

  let route = $state(location.hash === "#/pocket" ? "pocket" : "main");

  async function answer(accept: boolean) {
    const r = $pairRequest;
    pairRequest.set(null);
    if (r) await extPairRespond(r.id, accept).catch(() => {});
  }

  onMount(() => {
    const onHash = () => (route = location.hash === "#/pocket" ? "pocket" : "main");
    window.addEventListener("hashchange", onHash);
    void refreshStatus();
    const offs = [
      onVaultLocked(() => void refreshStatus()),
      onVaultUnlocked(() => void refreshStatus()),
      onPairRequest((r) => pairRequest.set(r)),
    ];
    return () => {
      window.removeEventListener("hashchange", onHash);
      for (const o of offs) void o.then((f) => f());
    };
  });
</script>

{#if route === "pocket"}
  <Pocket />
{:else}
  <Main />
{/if}

{#if $pairRequest && route === "main"}
  <div class="dialog-wrap">
    <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="pair-t" aria-describedby="pair-d">
      <h1 id="pair-t" class="dlg-title">Connect “{$pairRequest.name}”?</h1>
      <p id="pair-d" class="muted">Check that this code matches the one in the browser. Only connect a browser you opened yourself.</p>
      <p class="sas" aria-label="Code {$pairRequest.sas.split('').join(' ')}">{$pairRequest.sas}</p>
      <div class="confirm-actions">
        <button class="secondary" onclick={() => answer(false)}>Don't connect</button>
        <button class="primary" onclick={() => answer(true)}>Connect</button>
      </div>
    </div>
  </div>
{/if}

{#if !$status}<span class="sr" aria-live="polite">Loading</span>{/if}
