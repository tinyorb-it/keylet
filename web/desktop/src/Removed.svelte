<script lang="ts">
  // The eraser has run (ADR 0008 section 3): this device was removed from the vault and its copy is gone. The one way on
  // is to set Keylet up again (a new vault, or joining one from another device).
  import { removalAck } from "./api.ts";
  import { friendly, refreshStatus } from "./store.ts";
  import Icon from "./Icon.svelte";

  let busy = $state(false);
  let error = $state("");
  let btn = $state<HTMLButtonElement>();

  async function again() {
    busy = true;
    error = "";
    try {
      await removalAck();
      await refreshStatus();
    } catch (e) {
      error = friendly(e);
      busy = false;
    }
  }
  $effect(() => btn?.focus());
</script>

<section class="center" aria-labelledby="rm-h">
  <div class="hero-icon"><Icon name="shield" /></div>
  <h1 id="rm-h">This device was removed from the vault</h1>
  <p class="muted">Another of your devices removed this one, so Keylet erased the vault, its keys and quick unlock from it. Your passwords are still on your other devices.</p>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  <button class="primary" bind:this={btn} disabled={busy} onclick={again}>Set Up Keylet Again</button>
</section>
