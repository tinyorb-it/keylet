<script lang="ts">
  import { status } from "./store.ts";
  import Onboarding from "./Onboarding.svelte";
  import Unlock from "./Unlock.svelte";
  import Window from "./Window.svelte";
</script>

<main class="shell" class:main-shell={$status?.state !== "unlocked"} aria-label="Keylet">
  {#if !$status}
    <section class="center" aria-busy="true"><p class="muted">Opening Keylet…</p></section>
  {:else if $status.state === "none"}
    <Onboarding />
  {:else if $status.state === "locked"}
    <Unlock />
  {:else}
    <Window />
  {/if}
</main>
