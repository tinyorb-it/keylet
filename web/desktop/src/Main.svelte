<script lang="ts">
  import { onboarding, status } from "./store.ts";
  import Onboarding from "./Onboarding.svelte";
  import Removed from "./Removed.svelte";
  import Unlock from "./Unlock.svelte";
  import Window from "./Window.svelte";
  import Caption, { customTitleBar, dragRegion } from "./Caption.svelte";
</script>

<Caption />
{#if customTitleBar && !($status?.state === "unlocked" && !$onboarding)}
  <!-- Onboarding and unlock have no toolbar: this strip is their title bar (drag, double-click). -->
  <div class="title-strip" use:dragRegion></div>
{/if}

<main class="shell" class:main-shell={$status?.state !== "unlocked" || $onboarding} aria-label="Keylet">
  {#if !$status}
    <section class="center" aria-busy="true"><p class="muted">Opening Keylet…</p></section>
  {:else if $status.state === "removed"}
    <Removed />
  {:else if $status.state === "none" || $onboarding}
    <Onboarding />
  {:else if $status.state === "locked"}
    <Unlock />
  {:else}
    <Window />
  {/if}
</main>
