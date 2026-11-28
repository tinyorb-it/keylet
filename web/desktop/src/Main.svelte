<script lang="ts">
  import { lock } from "./api.ts";
  import { status } from "./store.ts";
  import Icon from "./Icon.svelte";
  import Onboarding from "./Onboarding.svelte";
  import Unlock from "./Unlock.svelte";
</script>

<main class="shell main-shell" aria-label="Keylet">
  {#if !$status}
    <section class="center" aria-busy="true"><p class="muted">Opening Keylet…</p></section>
  {:else if $status.state === "none"}
    <Onboarding />
  {:else if $status.state === "locked"}
    <Unlock />
  {:else}
    <!-- The full window (Logins, Codes, Trash, editor, Settings) is step 5. -->
    <section class="center">
      <div class="hero-icon"><Icon name="shield" /></div>
      <h1>Your vault is unlocked</h1>
      <p class="muted">The full window arrives soon. Press Ctrl+Shift+Space for the Pocket.</p>
      <button class="secondary" onclick={() => lock()}><Icon name="lock" />Lock</button>
    </section>
  {/if}
</main>
