<script lang="ts">
  // The strength meter, as on the Mac (StrengthMeter): four capsules and a word. The colour is
  // never alone: the word and the number of filled capsules say the same.
  import type { Strength } from "./api.ts";
  let { strength }: { strength: Strength | null } = $props();
  const level = $derived(strength ? Math.max(1, strength.score) : 0);
  const tone = $derived(!strength ? "" : strength.score < 2 ? "bad" : strength.score === 2 ? "mid" : "good");
</script>

<div class="strength {tone}" role="img" aria-label="Strength: {strength?.label ?? 'none yet'}">
  <span class="st-bars" aria-hidden="true">
    {#each [1, 2, 3, 4] as i}<span class="st-bar" class:on={i <= level}></span>{/each}
  </span>
  <span class="st-word" aria-hidden="true">{strength?.label ?? " "}</span>
</div>
