<script lang="ts">
  // A titled group: a Fill card whose rows are split by an inset hairline (DESIGN.md "Settings (Mac
  // reference)"). The title is sentence case, Soft Ink, 12 in from the card edge.
  import type { Snippet } from "svelte";
  let { title, children }: { title: string; children: Snippet } = $props();
  const id = $props.id();
</script>

<section class="sx-card" aria-labelledby="{id}-h">
  <h3 class="sx-h" id="{id}-h">{title}</h3>
  <div class="sx-block">{@render children()}</div>
</section>
