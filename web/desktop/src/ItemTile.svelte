<script lang="ts">
  // The tile of any item: a login keeps its site icon or letter; a note, card, identity or SSH key
  // shows its kind's drawing on a hue from the monogram palette (the Mac's KindTile).
  import type { ItemKind } from "./api.ts";
  import { kindInfo } from "./kinds.ts";
  import Icon from "./Icon.svelte";
  import Mono from "./Mono.svelte";

  let { kind, title, host = null, size = 28 }: { kind: ItemKind; title: string; host?: string | null; size?: number } = $props();
</script>

{#if kind === "login"}
  <Mono {title} {host} {size} />
{:else}
  <span class="mono kind-tile" data-kind={kind} style="--s:{size}px" aria-hidden="true"><Icon name={kindInfo(kind).icon} size={Math.round(size * 0.5)} /></span>
{/if}
