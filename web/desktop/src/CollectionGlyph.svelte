<script lang="ts">
  // A collection's drawing in its colour: the one coloured symbol of the sidebar, because the person chose it.
  import { collectionColor, collectionIcon } from "./kinds.ts";
  import Icon from "./Icon.svelte";

  let { icon, color, size = 16 }: { icon: string; color: string; size?: number } = $props();
</script>

<span class="coll-glyph" data-color={collectionColor(color)} aria-hidden="true"><Icon name={collectionIcon(icon)} {size} /></span>
