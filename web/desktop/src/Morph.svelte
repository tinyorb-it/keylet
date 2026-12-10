<script lang="ts">
  // An icon that crossfades into another (copy to check, star to filled star): DESIGN.md "Copy
  // morph", 150 ms ease-out on opacity, scale .8 and a 2 px blur. Both icons are always in the
  // button, stacked, so nothing changes size. Reduce Motion and keyboard changes are instant (CSS).
  import Icon from "./Icon.svelte";
  let { a, b, on, size = 16 }: { a: string; b: string; on: boolean; size?: number } = $props();
</script>

<span class="swap" class:on style="--w:{size}px;--h:{size}px" aria-hidden="true">
  <span class="sw-a"><Icon name={a} {size} /></span>
  <span class="sw-b"><Icon name={b} {size} /></span>
</span>
