<script lang="ts">
  import { hue, initial } from "./store.ts";
  let { title, size = 32 }: { title: string; size?: number } = $props();
</script>

<span class="mono" style="--hue:{hue(title)}; --s:{size}px" aria-hidden="true">{initial(title)}</span>
