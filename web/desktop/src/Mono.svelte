<script lang="ts">
  // A login's tile: the website's own icon when there is one (Settings › Show website icons), else
  // the coloured monogram, as on the Mac. The colour keys on the site, then the title (Monogram).
  import { hue, iconFor, iconsEpoch, initial } from "./store.ts";
  import type { SiteIcon } from "./api.ts";
  let { title, host = null, size = 32 }: { title: string; host?: string | null; size?: number } = $props();

  let icon = $state<SiteIcon | null>(null);
  let failed = $state(false);
  $effect(() => {
    const h = host;
    void $iconsEpoch;
    icon = null;
    failed = false;
    if (!h) return;
    let live = true;
    void iconFor(h).then((i) => { if (live) icon = i; });
    return () => { live = false; };
  });
</script>

{#if icon && !failed}
  <span class="mono site" class:full={icon.full} style="--s:{size}px" aria-hidden="true">
    <img src={icon.dataUrl} alt="" draggable="false" onerror={() => (failed = true)} />
  </span>
{:else}
  <span class="mono" style="--hue:{hue(host || title)}; --s:{size}px" aria-hidden="true">{initial(title)}</span>
{/if}
