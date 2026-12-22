<script lang="ts">
  // One Settings row: a 28 tile (a white icon on one of the eight monogram hues), a Title with an
  // optional line of help, and the control at the trailing edge. A wide control (a segmented choice,
  // a text field) drops under the text when the card is narrow. A row can open a drawer under it,
  // lined up with its text: always open, or behind a chevron (`disclose`).
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let {
    icon, hue, title, detail = "", warn = false, live = false, wide = false, disclose = false, expanded = $bindable(false),
    trailing, drawer, ...rest
  }: {
    icon: string;
    hue: "rose" | "orange" | "amber" | "green" | "teal" | "blue" | "indigo" | "purple";
    title: string;
    detail?: string;
    /** The help is drawn in the warning colour (something is missing). */
    warn?: boolean;
    /** The help changes after an action: a polite status announces it. */
    live?: boolean;
    wide?: boolean;
    disclose?: boolean;
    expanded?: boolean;
    trailing?: Snippet;
    drawer?: Snippet;
    [k: string]: unknown;
  } = $props();
  const id = $props.id();
  const shown = $derived(!!drawer && (!disclose || expanded));
</script>

<div class="sx-item" {...rest}>
  <div class="sx-row" class:wide>
    <span class="sx-tile" style="--hue: var(--keylet-mono-{hue})" aria-hidden="true"><Icon name={icon} size={14} /></span>
    <div class="sx-text">
      <p class="sx-ttl">{title}</p>
      {#if detail}<p class="sx-help" class:warn role={live ? "status" : undefined}>{detail}</p>{/if}
    </div>
    {#if trailing || disclose}
      <div class="sx-trail">
        {@render trailing?.()}
        {#if disclose}
          <button type="button" class="icon-btn compact sx-chev" class:open={expanded} aria-expanded={expanded} aria-controls="{id}-d"
            aria-label={expanded ? `Hide ${title}` : `Show ${title}`} onclick={() => (expanded = !expanded)}><Icon name="chev" size={14} /></button>
        {/if}
      </div>
    {/if}
  </div>
  {#if shown}
    <div class="sx-drawer" id="{id}-d">{@render drawer?.()}</div>
  {/if}
</div>
