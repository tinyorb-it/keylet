<script lang="ts">
  // A short choice as a segmented control (DESIGN.md "Settings": Clear clipboard, Auto-lock, Appearance).
  // One radio group: the chosen segment is the only tab stop, the arrow keys move and choose.
  type V = string | number;
  let { label, options, value, disabled = false, onchoose }: {
    label: string;
    options: readonly { value: V; label: string }[];
    value: V;
    disabled?: boolean;
    onchoose: (v: V) => void;
  } = $props();
  let group = $state<HTMLElement>();

  function key(e: KeyboardEvent) {
    const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!d || disabled) return;
    e.preventDefault();
    const i = options.findIndex((o) => o.value === value);
    const n = options[(i + d + options.length) % options.length];
    if (!n) return;
    onchoose(n.value);
    group?.querySelectorAll<HTMLElement>("[role=radio]")[(i + d + options.length) % options.length]?.focus();
  }
</script>

<!-- svelte-ignore a11y_interactive_supports_focus -->
<div class="s-seg" role="radiogroup" aria-label={label} bind:this={group} onkeydown={key}>
  {#each options as o (o.value)}
    <button type="button" role="radio" aria-checked={o.value === value} tabindex={o.value === value ? 0 : -1} {disabled}
      onclick={() => o.value !== value && onchoose(o.value)}>{o.label}</button>
  {/each}
</div>
