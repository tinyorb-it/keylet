<script lang="ts">
  // A one-time code that copies when it is pressed (round 8, #22): no copy icon. The digits
  // crossfade to "Copied" for 1.5 s and back. Both are always laid out, stacked, so the code never
  // moves. A keyboard press (Enter or Space) does the same, instantly; screen readers get the
  // label "Copy code" and hear "Copied" once.
  import Icon from "./Icon.svelte";
  let { code, copied = false, low = false, label = "Copy code", onclick, class: cls = "" }: {
    code: string; copied?: boolean; low?: boolean; label?: string; onclick: (e: MouseEvent) => void; class?: string;
  } = $props();
</script>

<button type="button" class="code-btn {cls}" class:low class:copied aria-label={label} title="Copy code" {onclick}>
  <span class="swap" class:on={copied}>
    <span class="sw-a cb-digits">{code}</span>
    <span class="sw-b cb-done"><Icon name="check" size={15} />Copied</span>
  </span>
</button>
<span class="sr-only" role="status" aria-live="polite">{copied ? "Copied" : ""}</span>
