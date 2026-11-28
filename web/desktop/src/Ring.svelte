<script lang="ts">
  let { remaining, period, size = 30 }: { remaining: number; period: number; size?: number } = $props();
  const C = 2 * Math.PI * 12;
  const off = $derived(C * (1 - Math.max(0, Math.min(1, remaining / (period || 30)))));
</script>

<span class="ring" class:low={remaining <= 5} style="width:{size}px;height:{size}px" role="img" aria-label="{remaining} seconds left">
  <svg viewBox="0 0 30 30" width={size} height={size} aria-hidden="true">
    <circle class="track" cx="15" cy="15" r="12" />
    <circle class="arc" cx="15" cy="15" r="12" stroke-dasharray={C} stroke-dashoffset={off} />
  </svg>
  <span aria-hidden="true">{remaining}</span>
</span>
