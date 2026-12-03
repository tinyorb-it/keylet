<script lang="ts">
  let { name, size = 16 }: { name: string; size?: number } = $props();
</script>

<svg viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  {#if name === "key"}<circle cx="7" cy="12.5" r="3.3" /><path d="M9.4 10.2 16 3.6M13.2 6.4l2 2M11.4 8.2l1.6 1.6" />
  {:else if name === "user"}<circle cx="10" cy="7" r="3.2" /><path d="M3.8 16.5c.7-3 3.1-4.6 6.2-4.6s5.5 1.6 6.2 4.6" />
  {:else if name === "code"}<rect x="3" y="4.5" width="14" height="11" rx="3" /><path d="M7 9h.01M10 9h.01M13 9h.01M7 12h6" />
  {:else if name === "check"}<path d="m4.5 10.5 3.6 3.6 7.4-8" />
  {:else if name === "search"}<circle cx="9" cy="9" r="5.2" /><path d="m13 13 3.6 3.6" />
  {:else if name === "back"}<path d="M12 4.5 6.5 10l5.5 5.5" />
  {:else if name === "chev"}<path d="m8 4.5 5.5 5.5L8 15.5" />
  {:else if name === "lock"}<rect x="4.5" y="9" width="11" height="7.5" rx="2.4" /><path d="M7 9V6.8a3 3 0 0 1 6 0V9" />
  {:else if name === "spark"}<path d="M10 3.5v3M10 13.5v3M3.5 10h3M13.5 10h3M5.5 5.5l2 2M12.5 12.5l2 2M14.5 5.5l-2 2M7.5 12.5l-2 2" />
  {:else if name === "refresh"}<path d="M15.5 8.2A5.8 5.8 0 0 0 5 6.5M4.5 11.8A5.8 5.8 0 0 0 15 13.5M15.8 3.8v4.4h-4.4M4.2 16.2v-4.4h4.4" />
  {:else if name === "copy"}<rect x="7" y="7" width="9" height="9" rx="2.4" /><path d="M13 7V5.6A1.6 1.6 0 0 0 11.4 4H5.6A1.6 1.6 0 0 0 4 5.6v5.8A1.6 1.6 0 0 0 5.6 13H7" />
  {:else if name === "eye"}<path d="M2.5 10S5.2 4.8 10 4.8 17.5 10 17.5 10 14.8 15.2 10 15.2 2.5 10 2.5 10Z" /><circle cx="10" cy="10" r="2.3" />
  {:else if name === "close"}<path d="m5 5 10 10M15 5 5 15" />
  {:else if name === "sidebar"}<rect x="2.8" y="4" width="14.4" height="12" rx="2.8" /><path d="M7.8 4v12M4.8 7h1M4.8 9.2h1" />
  {:else if name === "plus"}<path d="M10 4.5v11M4.5 10h11" />
  {:else if name === "dice"}<rect x="3.5" y="3.5" width="13" height="13" rx="3.2" /><circle cx="7.2" cy="7.2" r=".9" fill="currentColor" stroke="none" /><circle cx="12.8" cy="12.8" r=".9" fill="currentColor" stroke="none" /><circle cx="10" cy="10" r=".9" fill="currentColor" stroke="none" /><circle cx="12.8" cy="7.2" r=".9" fill="currentColor" stroke="none" /><circle cx="7.2" cy="12.8" r=".9" fill="currentColor" stroke="none" />
  {:else if name === "pencil"}<path d="M12.6 4.4a1.9 1.9 0 0 1 2.7 2.7L7.6 14.8l-3.6.9.9-3.6 7.7-7.7Z" /><path d="m11.4 5.6 2.9 2.9" />
  {:else if name === "trash"}<path d="M4 6h12M8 6V4.4h4V6M6 6l.7 10h6.6L14 6M8.6 9v4.4M11.4 9v4.4" />
  {:else if name === "restore"}<path d="M7.5 5 4.5 8l3 3" /><path d="M4.8 8h7.2a3.8 3.8 0 0 1 0 7.6H8" />
  {:else if name === "sliders"}<path d="M4 6h7M14.5 6H16M4 14h1.5M9 14h7" /><circle cx="12.8" cy="6" r="1.8" /><circle cx="7.2" cy="14" r="1.8" />
  {:else if name === "devices"}<rect x="6" y="3" width="8" height="14" rx="2.2" /><path d="M9 14.4h2" />
  {:else if name === "clock"}<circle cx="10" cy="10" r="6.5" /><path d="M10 6.4V10l2.4 1.6" />
  {:else if name === "keyview"}<path d="M3.5 7V5.5a2 2 0 0 1 2-2H7M13 3.5h1.5a2 2 0 0 1 2 2V7M16.5 13v1.5a2 2 0 0 1-2 2H13M7 16.5H5.5a2 2 0 0 1-2-2V13" /><circle cx="8.4" cy="11.4" r="1.9" /><path d="m9.8 10 3.4-3.4M12 7.8l1 1" />
  {:else if name === "globe"}<circle cx="10" cy="10" r="6.5" /><path d="M3.5 10h13M10 3.5c1.9 1.8 2.8 4 2.8 6.5s-.9 4.7-2.8 6.5c-1.9-1.8-2.8-4-2.8-6.5S8.1 5.3 10 3.5Z" />
  {:else if name === "star"}<path d="m10 3.2 2.1 4.3 4.7.7-3.4 3.3.8 4.7L10 14l-4.2 2.2.8-4.7-3.4-3.3 4.7-.7L10 3.2Z" />
  {:else if name === "star-fill"}<path fill="currentColor" d="m10 3.2 2.1 4.3 4.7.7-3.4 3.3.8 4.7L10 14l-4.2 2.2.8-4.7-3.4-3.3 4.7-.7L10 3.2Z" />
  {:else if name === "shield"}<path d="M10 3 4.5 5v4.6c0 3.4 2.3 5.8 5.5 7.4 3.2-1.6 5.5-4 5.5-7.4V5L10 3Z" /><path d="m7.6 10 1.7 1.7 3.2-3.4" />
  {/if}
</svg>
