<script lang="ts">
  // One line that is cut in the middle when it is too long, so an email keeps its domain
  // ("a-rather-long-na…@example.com"). Anything without an "@" is cut at the end.
  let { text }: { text: string } = $props();
  const at = $derived(text.lastIndexOf("@"));
</script>

{#if at > 0}
  <span class="mid" title={text}><span class="mid-a">{text.slice(0, at)}</span><span class="mid-b">{text.slice(at)}</span></span>
{:else}
  <span class="trunc" title={text}>{text}</span>
{/if}
