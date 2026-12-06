<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  import { holdAdminSheet } from "./store.ts";

  /** `admin`: the sheet asks for the master password for a device removal or a password change; a remote lock waits while
   * it is open (ADR 0008, review S3). */
  let { title, onclose, children, wide = false, admin = false }: { title: string; onclose: () => void; children: Snippet; wide?: boolean; admin?: boolean } = $props();
  let box = $state<HTMLDivElement>();
  let opener: Element | null = null;
  const uid = `m${Math.random().toString(36).slice(2, 8)}`;

  const FOCUSABLE = 'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [href], [tabindex]:not([tabindex="-1"])';

  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.stopPropagation();
      onclose();
    } else if (e.key === "Tab" && box) {
      const f = [...box.querySelectorAll<HTMLElement>(FOCUSABLE)];
      const first = f[0];
      const last = f[f.length - 1];
      if (!first || !last) return;
      if (e.shiftKey && document.activeElement === first) (e.preventDefault(), last.focus());
      else if (!e.shiftKey && document.activeElement === last) (e.preventDefault(), first.focus());
    }
  }
  onMount(() => {
    opener = document.activeElement;
    const release = admin ? holdAdminSheet() : null;
    const f = box?.querySelector<HTMLElement>("input:not([type=checkbox]), textarea, select") ?? box?.querySelector<HTMLElement>(FOCUSABLE);
    f?.focus();
    return () => {
      release?.();
      if (opener instanceof HTMLElement) opener.focus();
    };
  });
</script>

<div class="dialog-wrap modal-wrap">
  <button class="modal-scrim" tabindex="-1" aria-label="Close dialog" onclick={onclose}></button>
  <div class="dialog modal" class:wide role="dialog" aria-modal="true" aria-labelledby="{uid}-t" tabindex="-1" bind:this={box} onkeydown={onKey}>
    <div class="modal-head">
      <h1 id="{uid}-t" class="dlg-title">{title}</h1>
      <button class="icon-btn" type="button" aria-label="Close" onclick={onclose}><Icon name="close" /></button>
    </div>
    {@render children()}
  </div>
</div>
