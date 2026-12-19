<script module lang="ts">
  export interface MenuItem {
    id: string;
    label: string;
    /** An Icon.svelte name. */
    icon?: string;
    /** A check item: ticked, mixed (some of the selection) or not ticked. */
    check?: "on" | "mixed" | "off";
    disabled?: boolean;
    danger?: boolean;
    /** A line above this item. */
    sep?: boolean;
    /** A small grey line instead of an action (a menu that has nothing to offer says so). */
    note?: boolean;
  }
</script>

<script lang="ts">
  // A small menu at a point or under a button: the "+" menu, Add to…, a collection's menu. Arrow keys,
  // Home/End and type-to-jump move, Enter picks, Esc and a click outside close it.
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";

  let { items, x, y, label, onpick, onclose, align = "left" }: {
    items: MenuItem[]; x: number; y: number; label: string; onpick: (id: string) => void; onclose: () => void;
    /** "right": `x` is the menu's right edge (a menu under a button at the window's right). */
    align?: "left" | "right";
  } = $props();

  let el = $state<HTMLDivElement>();
  let left = $state(-9999);
  let top = $state(-9999);
  let opener: Element | null = null;

  const live = () => [...(el?.querySelectorAll<HTMLElement>('[role^="menuitem"]:not([aria-disabled="true"])') ?? [])];
  function focusAt(i: number) {
    const f = live();
    if (f.length) f[(i + f.length) % f.length]?.focus();
  }
  function onKey(e: KeyboardEvent) {
    const f = live();
    const at = f.indexOf(document.activeElement as HTMLElement);
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onclose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      focusAt(at + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      focusAt(at < 0 ? -1 : at - 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      focusAt(0);
    } else if (e.key === "End") {
      e.preventDefault();
      focusAt(-1);
    } else if (e.key === "Tab") {
      e.preventDefault();
      onclose();
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const k = e.key.toLowerCase();
      const n = f.findIndex((b, i) => i > at && (b.textContent ?? "").trim().toLowerCase().startsWith(k));
      const w = n >= 0 ? n : f.findIndex((b) => (b.textContent ?? "").trim().toLowerCase().startsWith(k));
      if (w >= 0) f[w]?.focus();
    }
  }
  function pick(it: MenuItem) {
    if (it.disabled || it.note) return;
    onpick(it.id);
  }
  onMount(() => {
    opener = document.activeElement;
    const r = el!.getBoundingClientRect();
    const px = align === "right" ? x - r.width : x;
    left = Math.max(8, Math.min(px, innerWidth - r.width - 8));
    top = Math.max(8, Math.min(y, innerHeight - r.height - 8));
    focusAt(0);
    const away = (e: PointerEvent) => {
      if (!el?.contains(e.target as Node)) onclose();
    };
    // Capture: a click on something else closes the menu and still reaches what it hit.
    window.addEventListener("pointerdown", away, true);
    window.addEventListener("blur", onclose);
    return () => {
      window.removeEventListener("pointerdown", away, true);
      window.removeEventListener("blur", onclose);
      if (opener instanceof HTMLElement && document.contains(opener)) opener.focus();
    };
  });
</script>

<div class="menu" role="menu" aria-label={label} tabindex="-1" bind:this={el} style="left:{left}px;top:{top}px" onkeydown={onKey}>
  {#each items as it (it.id)}
    {#if it.sep}<div class="menu-sep" role="separator"></div>{/if}
    {#if it.note}
      <p class="menu-note">{it.label}</p>
    {:else}
      <button type="button" class="menu-item" class:danger={it.danger} role={it.check ? "menuitemcheckbox" : "menuitem"}
        aria-checked={it.check ? (it.check === "mixed" ? "mixed" : it.check === "on") : undefined}
        aria-disabled={it.disabled ? "true" : undefined} tabindex="-1" onclick={() => pick(it)}>
        <span class="menu-lead" aria-hidden="true">
          {#if it.check === "on"}<Icon name="check" size={14} />{:else if it.check === "mixed"}<Icon name="minus" size={14} />{:else if it.icon}<Icon name={it.icon} size={15} />{/if}
        </span>
        <span class="menu-label">{it.label}</span>
      </button>
    {/if}
  {/each}
</div>
