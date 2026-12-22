<script lang="ts">
  // The first column of the window, like the Mac's sidebar: All Items, one row per kind, Codes, then
  // Collections, then the Trash. Each row shows how many items it holds. A collection takes a drop
  // (drag items onto it) and has a menu: Edit, Move Up, Move Down, Move to Trash.
  import { tick } from "svelte";
  import type { CollectionInfo, Counts } from "./api.ts";
  import { DRAG_TYPE, SCOPE_ROWS, countOf, decodeDrag, live, moveAfter, scopeOfCollection, type Scope } from "./kinds.ts";
  import { dragRegion } from "./Caption.svelte";
  import CollectionGlyph from "./CollectionGlyph.svelte";
  import Icon from "./Icon.svelte";
  import Menu, { type MenuItem } from "./Menu.svelte";

  let { scope, counts, collections, ongo, onnew, onedit, onmove, ontrash, ondrop }: {
    scope: Scope; counts: Counts | null; collections: CollectionInfo[];
    ongo: (s: Scope) => void;
    /** The "+" of the Collections header. */
    onnew: () => void;
    onedit: (c: CollectionInfo) => void;
    onmove: (c: CollectionInfo, after: string | null) => void;
    ontrash: (c: CollectionInfo) => void;
    /** Items were dropped on a collection. */
    ondrop: (collection: string, ids: string[]) => void;
  } = $props();

  const mine = $derived(live(collections));
  /** The whole list of rows in tab order, for the arrow keys. */
  const order = $derived<Scope[]>([...SCOPE_ROWS.map((r) => r.id), ...mine.map((c) => scopeOfCollection(c.id)), "trash"]);
  let menu = $state<{ c: CollectionInfo; x: number; y: number } | null>(null);
  let over = $state<string | null>(null);

  function openMenu(c: CollectionInfo, x: number, y: number) {
    menu = { c, x, y };
  }
  function menuItems(c: CollectionInfo): MenuItem[] {
    return [
      { id: "edit", label: "Edit…", icon: "pencil" },
      { id: "up", label: "Move Up", disabled: moveAfter(collections, c.id, -1) === undefined },
      { id: "down", label: "Move Down", disabled: moveAfter(collections, c.id, 1) === undefined },
      { id: "trash", label: "Move to Trash", icon: "trash", danger: true, sep: true },
    ];
  }
  function picked(id: string) {
    const c = menu?.c;
    menu = null;
    if (!c) return;
    if (id === "edit") onedit(c);
    else if (id === "trash") ontrash(c);
    else {
      const after = moveAfter(collections, c.id, id === "up" ? -1 : 1);
      if (after !== undefined) onmove(c, after);
    }
  }
  function onKey(e: KeyboardEvent) {
    const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const i = order.indexOf(scope);
    const n = order[Math.max(0, Math.min(order.length - 1, i + d))];
    if (n && n !== scope) {
      ongo(n);
      void tick().then(() => document.getElementById(`sc-${n}`)?.focus());
    }
  }
  function acceptsDrop(e: DragEvent): boolean {
    return !!e.dataTransfer && [...e.dataTransfer.types].includes(DRAG_TYPE);
  }
  function dragOver(e: DragEvent, id: string) {
    if (!acceptsDrop(e)) return;
    e.preventDefault();
    e.dataTransfer!.dropEffect = "copy";
    over = id;
  }
  function dropOn(e: DragEvent, id: string) {
    over = null;
    if (!acceptsDrop(e)) return;
    e.preventDefault();
    const ids = decodeDrag(e.dataTransfer!.getData(DRAG_TYPE));
    if (ids.length) ondrop(id, ids);
  }
</script>

<nav class="scopes" aria-label="Library">
  <div class="tb sc-tb" use:dragRegion></div>
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div class="sc-scroll" role="presentation" onkeydown={onKey}>
    <ul class="sc-list">
      {#each SCOPE_ROWS as r (r.id)}
        <li>
          <button id="sc-{r.id}" class="sc-row" class:sel={scope === r.id} aria-current={scope === r.id ? "page" : undefined} tabindex={scope === r.id ? 0 : -1} onclick={() => ongo(r.id)}>
            <span class="sc-ic"><Icon name={r.icon} size={17} /></span>
            <span class="sc-name">{r.label}</span>
            <span class="sc-n">{countOf(counts, r.id)}</span>
          </button>
        </li>
      {/each}
    </ul>

    <div class="sc-head">
      <h2 class="sc-title">Collections</h2>
      <button class="icon-btn compact sc-add" aria-label="New collection" title="New collection (Ctrl+Shift+N)" onclick={onnew}><Icon name="plus" size={15} /></button>
    </div>
    <ul class="sc-list" aria-label="Collections">
      {#each mine as c (c.id)}
        {@const s = scopeOfCollection(c.id)}
        <li class="sc-li">
          <button id="sc-{s}" class="sc-row" class:sel={scope === s} class:drop={over === c.id} aria-current={scope === s ? "page" : undefined} tabindex={scope === s ? 0 : -1}
            onclick={() => ongo(s)} oncontextmenu={(e) => { e.preventDefault(); openMenu(c, e.clientX, e.clientY); }}
            ondragover={(e) => dragOver(e, c.id)} ondragleave={() => over === c.id && (over = null)} ondrop={(e) => dropOn(e, c.id)}>
            <span class="sc-ic"><CollectionGlyph icon={c.icon} color={c.color} size={17} /></span>
            <span class="sc-name trunc">{c.name}</span>
            <span class="sc-n">{c.itemCount}</span>
          </button>
          <button class="icon-btn compact sc-more" aria-label="Options for {c.name}" aria-haspopup="menu" tabindex="-1"
            onclick={(e) => { const b = e.currentTarget.getBoundingClientRect(); openMenu(c, b.left, b.bottom + 2); }}><Icon name="more" size={15} /></button>
        </li>
      {:else}
        <li class="sc-empty muted">Group items with the + above.</li>
      {/each}
    </ul>

    <ul class="sc-list sc-trash">
      <li>
        <button id="sc-trash" class="sc-row" class:sel={scope === "trash"} aria-current={scope === "trash" ? "page" : undefined} tabindex={scope === "trash" ? 0 : -1} onclick={() => ongo("trash")}>
          <span class="sc-ic"><Icon name="trash" size={17} /></span>
          <span class="sc-name">Trash</span>
          <span class="sc-n">{countOf(counts, "trash")}</span>
        </button>
      </li>
    </ul>
  </div>
</nav>

{#if menu}
  <Menu items={menuItems(menu.c)} x={menu.x} y={menu.y} label="{menu.c.name} options" onpick={picked} onclose={() => (menu = null)} />
{/if}
