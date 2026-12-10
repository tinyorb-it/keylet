<script lang="ts">
  // The collections an item is in, as chips under its fields: remove one with its x, "Add to…" opens a menu of
  // every collection with a check on the ones the item is in, and "New Collection" makes one for it.
  import { setCollections, type CollectionInfo, type ItemDetail } from "./api.ts";
  import { chipsOf, live } from "./kinds.ts";
  import { friendly } from "./store.ts";
  import CollectionGlyph from "./CollectionGlyph.svelte";
  import Icon from "./Icon.svelte";
  import Menu, { type MenuItem } from "./Menu.svelte";

  let { item, collections, onchanged, onnew, onerror }: {
    item: ItemDetail; collections: CollectionInfo[]; onchanged: () => void; onnew: () => void; onerror: (message: string) => void;
  } = $props();

  const chips = $derived(chipsOf(item, collections));
  const all = $derived(live(collections));
  let menu = $state<{ x: number; y: number } | null>(null);

  const items = $derived<MenuItem[]>([
    ...all.map((c) => ({ id: c.id, label: c.name, check: item.collections.includes(c.id) ? ("on" as const) : ("off" as const) })),
    { id: "\u0000new", label: "New Collection…", icon: "folder-plus", sep: all.length > 0 },
  ]);

  async function change(add: string[], remove: string[]) {
    try {
      await setCollections([item.id], add, remove);
      onchanged();
    } catch (e) {
      onerror(friendly(e));
    }
  }
  function picked(id: string) {
    menu = null;
    if (id === "\u0000new") return onnew();
    void (item.collections.includes(id) ? change([], [id]) : change([id], []));
  }
  function open(e: MouseEvent) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    menu = { x: r.left, y: r.bottom + 4 };
  }
</script>

<section class="coll-chips" aria-label="Collections">
  <h3 class="d-sub">Collections</h3>
  <div class="coll-row">
    {#each chips as c (c.id)}
      <span class="coll-chip">
        <CollectionGlyph icon={c.icon} color={c.color} size={14} />
        <span class="trunc">{c.name}</span>
        <button type="button" class="coll-x" aria-label="Remove from {c.name}" title="Remove from {c.name}" onclick={() => change([], [c.id])}><Icon name="close" size={12} /></button>
      </span>
    {/each}
    <button type="button" class="coll-chip coll-add" aria-haspopup={all.length ? "menu" : undefined} onclick={all.length ? open : onnew}><Icon name="plus" size={13} />{all.length ? "Add to…" : "New Collection"}</button>
  </div>
</section>

{#if menu}
  <Menu {items} x={menu.x} y={menu.y} label="Add to collection" onpick={picked} onclose={() => (menu = null)} />
{/if}
