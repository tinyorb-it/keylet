<script lang="ts">
  // New collection / Edit collection: a name, an icon and a colour from the fixed Keylet sets.
  import { collectionCreate, collectionUpdate, type CollectionInfo } from "./api.ts";
  import { COLLECTION_COLORS, COLLECTION_ICONS, collectionColor, collectionIcon } from "./kinds.ts";
  import { friendly } from "./store.ts";
  import CollectionGlyph from "./CollectionGlyph.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let { collection, onsaved, onclose }: {
    collection: CollectionInfo | null; onsaved: (c: CollectionInfo, created: boolean) => void; onclose: () => void;
  } = $props();

  // Captured once: the dialog is made for each use.
  // svelte-ignore state_referenced_locally
  const start = collection;
  let name = $state(start?.name ?? "");
  let icon = $state(start ? iconKey(start.icon) : "folder");
  let color = $state(start ? collectionColor(start.color) : "graphite");
  let busy = $state(false);
  let error = $state("");

  /** A stored key outside the set shows (and saves) as the folder, like the Mac. */
  function iconKey(k: string): string {
    return COLLECTION_ICONS.some((i) => i.key === k) ? k : "folder";
  }
  const canSave = $derived(name.trim().length > 0 && !busy);

  async function save(e: Event) {
    e.preventDefault();
    if (!canSave) return;
    busy = true;
    error = "";
    try {
      const c = start ? await collectionUpdate(start.id, name.trim(), icon, color) : await collectionCreate(name.trim(), icon, color);
      onsaved(c, !start);
    } catch (err) {
      error = friendly(err);
      busy = false;
    }
  }
  /** Arrow keys move inside a group of choices, like a radio group. */
  function arrows(e: KeyboardEvent, group: string) {
    const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const all = [...(e.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>(`[data-g="${group}"]`)];
    const i = all.findIndex((b) => b === document.activeElement);
    const n = all[(i + d + all.length) % all.length];
    n?.focus();
    n?.click();
  }
</script>

<Modal title={start ? "Edit collection" : "New collection"} {onclose}>
  <form class="mform coll-form" onsubmit={save}>
    <div class="coll-preview" aria-hidden="true"><CollectionGlyph {icon} {color} size={26} /><span class="trunc">{name.trim() || "Collection"}</span></div>
    <label for="coll-name">Name</label>
    <input id="coll-name" class="field-in" type="text" bind:value={name} maxlength="100" autocomplete="off" placeholder="Work, Family, Travel…" />
    <p class="legend" id="coll-icon-l">Icon</p>
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <div class="swatches icons" role="radiogroup" aria-labelledby="coll-icon-l" tabindex="-1" onkeydown={(e) => arrows(e, "i")}>
      {#each COLLECTION_ICONS as i (i.key)}
        <button type="button" role="radio" data-g="i" class="sw" aria-checked={icon === i.key} aria-label={i.label} title={i.label} tabindex={icon === i.key ? 0 : -1} onclick={() => (icon = i.key)}>
          <Icon name={collectionIcon(i.key)} size={18} />
        </button>
      {/each}
    </div>
    <p class="legend" id="coll-color-l">Colour</p>
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <div class="swatches colors" role="radiogroup" aria-labelledby="coll-color-l" tabindex="-1" onkeydown={(e) => arrows(e, "c")}>
      {#each COLLECTION_COLORS as c (c.key)}
        <button type="button" role="radio" data-g="c" class="sw hue" data-color={c.key} aria-checked={color === c.key} aria-label={c.label} title={c.label} tabindex={color === c.key ? 0 : -1} onclick={() => (color = c.key)}>
          {#if color === c.key}<Icon name="check" size={14} />{/if}
        </button>
      {/each}
    </div>
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
    <div class="confirm-actions">
      <button class="secondary" type="button" onclick={onclose}>Cancel</button>
      <button class="primary" type="submit" disabled={!canSave}>{start ? "Save" : "Create"}</button>
    </div>
  </form>
</Modal>
