<script lang="ts">
  // A secret of the editor (a card number, a code, an ID number): hidden while typed, with an eye. When the
  // item already holds one it shows "Unchanged" and keeps it unless something is typed (or cleared).
  // "Show current" asks the one reveal path of the core, only when pressed.
  import { revealField, type Field } from "./api.ts";
  import { friendly } from "./store.ts";
  import Morph from "./Morph.svelte";

  let { id, label, value = $bindable(""), touched = $bindable(false), has = false, itemId = null, field, inputmode = "text", onerror = () => {} }: {
    id: string; label: string; value?: string; touched?: boolean;
    /** The saved item holds one. */
    has?: boolean;
    /** The saved item, for "Show current". */
    itemId?: string | null;
    field: Field;
    inputmode?: "text" | "numeric";
    onerror?: (message: string) => void;
  } = $props();

  let shown = $state(false);
  const keeps = $derived(has && !touched);

  async function showCurrent() {
    if (!itemId) return;
    try {
      value = await revealField(itemId, field);
      touched = false;
      shown = true;
    } catch (e) {
      onerror(friendly(e));
    }
  }
  function clear() {
    value = "";
    touched = true;
  }
</script>

<label for={id}>{label}</label>
<div class="e-pw">
  <div class="e-pw-row">
    <input {id} class="field-in" type={shown ? "text" : "password"} {inputmode} {value} oninput={(e) => { value = e.currentTarget.value; touched = true; }}
      placeholder={keeps ? "Unchanged" : ""} autocomplete="off" autocapitalize="off" spellcheck="false" />
    <button class="icon-btn" type="button" aria-label={shown ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`} aria-pressed={shown} onclick={() => (shown = !shown)}><Morph a="eye" b="eye-off" on={shown} /></button>
  </div>
  {#if has}
    <div class="e-pw-meta">
      {#if keeps && !value}<button class="link" type="button" onclick={showCurrent}>Show current</button>{/if}
      {#if keeps || value}<button class="link" type="button" onclick={clear}>Remove</button>{/if}
    </div>
  {/if}
</div>
