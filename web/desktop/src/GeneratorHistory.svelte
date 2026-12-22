<script lang="ts">
  // The generator's history (round 8, #26): the last 50 values the person copied or saved, kept on
  // this device only (encrypted in the vault, never synced). Closed by default, values masked,
  // with Show, Copy and "Clear history" (asks first). A slider tick or a new roll is never in it.
  // The values stay in Rust: the list holds only when and what kind, and asks for one by its time.
  import { onMount, tick } from "svelte";
  import { fade } from "svelte/transition";
  import { generatorClear, generatorCopy, generatorHistory, generatorReveal, type GeneratorRow } from "./api.ts";
  import { friendly } from "./store.ts";
  import { COPY_FLASH_MS, dur } from "./motion.ts";
  import Icon from "./Icon.svelte";
  import Morph from "./Morph.svelte";

  const MASK = "••••••••••••";

  let rows = $state<GeneratorRow[]>([]);
  let open = $state(false);
  let shown = $state<Record<number, string>>({});
  let copied = $state<number | null>(null);
  let confirming = $state(false);
  let error = $state("");
  let note = $state("");
  let cancelEl = $state<HTMLButtonElement>();
  let clearEl = $state<HTMLButtonElement>();
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  const uid = `g${Math.random().toString(36).slice(2, 8)}`;

  const summary = $derived(rows.length === 0 ? "Nothing yet" : rows.length === 1 ? "1 value" : `${rows.length} values`);

  /** Reads the list again (after a copy or a save). */
  export async function reload() {
    try {
      rows = await generatorHistory();
      const have = new Set(rows.map((r) => r.atMs));
      for (const k of Object.keys(shown)) if (!have.has(Number(k))) delete shown[Number(k)];
    } catch {
      rows = [];
    }
  }
  function hide() {
    shown = {};
  }
  function toggle() {
    if (rows.length === 0) return;
    open = !open;
    confirming = false;
    if (!open) hide();
  }
  async function peek(r: GeneratorRow) {
    error = "";
    if (r.atMs in shown) {
      delete shown[r.atMs];
      return;
    }
    try {
      shown[r.atMs] = await generatorReveal(r.atMs);
    } catch (e) {
      error = friendly(e);
    }
  }
  async function copy(r: GeneratorRow) {
    error = "";
    try {
      await generatorCopy(r.atMs);
      copied = r.atMs;
      note = "Copied";
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => {
        copied = null;
        note = "";
      }, COPY_FLASH_MS);
    } catch (e) {
      error = friendly(e);
    }
  }
  async function askClear() {
    confirming = true;
    await tick();
    cancelEl?.focus();
  }
  async function clear() {
    error = "";
    try {
      await generatorClear();
      rows = [];
      hide();
      open = false;
      confirming = false;
      note = "History cleared";
    } catch (e) {
      error = friendly(e);
    }
  }
  function onConfirmKey(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      confirming = false;
      void tick().then(() => clearEl?.focus());
    }
  }

  const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const kindOf = (r: GeneratorRow) => (r.kind === "passphrase" ? "Passphrase" : "Password");

  onMount(() => {
    void reload();
    // Reveals close when the window is no longer the one in use.
    const away = () => hide();
    const vis = () => { if (document.visibilityState !== "visible") hide(); };
    window.addEventListener("blur", away);
    document.addEventListener("visibilitychange", vis);
    return () => {
      window.removeEventListener("blur", away);
      document.removeEventListener("visibilitychange", vis);
      clearTimeout(copiedTimer);
      shown = {};
    };
  });
</script>

<section class="hist gh" aria-label="Generator history">
  <button type="button" class="hist-head" aria-expanded={open} aria-controls="{uid}-body" aria-disabled={rows.length === 0 || undefined} onclick={toggle}>
    <span class="hist-label">History</span>
    <span class="hist-sum">{summary}</span>
    <span class="hist-chev" class:open class:none={rows.length === 0} aria-hidden="true"><Icon name="chev" size={14} /></span>
  </button>
  {#if open && rows.length > 0}
    <div id="{uid}-body" class="hist-body" transition:fade={{ duration: dur(180) }}>
      <ul class="hist-list">
        {#each rows as r (r.atMs)}
          <li class="hist-row">
            <div class="hist-main">
              <p class="hist-val pw" aria-label={r.atMs in shown ? undefined : "Hidden"}>{r.atMs in shown ? shown[r.atMs] : MASK}</p>
              <p class="hist-meta">{kindOf(r)} · {when(r.atMs)}</p>
            </div>
            <div class="hist-acts">
              <button type="button" class="icon-btn" aria-label={r.atMs in shown ? `Hide ${kindOf(r).toLowerCase()} from ${when(r.atMs)}` : `Show ${kindOf(r).toLowerCase()} from ${when(r.atMs)}`}
                title={r.atMs in shown ? "Hide" : "Show"} aria-pressed={r.atMs in shown} onclick={() => peek(r)}><Morph a="eye" b="eye-off" on={r.atMs in shown} /></button>
              <button type="button" class="icon-btn" class:done={copied === r.atMs} aria-label="Copy {kindOf(r).toLowerCase()} from {when(r.atMs)}" title="Copy" onclick={() => copy(r)}><Morph a="copy" b="check" on={copied === r.atMs} /></button>
            </div>
          </li>
        {/each}
      </ul>
      {#if confirming}
        <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
        <div class="hist-foot gh-confirm" role="group" aria-label="Clear the generator history" onkeydown={onConfirmKey}>
          <p>Clear the last {rows.length} generated {rows.length === 1 ? "value" : "values"} from this device? They were never synced.</p>
          <div class="gh-confirm-actions">
            <button type="button" class="secondary small" bind:this={cancelEl} onclick={() => { confirming = false; void tick().then(() => clearEl?.focus()); }}>Cancel</button>
            <button type="button" class="primary small danger-fill" onclick={clear}>Clear history</button>
          </div>
        </div>
      {:else}
        <div class="hist-foot">
          <span class="hist-meta">Kept on this device only.</span>
          <button type="button" class="hist-restore" bind:this={clearEl} onclick={askClear}>Clear history</button>
        </div>
      {/if}
    </div>
  {/if}
  {#if error}<p class="notice hist-notice" role="alert">{error}</p>{/if}
  <span class="sr-only" role="status" aria-live="polite">{note}</span>
</section>
