<script lang="ts">
  // Account history (round 8, #35): a quiet card under a login's fields that opens into its past
  // values, grouped by field, newest first. Secrets stay in Rust until "Show" or "Copy" asks for
  // one value by its key; Restore writes the old value back as an ordinary edit. Closed by default;
  // reveals close when the card closes and when the window loses focus. DESIGN.md "Main window >
  // Detail > History".
  import { onMount } from "svelte";
  import { fade } from "svelte/transition";
  import { historyCopy, historyRemoveOlder, historyReveal, historyRestore, itemHistory, type HistoryField, type HistoryRow, type ItemDetail, type ItemHistory } from "./api.ts";
  import { friendly, historyRevision } from "./store.ts";
  import { DELETED_NOTICE, REMOVE_VALUE_BODY, removeValueTitle } from "./historyText.ts";
  import { COPY_FLASH_MS, dur } from "./motion.ts";
  import Icon from "./Icon.svelte";
  import Morph from "./Morph.svelte";
  import Reauth from "./Reauth.svelte";

  let { id, trashed, stamp, onrestored }: {
    id: string; trashed: boolean;
    /** Changes whenever the login changed (an edit here, a sync, a restore): the history is read again. */
    stamp: number;
    onrestored: (d: ItemDetail) => void;
  } = $props();

  /** The order a person reads a login in. */
  const ORDER: { field: HistoryField; title: string }[] = [
    { field: "username", title: "Username" }, { field: "password", title: "Password" },
    { field: "totp", title: "One-time code secret" }, { field: "urls", title: "Website" },
    { field: "notes", title: "Notes" }, { field: "title", title: "Name" },
  ];
  /** Always the same length, so the mask never says how long the old password was. */
  const MASK = "••••••••••••";

  let hist = $state<ItemHistory | null>(null);
  let open = $state(false);
  /** Earlier secrets that are showing, by row key. */
  let shown = $state<Record<string, string>>({});
  let copied = $state<string | null>(null);
  let note = $state("");
  let error = $state("");
  let busy = $state(false);
  /** "Remove this and older values" waits for the master password (ADR 0010 D). */
  let removing = $state<{ row: HistoryRow; title: string } | null>(null);
  /** Shows the ADR's wording under the card after a value and its older ones were removed. */
  let removedNote = $state(false);
  let headEl = $state<HTMLButtonElement>();
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  let seq = 0;
  const uid = `h${Math.random().toString(36).slice(2, 8)}`;

  const sections = $derived.by(() => {
    const rows = hist?.rows ?? [];
    return ORDER.map((o) => ({ ...o, rows: rows.filter((r) => r.field === o.field).sort((a, b) => b.atMs - a.atMs) })).filter((s) => s.rows.length > 0);
  });
  const total = $derived(hist?.rows.length ?? 0);
  const summary = $derived(total === 1 ? "1 earlier value" : `${total} earlier values`);
  const canRestore = $derived(!!hist?.canRestore && !trashed);
  /** Removing history needs only a device that may write (a trashed login keeps its history, and so can lose it). */
  const canRemove = $derived(!!hist?.canRestore);

  async function load() {
    const mine = ++seq;
    try {
      const h = await itemHistory(id);
      if (mine !== seq) return;
      hist = h;
      // A value that left the history can't stay revealed.
      const keys = new Set(h.rows.map((r) => r.key));
      for (const k of Object.keys(shown)) if (!keys.has(k)) delete shown[k];
    } catch {
      if (mine === seq) hist = null;
    }
  }
  $effect(() => {
    void id;
    void stamp;
    void $historyRevision;
    void load();
  });
  // History was deleted somewhere else (Settings): this card's own notice is old news.
  $effect(() => {
    void $historyRevision;
    removedNote = false;
  });
  // Another login: close, and forget what was showing.
  $effect(() => {
    void id;
    open = false;
    shown = {};
    note = "";
    error = "";
    removing = null;
    removedNote = false;
  });

  function hide() {
    shown = {};
  }
  function toggle() {
    open = !open;
    if (!open) hide();
  }
  async function peek(r: HistoryRow) {
    error = "";
    if (r.key in shown) {
      delete shown[r.key];
      return;
    }
    try {
      shown[r.key] = await historyReveal(id, r.key);
    } catch (e) {
      error = friendly(e);
    }
  }
  async function copy(r: HistoryRow) {
    error = "";
    try {
      await historyCopy(id, r.key);
      copied = r.key;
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
  async function restore(r: HistoryRow, title: string) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      const d = await historyRestore(id, r.key);
      hide();
      note = `Restored ${title.toLowerCase()}`;
      onrestored(d);
      headEl?.focus();
    } catch (e) {
      error = friendly(e);
    }
    busy = false;
  }

  /** Run by the master-password prompt: a wrong password throws and the prompt stays open. */
  async function removeOlder(password: string) {
    const r = removing;
    if (!r) return;
    await historyRemoveOlder(id, r.row.key, password);
    removing = null;
    hide();
    removedNote = true;
    note = "Removed";
    await load();
    headEl?.focus();
  }

  const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const device = (r: HistoryRow) => (r.thisDevice ? "this device" : (r.deviceName?.trim() || "another device"));
  const meta = (r: HistoryRow) => `Set ${when(r.atMs)} · ${device(r)}`;

  onMount(() => {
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

<!-- Hidden when the login has no earlier values (also when "Save account history" is off and nothing was kept). -->
{#if hist && (total > 0 || removedNote)}
  <section class="hist" aria-label="History">
    {#if total > 0}
      <button bind:this={headEl} type="button" class="hist-head" aria-expanded={open} aria-controls="{uid}-body" onclick={toggle}>
        <span class="hist-label">History</span>
        <span class="hist-sum">{summary}</span>
        <span class="hist-chev" class:open aria-hidden="true"><Icon name="chev" size={14} /></span>
      </button>
      {#if open}
        <div id="{uid}-body" class="hist-body" transition:fade={{ duration: dur(180) }}>
          {#each sections as s (s.field)}
            {@const secret = s.rows[0]?.secret ?? false}
            <h3 class="hist-sec" id="{uid}-{s.field}">{s.title}</h3>
            <ul class="hist-list" aria-labelledby="{uid}-{s.field}">
              {#each s.rows as r (r.key)}
                <li class="hist-row">
                  <div class="hist-main">
                    {#if r.empty}
                      <p class="hist-val muted">Empty</p>
                    {:else if secret}
                      <p class="hist-val pw" aria-label={r.key in shown ? undefined : "Hidden"}>{r.key in shown ? shown[r.key] : MASK}</p>
                    {:else}
                      <p class="hist-val sel-text">{r.value}</p>
                    {/if}
                    <p class="hist-meta">{meta(r)}</p>
                  </div>
                  <div class="hist-acts">
                    {#if secret && !r.empty}
                      <button type="button" class="icon-btn" aria-label={r.key in shown ? `Hide earlier ${s.title.toLowerCase()}` : `Show earlier ${s.title.toLowerCase()}`}
                        title={r.key in shown ? "Hide" : "Show"} aria-pressed={r.key in shown} onclick={() => peek(r)}><Morph a="eye" b="eye-off" on={r.key in shown} /></button>
                    {/if}
                    {#if !r.empty}
                      <button type="button" class="icon-btn" class:done={copied === r.key} aria-label="Copy earlier {s.title.toLowerCase()}" title="Copy" onclick={() => copy(r)}><Morph a="copy" b="check" on={copied === r.key} /></button>
                    {/if}
                    {#if canRemove}
                      <button type="button" class="icon-btn" aria-label="Remove this {s.title.toLowerCase()} and older ones" title="Remove this and older values"
                        onclick={() => (removing = { row: r, title: s.title })}><Icon name="trash" size={16} /></button>
                    {/if}
                    {#if canRestore}
                      <button type="button" class="hist-restore" disabled={busy} aria-label="Restore {s.title.toLowerCase()} from {when(r.atMs)}"
                        title="Make this the current {s.title.toLowerCase()} again" onclick={() => restore(r, s.title)}>Restore</button>
                    {/if}
                  </div>
                </li>
              {/each}
            </ul>
          {/each}
        </div>
      {/if}
    {/if}
    {#if removedNote}<p class="hist-deleted" id="{uid}-deleted">{DELETED_NOTICE}</p>{/if}
    {#if error}<p class="notice hist-notice" role="alert">{error}</p>{/if}
    <span class="sr-only" role="status" aria-live="polite">{note}</span>
  </section>
{/if}
{#if removing}
  <Reauth title={removeValueTitle(removing.title)} body={REMOVE_VALUE_BODY} action="Remove" onclose={() => (removing = null)} run={removeOlder} />
{/if}
