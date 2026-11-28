<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    ApiError, deleteForever, onItemsChanged, onSyncChanged, emptyTrash, list, lock, restore, search, settingsGet, trash,
    type Field, type ItemDetail, type ItemSummary,
  } from "./api.ts";
  import { applyTheme, friendly, refreshStatus } from "./store.ts";
  import Codes from "./Codes.svelte";
  import Detail from "./Detail.svelte";
  import Devices from "./Devices.svelte";
  import Dialogs, { type Kind } from "./Dialogs.svelte";
  import Editor from "./Editor.svelte";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import Mono from "./Mono.svelte";
  import Settings from "./Settings.svelte";

  type View = "logins" | "codes" | "trash" | "devices" | "settings";
  const NAV: { id: View; label: string; key?: string }[] = [
    { id: "logins", label: "Logins", key: "Ctrl+1" }, { id: "codes", label: "Codes", key: "Ctrl+2" },
    { id: "trash", label: "Trash", key: "Ctrl+3" }, { id: "devices", label: "Devices" }, { id: "settings", label: "Settings", key: "Ctrl+," },
  ];

  let view = $state<View>("logins");
  let rows = $state<ItemSummary[]>([]);
  let next = $state<string | null>(null);
  let query = $state("");
  let selId = $state<string | null>(null);
  let mode = $state<"view" | "edit" | "new">("view");
  let editTarget = $state<ItemDetail | null>(null);
  let rev = $state(0);
  let dlg = $state<Kind | null>(null);
  let genOpen = $state(false);
  let confirmDel = $state<string | null>(null);
  let error = $state("");
  let loaded = $state(false);
  let searchEl = $state<HTMLInputElement>();
  let detailEl = $state<ReturnType<typeof Detail>>();
  let seq = 0;

  const listy = $derived(view === "logins" || view === "trash");
  const trashed = $derived(view === "trash");
  const sel = $derived(rows.find((r) => r.id === selId) ?? null);
  const title = $derived(view === "trash" ? "Trash" : "Logins");

  async function guard(fn: () => Promise<unknown>): Promise<boolean> {
    error = "";
    try {
      await fn();
      return true;
    } catch (e) {
      error = friendly(e);
      if (e instanceof ApiError && e.code === "locked") void refreshStatus();
      return false;
    }
  }
  async function load(keep?: string | null) {
    const mine = ++seq;
    await guard(async () => {
      const p = await list({ trashed: trashed, limit: 50 });
      if (mine !== seq) return;
      rows = p.items;
      next = p.next;
      loaded = true;
      selId = keep && rows.some((r) => r.id === keep) ? keep : (rows[0]?.id ?? null);
    });
  }
  async function more() {
    if (!next) return;
    const cursor = next;
    await guard(async () => {
      const p = await list({ trashed: trashed, limit: 50, cursor });
      rows = [...rows, ...p.items];
      next = p.next;
    });
  }
  function onQuery() {
    const q = query.trim();
    if (!q) return void load(selId);
    const mine = ++seq;
    void guard(async () => {
      const r = await search(q, 50);
      if (mine !== seq) return;
      rows = r;
      next = null;
      selId = r[0]?.id ?? null;
    });
  }
  function go(v: View) {
    if (v === view) return;
    view = v;
    mode = "view";
    query = "";
    error = "";
    selId = null;
    rows = [];
    loaded = false;
    if (v === "logins" || v === "trash") void load();
  }
  function select(id: string) {
    selId = id;
    mode = "view";
  }
  function advance(id: string) {
    const i = rows.findIndex((r) => r.id === id);
    rows = rows.filter((r) => r.id !== id);
    selId = rows[Math.min(i, rows.length - 1)]?.id ?? null;
    mode = "view";
  }

  async function doTrash() {
    if (!selId || trashed) return;
    const id = selId;
    if (await guard(() => trash(id))) advance(id);
  }
  async function doRestore() {
    if (!selId || !trashed) return;
    const id = selId;
    if (await guard(() => restore(id))) advance(id);
  }
  async function doDelete() {
    const id = confirmDel;
    confirmDel = null;
    if (id && (await guard(() => deleteForever(id)))) advance(id);
  }
  async function doEmpty() {
    await emptyTrash();
    rows = [];
    selId = null;
  }
  function startNew() {
    if (view !== "logins") go("logins");
    editTarget = null;
    mode = "new";
  }
  function startEdit(d: ItemDetail) {
    editTarget = d;
    mode = "edit";
  }
  async function saved(d: ItemDetail) {
    mode = "view";
    query = "";
    rev++;
    await load(d.id);
  }
  function copyField(f: Field) {
    if (mode === "view" && !trashed) void detailEl?.copy(f);
  }
  async function focusSearch() {
    if (view !== "logins") go("logins");
    await tick();
    searchEl?.focus();
    searchEl?.select();
  }
  function onRowKey(e: KeyboardEvent, i: number) {
    const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = rows[i + d];
    if (!n) return;
    select(n.id);
    void tick().then(() => document.getElementById(`r-${n.id}`)?.focus());
  }
  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown" && rows[0]) {
      e.preventDefault();
      document.getElementById(`r-${selId ?? rows[0].id}`)?.focus();
    } else if (e.key === "Escape" && query) {
      query = "";
      onQuery();
    }
  }

  function onKey(e: KeyboardEvent) {
    if (dlg || genOpen || confirmDel) return;
    const mod = e.ctrlKey || e.metaKey;
    if (!mod) return;
    const t = e.target as HTMLElement | null;
    const typing = !!t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT");
    const c = e.code;
    let handled = true;
    if (c === "Digit1" && !e.shiftKey && !e.altKey) go("logins");
    else if (c === "Digit2" && !e.shiftKey && !e.altKey) go("codes");
    else if (c === "Digit3" && !e.shiftKey && !e.altKey) go("trash");
    else if (c === "Comma") go("settings");
    else if (c === "KeyN" && !e.altKey) startNew();
    else if (c === "KeyD" && !e.altKey && !e.shiftKey && !typing && mode === "view" && !trashed) void detailEl?.toggleFavorite();
    else if (c === "KeyF" && !e.altKey) void focusSearch();
    else if (c === "KeyL" && !e.altKey) void lock();
    else if (c === "KeyE" && !e.altKey && !e.shiftKey) {
      const d = detailEl?.current();
      if (d && mode === "view" && !trashed) startEdit(d);
      else handled = false;
    } else if (c === "KeyG" && e.altKey) genOpen = true;
    else if (c === "KeyC" && e.altKey && e.shiftKey) copyField("totp");
    else if (c === "KeyC" && e.altKey) copyField("username");
    else if (c === "KeyC" && e.shiftKey && !typing) copyField("password");
    else if (c === "Backspace" && e.altKey) {
      if (trashed && selId) confirmDel = selId;
      else handled = false;
    } else if (c === "Backspace" && !typing) void doTrash();
    else if (c === "KeyR" && e.shiftKey && trashed) void doRestore();
    else handled = false;
    if (handled) e.preventDefault();
  }

  onMount(() => {
    // A sync round that brought changes reloads the open list.
    const offSync = onSyncChanged(() => { if (listy) void load(selId); });
    // The browser extension saved something while this window is open.
    const offItems = onItemsChanged(() => { if (listy) void load(selId); });
    void settingsGet().then((s) => applyTheme(s.theme)).catch(() => {});
    void load();
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      void offSync.then((f) => f());
      void offItems.then((f) => f());
    };
  });
</script>

<div class="win">
  <nav class="side" aria-label="Sections">
    <p class="brand side-brand">Keylet</p>
    <button class="primary side-new" onclick={startNew}>New login</button>
    <ul class="nav">
      {#each NAV as n (n.id)}
        <li>
          <button class="nav-item" aria-current={view === n.id ? "page" : undefined} onclick={() => go(n.id)} aria-keyshortcuts={n.key?.replace("Ctrl+", "Control+")}>
            {n.label}{#if n.key}<kbd>{n.key}</kbd>{/if}
          </button>
        </li>
      {/each}
    </ul>
    <div class="side-foot">
      <button class="ghost" onclick={() => (genOpen = true)}><Icon name="spark" />Generator</button>
      <button class="ghost" onclick={() => lock()}><Icon name="lock" />Lock</button>
    </div>
  </nav>

  {#if listy}
    <section class="listpane" aria-label={title}>
      <header class="pane-head lp-head">
        <h2 class="dlg-title">{title}</h2>
        {#if trashed && rows.length}<button class="ghost" onclick={() => (dlg = "confirm-empty")}>Empty Trash…</button>{/if}
      </header>
      {#if !trashed}
        <div class="search lp-search">
          <span class="search-ic"><Icon name="search" /></span>
          <input bind:this={searchEl} type="text" bind:value={query} oninput={onQuery} onkeydown={onSearchKey} placeholder="Search logins" aria-label="Search logins" autocomplete="off" spellcheck="false" />
          {#if query}<button class="clear" aria-label="Clear search" onclick={() => { query = ""; onQuery(); searchEl?.focus(); }}><Icon name="close" /></button>{/if}
        </div>
      {/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="body lp-body">
        {#if loaded && rows.length === 0}
          <div class="empty">
            <p class="empty-title">{query ? "No matches" : trashed ? "Trash is empty" : "No logins yet"}</p>
            <p class="muted">{query ? "Try another search." : trashed ? "Logins you delete wait here until you remove them for good." : "Add your first login to get started."}</p>
            {#if !query && !trashed}<button class="primary" onclick={startNew}>New login</button>{/if}
          </div>
        {:else}
          <ul class="rows">
            {#each rows as r, i (r.id)}
              <li class="row" class:sel={r.id === selId}>
                <button id="r-{r.id}" class="row-main" aria-current={r.id === selId ? "true" : undefined} onclick={() => select(r.id)} onkeydown={(e) => onRowKey(e, i)}>
                  <Mono title={r.title} size={32} />
                  <span class="row-text"><span class="row-title trunc">{r.title}</span><span class="row-sub trunc">{r.subtitle}</span></span>
                  {#if r.favorite}<span class="row-fav" title="Favorite"><Icon name="star-fill" size={13} /><span class="sr-only">Favorite</span></span>{/if}
                  {#if r.hasTotp}<span class="chip">Code</span>{/if}
                </button>
              </li>
            {/each}
          </ul>
          {#if next}<button class="ghost more" onclick={more}>Show more</button>{/if}
        {/if}
      </div>
    </section>
    <div class="detailpane">
      {#if mode === "new"}
        {#key "new"}<Editor item={null} onsaved={saved} oncancel={() => (mode = "view")} ongenerator={() => (genOpen = true)} />{/key}
      {:else if mode === "edit" && editTarget}
        {#key editTarget.id}<Editor item={editTarget} onsaved={saved} oncancel={() => (mode = "view")} ongenerator={() => (genOpen = true)} />{/key}
      {:else if sel}
        <Detail bind:this={detailEl} id={sel.id} {trashed} {rev} onedit={startEdit} ontrash={doTrash} onrestore={doRestore}
          ondelete={() => (confirmDel = sel.id)} ongone={() => void load()} onchanged={() => void load(selId)} />
      {:else}
        <div class="empty detail-empty"><p class="muted">{loaded ? "Select a login to see it here." : ""}</p></div>
      {/if}
    </div>
  {:else if view === "codes"}
    <div class="widepane"><Codes /></div>
  {:else if view === "settings"}
    <div class="widepane"><Settings onaction={(k) => (dlg = k)} /></div>
  {:else}
    <div class="widepane"><Devices /></div>
  {/if}
</div>

{#if dlg}
  <Dialogs kind={dlg} onclose={() => (dlg = null)} onchanged={() => { if (listy) void load(selId); }} onempty={doEmpty} />
{/if}
{#if genOpen}
  <div class="gen-host"><Generator onclose={() => (genOpen = false)} /></div>
{/if}
{#if confirmDel}
  <Modal title="Delete forever" onclose={() => (confirmDel = null)}>
    <div class="mform">
      <p>This login is deleted for good. This can't be undone.</p>
      <div class="confirm-actions">
        <button class="secondary" onclick={() => (confirmDel = null)}>Cancel</button>
        <button class="primary danger-fill" onclick={doDelete}>Delete forever</button>
      </div>
    </div>
  </Modal>
{/if}
