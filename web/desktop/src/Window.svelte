<script lang="ts">
  // The vault window, laid out like the Mac's NavigationSplitView: a sidebar (search, Logins ·
  // Codes · Trash, the list) and a detail pane, each topped by a toolbar of icon buttons. The
  // editor, Settings and Devices open as sheets over the window, like the Mac's sheets and
  // Settings window.
  import { onMount, tick } from "svelte";
  import {
    ApiError, copyField, deleteForever, onItemsChanged, onSyncChanged, emptyTrash, list, lock, restore, search, settingsGet, totpCodes, trash,
    type Field, type ItemDetail, type ItemSummary, type TotpCode,
  } from "./api.ts";
  import { applyTheme, friendly, groupCode, refreshStatus } from "./store.ts";
  import Detail from "./Detail.svelte";
  import Devices from "./Devices.svelte";
  import Dialogs, { type Kind } from "./Dialogs.svelte";
  import Editor from "./Editor.svelte";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import Mono from "./Mono.svelte";
  import Ring from "./Ring.svelte";
  import Settings from "./Settings.svelte";
  import { customTitleBar, dragRegion } from "./Caption.svelte";

  type View = "logins" | "codes" | "trash";
  const SECTIONS: { id: View; label: string; key: string }[] = [
    { id: "logins", label: "Logins", key: "Control+1" },
    { id: "codes", label: "Codes", key: "Control+2" },
    { id: "trash", label: "Trash", key: "Control+3" },
  ];

  let view = $state<View>("logins");
  let rows = $state<ItemSummary[]>([]);
  let codes = $state<TotpCode[]>([]);
  let next = $state<string | null>(null);
  let query = $state("");
  let selId = $state<string | null>(null);
  let mode = $state<"view" | "edit" | "new">("view");
  let editTarget = $state<ItemDetail | null>(null);
  /** The login the detail pane shows (from Detail), so the toolbar's star is right in Codes too. */
  let shown = $state<ItemDetail | null>(null);
  /** The sidebar can be hidden, like the Mac's (Ctrl+Alt+S). */
  let sideOpen = $state(true);
  let rev = $state(0);
  let dlg = $state<Kind | null>(null);
  let sheet = $state<"settings" | "devices" | null>(null);
  let genOpen = $state(false);
  let confirmDel = $state<string | null>(null);
  let error = $state("");
  let loaded = $state(false);
  let copiedCode = $state<string | null>(null);
  let searchEl = $state<HTMLInputElement>();
  let detailEl = $state<ReturnType<typeof Detail>>();
  let seq = 0;
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  const trashed = $derived(view === "trash");
  const shownCodes = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return q ? codes.filter((c) => c.title.toLowerCase().includes(q)) : codes;
  });
  /** The ids the sidebar lists, in order (rows or code rows). */
  const ids = $derived(view === "codes" ? shownCodes.map((c) => c.itemId) : rows.map((r) => r.id));
  const hasSel = $derived(!!selId && ids.includes(selId));
  const editing = $derived(mode !== "view");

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
    if (view === "codes") {
      await loadCodes(keep);
      return;
    }
    await guard(async () => {
      const q = query.trim();
      const p = q && !trashed ? { items: await search(q, 50), next: null } : await list({ trashed, limit: 50 });
      if (mine !== seq) return;
      rows = p.items;
      next = p.next;
      loaded = true;
      selId = keep && rows.some((r) => r.id === keep) ? keep : (rows[0]?.id ?? null);
    });
  }
  async function loadCodes(keep?: string | null) {
    try {
      codes = await totpCodes();
      loaded = true;
      if (keep !== undefined) selId = keep && codes.some((c) => c.itemId === keep) ? keep : (codes[0]?.itemId ?? null);
      else if (!selId || !codes.some((c) => c.itemId === selId)) selId = codes[0]?.itemId ?? null;
    } catch (e) {
      error = friendly(e);
      if (e instanceof ApiError && e.code === "locked") void refreshStatus();
    }
  }
  async function more() {
    if (!next) return;
    const cursor = next;
    await guard(async () => {
      const p = await list({ trashed, limit: 50, cursor });
      rows = [...rows, ...p.items];
      next = p.next;
    });
  }
  function onQuery() {
    if (view === "codes") {
      if (selId && !shownCodes.some((c) => c.itemId === selId)) selId = shownCodes[0]?.itemId ?? null;
      return;
    }
    void load(selId);
  }
  function go(v: View) {
    if (v === view) return;
    view = v;
    mode = "view";
    query = "";
    error = "";
    selId = null;
    rows = [];
    codes = [];
    loaded = false;
    void load();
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
    if (await guard(() => trash(id))) {
      if (view === "codes") void loadCodes(null);
      else advance(id);
    }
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
    sheet = null;
    if (view === "trash") go("logins");
    editTarget = null;
    mode = "new";
  }
  function startEdit(d: ItemDetail | null | undefined) {
    if (!d || trashed) return;
    editTarget = d;
    mode = "edit";
  }
  async function saved(d: ItemDetail) {
    mode = "view";
    rev++;
    if (view === "codes" && !d.hasTotp) {
      view = "logins";
      query = "";
    }
    await load(d.id);
  }
  function copyField_(f: Field) {
    if (mode === "view" && !trashed && hasSel) void detailEl?.copy(f);
  }
  async function copyCode(id: string) {
    if (await guard(() => copyField(id, "totp"))) {
      copiedCode = id;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copiedCode = null), 1600);
    }
  }
  async function focusSearch() {
    sideOpen = true;
    if (view === "trash") go("logins");
    await tick();
    searchEl?.focus();
    searchEl?.select();
  }
  function onRowKey(e: KeyboardEvent, i: number) {
    const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = ids[i + d];
    if (!n) return;
    select(n);
    void tick().then(() => document.getElementById(`r-${n}`)?.focus());
  }
  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown" && ids[0]) {
      e.preventDefault();
      document.getElementById(`r-${selId ?? ids[0]}`)?.focus();
    } else if (e.key === "Escape" && query) {
      e.stopPropagation();
      query = "";
      onQuery();
    }
  }
  function onSegKey(e: KeyboardEvent) {
    const i = SECTIONS.findIndex((s) => s.id === view);
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = SECTIONS[(i + d + SECTIONS.length) % SECTIONS.length];
    if (!n) return;
    go(n.id);
    void tick().then(() => document.getElementById(`seg-${n.id}`)?.focus());
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape" && sheet && !dlg && !genOpen && !document.querySelector(".sheet [role=dialog], .modal")) {
      e.preventDefault();
      sheet = null;
      return;
    }
    if (dlg || genOpen || confirmDel || editing) return;
    const mod = e.ctrlKey || e.metaKey;
    if (!mod) return;
    const t = e.target as HTMLElement | null;
    const typing = !!t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT");
    const c = e.code;
    let handled = true;
    if (c === "Comma") sheet = "settings";
    else if (c === "KeyS" && e.altKey && !e.shiftKey) sideOpen = !sideOpen;
    else if (c === "KeyL" && !e.altKey) void lock();
    else if (sheet) handled = false;
    else if (c === "Digit1" && !e.shiftKey && !e.altKey) go("logins");
    else if (c === "Digit2" && !e.shiftKey && !e.altKey) go("codes");
    else if (c === "Digit3" && !e.shiftKey && !e.altKey) go("trash");
    else if (c === "KeyN" && !e.altKey) startNew();
    else if (c === "KeyF" && !e.altKey) void focusSearch();
    else if (c === "KeyD" && !e.altKey && !e.shiftKey && !typing && !trashed && hasSel) void detailEl?.toggleFavorite();
    else if (c === "KeyE" && !e.altKey && !e.shiftKey) {
      if (hasSel && !trashed && shown) startEdit(shown);
      else handled = false;
    } else if (c === "KeyG" && e.altKey) genOpen = true;
    else if (c === "KeyC" && e.altKey && e.shiftKey) copyField_("totp");
    else if (c === "KeyC" && e.altKey) copyField_("username");
    else if (c === "KeyC" && e.shiftKey && !typing) copyField_("password");
    else if (c === "Backspace" && e.altKey) {
      if (trashed && selId) confirmDel = selId;
      else handled = false;
    } else if (c === "Backspace" && !typing) void doTrash();
    else if (c === "KeyR" && e.shiftKey && trashed) void doRestore();
    else handled = false;
    if (handled) e.preventDefault();
  }

  onMount(() => {
    // A sync round, or the browser extension, changed the vault: reload what's listed.
    const offSync = onSyncChanged(() => void load(selId));
    const offItems = onItemsChanged(() => void load(selId));
    void settingsGet().then((s) => applyTheme(s.theme)).catch(() => {});
    void load();
    // The Codes list ticks every second.
    const t = setInterval(() => { if (view === "codes") void loadCodes(); }, 1000);
    window.addEventListener("keydown", onKey);
    return () => {
      clearInterval(t);
      clearTimeout(copiedTimer);
      window.removeEventListener("keydown", onKey);
      void offSync.then((f) => f());
      void offItems.then((f) => f());
    };
  });
</script>

<div class="win" class:no-side={!sideOpen}>
  {#if sideOpen}
  <aside class="sidebar" aria-label="Vault">
    <div class="tb" use:dragRegion>
      <span class="tb-space"></span>
      <div class="capsule" role="group" aria-label="Vault actions">
        <button class="tb-btn" aria-label="New login" title="New login (Ctrl+N)" disabled={editing} onclick={startNew}><Icon name="plus" size={18} /></button>
        <button class="tb-btn" aria-label="Generator" title="Password generator (Ctrl+Alt+G)" onclick={() => (genOpen = true)}><Icon name="dice" size={18} /></button>
        <button class="tb-btn" aria-label="Lock" title="Lock Keylet (Ctrl+L)" onclick={() => lock()}><Icon name="lock" size={18} /></button>
      </div>
      <button class="tb-btn round" aria-label="Hide sidebar" title="Hide sidebar (Ctrl+Alt+S)" onclick={() => (sideOpen = false)}><Icon name="sidebar" size={18} /></button>
    </div>
    {#if !trashed}
      <div class="search sb-search">
        <span class="search-ic"><Icon name="search" /></span>
        <input bind:this={searchEl} type="text" bind:value={query} oninput={onQuery} onkeydown={onSearchKey}
          placeholder="Search" aria-label={view === "codes" ? "Search codes" : "Search logins"} autocomplete="off" spellcheck="false" />
        {#if query}<button class="clear" aria-label="Clear search" onclick={() => { query = ""; onQuery(); searchEl?.focus(); }}><Icon name="close" /></button>{/if}
      </div>
    {/if}
    <div class="seg sb-seg" role="tablist" aria-label="Section" tabindex="-1" onkeydown={onSegKey}>
      {#each SECTIONS as s (s.id)}
        <button id="seg-{s.id}" role="tab" aria-selected={view === s.id} tabindex={view === s.id ? 0 : -1}
          aria-keyshortcuts={s.key} title="{s.label} ({s.key.replace('Control', 'Ctrl')})" onclick={() => go(s.id)}>{s.label}</button>
      {/each}
    </div>
    {#if error}<p class="notice" role="alert">{error}</p>{/if}

    <div class="sb-list" role="tabpanel" aria-label={SECTIONS.find((s) => s.id === view)?.label}>
      {#if loaded && ids.length === 0}
        <div class="unavail">
          <Icon name={view === "codes" ? "clock" : view === "trash" ? "trash" : "key"} size={34} />
          <p class="unavail-title">{query ? "No matches" : view === "codes" ? "No one-time codes" : trashed ? "Trash is empty" : "No logins yet"}</p>
          <p class="muted">{query ? "Try a different search." : view === "codes" ? "Logins with a one-time code show up here." : trashed ? "Logins you remove wait here." : "Add your first login with the + button."}</p>
        </div>
      {:else if view === "codes"}
        <ul class="rows">
          {#each shownCodes as c, i (c.itemId)}
            <li class="row" class:sel={c.itemId === selId}>
              <button id="r-{c.itemId}" class="row-main" aria-current={c.itemId === selId ? "true" : undefined} onclick={() => select(c.itemId)} onkeydown={(e) => onRowKey(e, i)}>
                <Mono title={c.title} size={28} />
                <span class="row-text"><span class="row-title trunc">{c.title}</span></span>
                <span class="row-code" class:low={c.remaining <= 5} aria-label="Code {c.code}">{groupCode(c.code)}</span>
                <Ring remaining={c.remaining} period={c.period} size={22} />
              </button>
              <button class="icon-btn" class:done={copiedCode === c.itemId} aria-label="Copy code for {c.title}" title="Copy code" onclick={() => copyCode(c.itemId)}>
                <Icon name={copiedCode === c.itemId ? "check" : "copy"} />
              </button>
            </li>
          {/each}
        </ul>
      {:else}
        <ul class="rows">
          {#each rows as r, i (r.id)}
            <li class="row" class:sel={r.id === selId}>
              <button id="r-{r.id}" class="row-main" aria-current={r.id === selId ? "true" : undefined} onclick={() => select(r.id)} onkeydown={(e) => onRowKey(e, i)}>
                <Mono title={r.title} size={28} />
                <span class="row-text"><span class="row-title trunc">{r.title}</span>{#if r.subtitle}<span class="row-sub trunc">{r.subtitle}</span>{/if}</span>
                {#if r.favorite}<span class="row-ic row-fav" title="Favorite"><Icon name="star-fill" size={13} /><span class="sr-only">Favorite</span></span>{/if}
                {#if r.hasTotp}<span class="row-ic" title="Has a one-time code"><Icon name="shield" size={14} /><span class="sr-only">Has a code</span></span>{/if}
              </button>
            </li>
          {/each}
        </ul>
        {#if next}<button class="ghost more" onclick={more}>Show more</button>{/if}
      {/if}
    </div>
    {#if trashed && rows.length}
      <div class="sb-foot"><button class="secondary small" onclick={() => (dlg = "confirm-empty")}><Icon name="trash" />Empty Trash…</button></div>
    {/if}
  </aside>
  {/if}

  <section class="detailcol" aria-label="Details">
    <div class="tb" class:has-caption={customTitleBar} use:dragRegion>
      {#if !sideOpen}
        <button class="tb-btn round" aria-label="Show sidebar" title="Show sidebar (Ctrl+Alt+S)" onclick={() => (sideOpen = true)}><Icon name="sidebar" size={18} /></button>
      {/if}
      <span class="tb-title">Keylet</span>
      <span class="tb-space"></span>
      {#if hasSel && mode === "view"}
        <div class="capsule" role="group" aria-label="Login actions">
          {#if trashed}
            <button class="tb-btn" aria-label="Restore" title="Restore this login (Ctrl+Shift+R)" onclick={doRestore}><Icon name="restore" size={18} /></button>
            <button class="tb-btn danger" aria-label="Delete forever…" title="Delete this login forever (Ctrl+Alt+Backspace)" onclick={() => (confirmDel = selId)}><Icon name="trash" size={18} /></button>
          {:else}
            <button class="tb-btn" aria-label="Edit" title="Edit this login (Ctrl+E)" disabled={!shown} onclick={() => startEdit(shown)}><Icon name="pencil" size={18} /></button>
            <button class="tb-btn" aria-label={shown?.favorite ? "Remove from favorites" : "Add to favorites"} aria-pressed={!!shown?.favorite} disabled={!shown}
              title={shown?.favorite ? "Remove from favorites (Ctrl+D)" : "Add to favorites (Ctrl+D)"} onclick={() => detailEl?.toggleFavorite()}>
              <Icon name={shown?.favorite ? "star-fill" : "star"} size={18} />
            </button>
            <button class="tb-btn" aria-label="Move to Trash" title="Move to Trash (Ctrl+Backspace)" onclick={doTrash}><Icon name="trash" size={18} /></button>
          {/if}
        </div>
      {/if}
      <div class="capsule" role="group" aria-label="Window actions">
        <button class="tb-btn" aria-label="Devices" title="Devices and sync" aria-pressed={sheet === "devices"} onclick={() => (sheet = "devices")}><Icon name="devices" size={18} /></button>
        <button class="tb-btn" aria-label="Settings" title="Settings (Ctrl+,)" aria-pressed={sheet === "settings"} onclick={() => (sheet = "settings")}><Icon name="sliders" size={18} /></button>
        {#if !sideOpen}<button class="tb-btn" aria-label="Lock" title="Lock Keylet (Ctrl+L)" onclick={() => lock()}><Icon name="lock" size={18} /></button>{/if}
      </div>
    </div>
    <div class="detail-scroll">
      {#if hasSel && selId}
        <Detail bind:this={detailEl} id={selId} {trashed} {rev} ongone={() => void load()} onchanged={() => void load(selId)} onitem={(d) => (shown = d)} />
      {:else}
        <div class="unavail detail-empty">
          <Icon name={trashed ? "trash" : "keyview"} size={40} />
          <p class="unavail-title">{loaded ? (trashed && ids.length === 0 ? "Nothing to restore" : "Select a login") : ""}</p>
        </div>
      {/if}
    </div>
  </section>
</div>

{#if editing}
  <div class="sheet-wrap">
    <button class="sheet-scrim" tabindex="-1" aria-label="Cancel" onclick={() => (mode = "view")}></button>
    <div class="sheet editor-sheet">
      {#if mode === "new"}
        <Editor item={null} onsaved={saved} oncancel={() => (mode = "view")} ongenerator={() => (genOpen = true)} />
      {:else if editTarget}
        {#key editTarget.id}<Editor item={editTarget} onsaved={saved} oncancel={() => (mode = "view")} ongenerator={() => (genOpen = true)} />{/key}
      {/if}
    </div>
  </div>
{/if}

{#if sheet}
  <div class="sheet-wrap">
    <button class="sheet-scrim" tabindex="-1" aria-label="Close" onclick={() => (sheet = null)}></button>
    <div class="sheet big-sheet" aria-label={sheet === "settings" ? "Settings" : "Devices"}>
      <button class="icon-btn sheet-close" aria-label="Close" title="Close (Esc)" onclick={() => (sheet = null)}><Icon name="close" /></button>
      {#if sheet === "settings"}
        <Settings onaction={(k) => (dlg = k)} />
      {:else}
        <Devices />
      {/if}
    </div>
  </div>
{/if}

{#if dlg}
  <Dialogs kind={dlg} onclose={() => (dlg = null)} onchanged={() => void load(selId)} onempty={doEmpty} />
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
