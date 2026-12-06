<script lang="ts">
  // The vault window, laid out like the Mac's NavigationSplitView: a sidebar (search, Logins ·
  // Codes · Trash, the list) and a detail pane, each topped by a toolbar of icon buttons. The
  // editor, Settings and Devices open as sheets over the window, like the Mac's sheets and
  // Settings window.
  import { onMount, tick } from "svelte";
  import {
    ApiError, copyField, deleteForever, favoriteMany, onItemsChanged, onSyncChanged, emptyTrash, list, lock, restore, search, settingsGet, totpCodes, trash, trashMany,
    type Field, type ItemDetail, type ItemSummary, type TotpCode,
  } from "./api.ts";
  import { applyTheme, friendly, groupCode, refreshStatus } from "./store.ts";
  import { NONE, exit as bulkExit, extend as bulkExtend, prune as bulkPrune, selectAll as bulkSelectAll, toggle as bulkToggle, type Bulk } from "./bulk.ts";
  import Detail from "./Detail.svelte";
  import Devices from "./Devices.svelte";
  import Dialogs, { type Kind } from "./Dialogs.svelte";
  import Editor from "./Editor.svelte";
  import CodeButton from "./CodeButton.svelte";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import MidText from "./MidText.svelte";
  import Modal from "./Modal.svelte";
  import Morph from "./Morph.svelte";
  import Mono from "./Mono.svelte";
  import Ring from "./Ring.svelte";
  import Settings from "./Settings.svelte";
  import { customTitleBar, dragRegion } from "./Caption.svelte";
  import { COPY_FLASH_MS, dur } from "./motion.ts";
  import { fade } from "svelte/transition";
  import { SIDEBAR_DEFAULT, SIDEBAR_MIN, restoreWidth, sidebarMax, snapWidth } from "./sidebar.ts";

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
  /** The list scrolled under the toolbar and search: they blur what slides beneath them (#33). */
  let listScrolled = $state(false);
  let headH = $state(140);
  /** A login that was just saved: its row flashes a wash (DESIGN.md "Rows"). */
  let flashId = $state<string | null>(null);
  /** The login that is leaving the list (Trash, restore, delete): only its row fades out. */
  let leaving = $state<string | null>(null);
  let flashTimer: ReturnType<typeof setTimeout> | undefined;
  let leaveTimer: ReturnType<typeof setTimeout> | undefined;
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  /** Esc closed the open item: lists reloading in the background must not open the first one again. */
  let userClosed = false;
  /** The checkbox mode of the Logins list (#29): the row icon is its checkbox. */
  let bulk = $state<Bulk>(NONE);
  let bulkBusy = $state(false);

  // The sidebar's width (round 8, #23): drag the divider, arrow keys on it, double click resets.
  const SB_KEY = "keylet.sidebarWidth";
  let innerW = $state(860);
  let sbWidth = $state(SIDEBAR_DEFAULT);
  let resizing = $state(false);
  const sbMax = $derived(sidebarMax(innerW));
  const sbShown = $derived(Math.min(sbWidth, sbMax));
  try {
    sbWidth = restoreWidth(localStorage.getItem(SB_KEY));
  } catch {
    /* storage can be unavailable; the default width is fine */
  }
  function saveWidth() {
    try {
      localStorage.setItem(SB_KEY, String(sbWidth));
    } catch {
      /* the width just isn't remembered */
    }
  }
  function resetWidth() {
    sbWidth = SIDEBAR_DEFAULT;
    saveWidth();
  }
  function startResize(e: PointerEvent) {
    if (e.button !== 0) return;
    e.preventDefault();
    const el = e.currentTarget as HTMLElement;
    el.setPointerCapture(e.pointerId);
    const x0 = e.clientX;
    const w0 = sbShown;
    resizing = true;
    const move = (m: PointerEvent) => (sbWidth = snapWidth(w0 + m.clientX - x0, sbMax));
    const up = () => {
      resizing = false;
      el.removeEventListener("pointermove", move);
      el.removeEventListener("pointerup", up);
      el.removeEventListener("pointercancel", up);
      saveWidth();
    };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerup", up);
    el.addEventListener("pointercancel", up);
  }
  function onResizeKey(e: KeyboardEvent) {
    const step = e.shiftKey ? 48 : 16;
    if (e.key === "ArrowLeft") sbWidth = snapWidth(sbShown - step, sbMax);
    else if (e.key === "ArrowRight") sbWidth = snapWidth(sbShown + step, sbMax);
    else if (e.key === "Home" || e.key === "Enter") sbWidth = SIDEBAR_DEFAULT;
    else return;
    e.preventDefault();
    saveWidth();
  }

  const trashed = $derived(view === "trash");
  const shownCodes = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return q ? codes.filter((c) => c.title.toLowerCase().includes(q)) : codes;
  });
  /** The ids the sidebar lists, in order (rows or code rows). */
  const ids = $derived(view === "codes" ? shownCodes.map((c) => c.itemId) : rows.map((r) => r.id));
  const bulkOn = $derived(bulk.active && view === "logins");
  /** Every checked login is already a favorite: the star then takes the star away. */
  const allFav = $derived(bulk.ids.size > 0 && rows.filter((r) => bulk.ids.has(r.id)).every((r) => r.favorite));
  const hasSel = $derived(!!selId && ids.includes(selId));
  const editing = $derived(mode !== "view");
  /** The login actions in the toolbar are there, or their place is kept empty (no layout shift). */
  const showActions = $derived(hasSel && mode === "view");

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
      selId = keep && rows.some((r) => r.id === keep) ? keep : userClosed ? null : (rows[0]?.id ?? null);
    });
  }
  async function loadCodes(keep?: string | null) {
    try {
      codes = await totpCodes();
      loaded = true;
      if (keep !== undefined) selId = keep && codes.some((c) => c.itemId === keep) ? keep : userClosed ? null : (codes[0]?.itemId ?? null);
      else if (!userClosed && (!selId || !codes.some((c) => c.itemId === selId))) selId = codes[0]?.itemId ?? null;
      else if (selId && !codes.some((c) => c.itemId === selId)) selId = null;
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
    bulk = bulkExit();
    mode = "view";
    query = "";
    error = "";
    userClosed = false;
    shown = null;
    selId = null;
    rows = [];
    codes = [];
    loaded = false;
    void load();
  }
  function select(id: string) {
    userClosed = false;
    selId = id;
    mode = "view";
  }
  /** Esc: closes the open item, back to the empty detail pane, and keeps the list row focused. */
  function closeItem() {
    const id = selId;
    userClosed = true;
    selId = null;
    shown = null;
    if (id) void tick().then(() => document.getElementById(`r-${id}`)?.focus());
  }
  function leave(id: string) {
    leaving = id;
    clearTimeout(leaveTimer);
    leaveTimer = setTimeout(() => (leaving = null), 400);
  }
  function advance(id: string) {
    leave(id);
    const i = rows.findIndex((r) => r.id === id);
    rows = rows.filter((r) => r.id !== id);
    userClosed = false;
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
  // ---- bulk selection (#29): click a row's icon to check it, Shift-click for a range, Ctrl+A for all, Esc or Done to leave.
  function pick(id: string, range: boolean) {
    bulk = range ? bulkExtend(bulk, id, ids) : bulkToggle(bulk, id);
  }
  function endBulk() {
    bulk = bulkExit();
  }
  /** Stars every checked login, or takes the star away when they all have it. Then the mode ends. */
  async function bulkFavorite() {
    if (bulkBusy || bulk.ids.size === 0) return;
    const picked = [...bulk.ids];
    const on = !allFav;
    bulkBusy = true;
    const ok = await guard(() => favoriteMany(picked, on));
    if (ok) endBulk();
    // Reload either way: a failure part-way leaves the first ones done.
    rev++;
    await load(selId);
    bulkBusy = false;
  }
  async function bulkTrash() {
    if (bulkBusy || bulk.ids.size === 0) return;
    const picked = [...bulk.ids];
    bulkBusy = true;
    const ok = await guard(() => trashMany(picked));
    if (ok) endBulk();
    if (selId && picked.includes(selId)) {
      userClosed = false;
      selId = null;
      shown = null;
    }
    // Reload either way: a failure part-way leaves the first ones trashed.
    await load(selId);
    bulkBusy = false;
  }
  // Rows that leave the list (a search, a sync, a trash) leave the selection too.
  $effect(() => {
    if (!bulk.active) return;
    const next = bulkPrune(bulk, view === "logins" ? ids : []);
    if (next !== bulk) bulk = next;
  });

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
    userClosed = false;
    mode = "view";
    rev++;
    flashId = d.id;
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => (flashId = null), 1500);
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
      copiedTimer = setTimeout(() => (copiedCode = null), COPY_FLASH_MS);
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
    // Space checks the row, as it does in a file list (the icon's own button is for the pointer).
    if (e.key === " " && view === "logins" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const id = ids[i];
      if (id) {
        e.preventDefault();
        pick(id, e.shiftKey);
      }
      return;
    }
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
    if (e.key === "Escape" && bulkOn && !sheet && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
      e.preventDefault();
      endBulk();
      return;
    }
    if (e.key === "Escape" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey && !sheet && selId) {
      e.preventDefault();
      closeItem();
      return;
    }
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
    else if (c === "KeyA" && !e.altKey && !e.shiftKey && !typing && bulkOn) bulk = bulkSelectAll(bulk, ids);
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
      clearTimeout(flashTimer);
      clearTimeout(leaveTimer);
      window.removeEventListener("keydown", onKey);
      void offSync.then((f) => f());
      void offItems.then((f) => f());
    };
  });
</script>

<svelte:window bind:innerWidth={innerW} />

<div class="win" class:no-side={!sideOpen} class:resizing style="--sb-w:{sbShown}px">
  {#if sideOpen}
  <aside class="sidebar" aria-label="Vault">
    <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <div class="sb-resize" role="separator" aria-orientation="vertical" aria-label="Resize sidebar. Arrow keys change the width, Home or double click resets it."
      aria-valuenow={sbShown} aria-valuemin={SIDEBAR_MIN} aria-valuemax={sbMax} tabindex="0"
      onpointerdown={startResize} ondblclick={resetWidth} onkeydown={onResizeKey}></div>
    <!-- The list scrolls under the head (toolbar, search, sections), which blurs what slides beneath it. -->
    <div class="sb-body">
    <div class="sb-head" class:scrolled={listScrolled} bind:offsetHeight={headH}>
      <div class="tb" use:dragRegion>
        <span class="tb-space"></span>
        <div class="capsule" role="group" aria-label="Vault actions">
          <button class="tb-btn" aria-label="New login" title="New login (Ctrl+N)" disabled={editing} onclick={startNew}><Icon name="plus" size={21} /></button>
          <button class="tb-btn" aria-label="Generator" title="Password generator (Ctrl+Alt+G)" onclick={() => (genOpen = true)}><Icon name="dice" size={21} /></button>
          <button class="tb-btn" aria-label="Lock" title="Lock Keylet (Ctrl+L)" onclick={() => lock()}><Icon name="lock" size={21} /></button>
        </div>
        <button class="tb-btn round" aria-label="Hide sidebar" title="Hide sidebar (Ctrl+Alt+S)" onclick={() => (sideOpen = false)}><Icon name="sidebar" size={21} /></button>
      </div>
      <!-- In the Trash the search keeps its place, empty and hidden, so the list does not jump. -->
      <div class="search sb-search" class:reserved={trashed} inert={trashed}>
        <span class="search-ic"><Icon name="search" /></span>
        <input bind:this={searchEl} type="text" bind:value={query} oninput={onQuery} onkeydown={onSearchKey}
          placeholder="Search" aria-label={view === "codes" ? "Search codes" : "Search logins"} autocomplete="off" spellcheck="false" />
        {#if query}<button class="clear" aria-label="Clear search" onclick={() => { query = ""; onQuery(); searchEl?.focus(); }}><Icon name="close" /></button>{/if}
      </div>
      <div class="seg sb-seg" role="tablist" aria-label="Section" tabindex="-1" onkeydown={onSegKey}>
        {#each SECTIONS as s (s.id)}
          <button id="seg-{s.id}" role="tab" aria-selected={view === s.id} tabindex={view === s.id ? 0 : -1}
            aria-keyshortcuts={s.key} title="{s.label} ({s.key.replace('Control', 'Ctrl')})" onclick={() => go(s.id)}>{s.label}</button>
        {/each}
      </div>
    </div>

    <div class="sb-list" role="tabpanel" aria-label={SECTIONS.find((s) => s.id === view)?.label} style="--head-h:{headH}px"
      onscroll={(e) => (listScrolled = e.currentTarget.scrollTop > 2)}>
      {#if loaded && ids.length === 0}
        <div class="unavail">
          <Icon name={view === "codes" ? "clock" : view === "trash" ? "trash" : "key"} size={34} />
          <p class="unavail-title">{query ? "No matches" : view === "codes" ? "No one-time codes" : trashed ? "Trash is empty" : "No logins yet"}</p>
          <p class="muted">{query ? "Try a different search." : view === "codes" ? "Logins with a one-time code show up here." : trashed ? "Logins you remove wait here." : "Add your first login with the + button."}</p>
        </div>
      {:else if view === "codes"}
        <ul class="rows">
          {#each shownCodes as c, i (c.itemId)}
            <!-- The code is the copy button: no copy icon. The row itself opens the login. -->
            <li class="row" class:sel={c.itemId === selId}>
              <button id="r-{c.itemId}" class="row-main" aria-current={c.itemId === selId ? "true" : undefined} onclick={() => select(c.itemId)} onkeydown={(e) => onRowKey(e, i)}>
                <Mono title={c.title} host={c.host} size={28} />
                <span class="row-text"><span class="row-title trunc">{c.title}</span>{#if c.host}<span class="row-sub trunc">{c.host.replace(/^www\./, "")}</span>{/if}</span>
              </button>
              <span class="row-meta">
                <CodeButton class="row-code" code={groupCode(c.code)} low={c.remaining <= 5} copied={copiedCode === c.itemId} label="Copy code for {c.title}" onclick={() => copyCode(c.itemId)} />
                <Ring remaining={c.remaining} period={c.period} size={22} />
              </span>
            </li>
          {/each}
        </ul>
      {:else}
        <ul class="rows">
          {#each rows as r, i (r.id)}
            {@const canPick = view === "logins"}
            {@const checked = bulk.ids.has(r.id)}
            <li class="row" class:sel={r.id === selId} class:flash={r.id === flashId} class:has-pick={canPick} class:picking={canPick && bulk.active} class:checked out:fade={{ duration: leaving === r.id ? dur(160) : 0 }}>
              {#if canPick}
                <!-- The icon is also the row's checkbox. Its own button is for the pointer; the keyboard checks a row with Space. -->
                <button type="button" class="row-pick" tabindex="-1" aria-pressed={checked} aria-label="Select {r.title}"
                  title={bulk.active ? "Select (Shift-click for a range)" : "Select several logins"} onclick={(e) => pick(r.id, e.shiftKey)}>
                  <span class="pick-mono"><Mono title={r.title} host={r.host} size={28} /></span>
                  <span class="pick-box" class:on={checked} aria-hidden="true">{#if checked}<span class="pick-dot"><Icon name="check" size={11} /></span>{:else}<span class="pick-ring"></span>{/if}</span>
                </button>
              {/if}
              <button id="r-{r.id}" class="row-main" aria-current={r.id === selId ? "true" : undefined} onclick={() => select(r.id)} onkeydown={(e) => onRowKey(e, i)}>
                {#if !canPick}<Mono title={r.title} host={r.host} size={28} />{/if}
                <span class="row-text"><span class="row-title trunc">{r.title}</span>{#if r.subtitle}<span class="row-sub"><MidText text={r.subtitle} /></span>{/if}</span>
                <!-- Two slots, star then shield, kept even when empty so the icons line up from row to row. -->
                <span class="row-meta">
                  <span class="row-ic row-fav">{#if r.favorite}<Icon name="star-fill" size={12} /><span class="sr-only">Favorite</span>{/if}</span>
                  <span class="row-ic">{#if r.hasTotp}<Icon name="shield" size={12} /><span class="sr-only">Has a code</span>{/if}</span>
                </span>
              </button>
            </li>
          {/each}
        </ul>
        {#if next}<button class="ghost more" onclick={more}>Show more</button>{/if}
      {/if}
    </div>
    </div>
    {#if trashed && rows.length}
      <div class="sb-foot"><button class="secondary small" onclick={() => (dlg = "confirm-empty")}><Icon name="trash" />Empty Trash…</button></div>
    {/if}
    {#if bulkOn}
      <!-- Favourite and Move to Trash for the checked logins. Export of a subset isn't in the core, so it isn't offered. -->
      <div class="bulk-bar" role="toolbar" aria-label="Selected logins">
        <span class="bulk-count" role="status">{bulk.ids.size === 0 ? "None selected" : `${bulk.ids.size} selected`}</span>
        <button type="button" class="icon-btn" disabled={bulk.ids.size === 0 || bulkBusy} aria-pressed={allFav}
          aria-label={allFav ? "Remove from favorites" : "Add to favorites"} title={allFav ? "Remove from favorites" : "Add to favorites"} onclick={bulkFavorite}>
          <Morph a="star" b="star-fill" on={allFav} size={18} />
        </button>
        <button type="button" class="icon-btn" disabled={bulk.ids.size === 0 || bulkBusy} aria-label="Move to Trash" title="Move to Trash" onclick={bulkTrash}><Icon name="trash" size={18} /></button>
        <button type="button" class="secondary small" title="Done (Esc)" onclick={endBulk}>Done</button>
      </div>
    {/if}
    <!-- Errors float over the foot of the sidebar: they never push the list around. -->
    {#if error}<p class="notice sb-notice" class:above-bar={bulkOn} role="alert">{error}</p>{/if}
  </aside>
  {/if}

  <section class="detailcol" aria-label="Details">
    <div class="tb" class:has-caption={customTitleBar} use:dragRegion>
      {#if !sideOpen}
        <button class="tb-btn round" aria-label="Show sidebar" title="Show sidebar (Ctrl+Alt+S)" onclick={() => (sideOpen = true)}><Icon name="sidebar" size={21} /></button>
      {/if}
      <span class="tb-title">Keylet</span>
      <span class="tb-space"></span>
      <div class="capsule" class:reserved={!showActions} inert={!showActions} role="group" aria-label="Login actions">
          {#if trashed}
            <button class="tb-btn" aria-label="Restore" title="Restore this login (Ctrl+Shift+R)" onclick={doRestore}><Icon name="restore" size={21} /></button>
            <button class="tb-btn danger" aria-label="Delete forever…" title="Delete this login forever (Ctrl+Alt+Backspace)" onclick={() => (confirmDel = selId)}><Icon name="trash" size={21} /></button>
          {:else}
            <button class="tb-btn" aria-label="Edit" title="Edit this login (Ctrl+E)" disabled={!shown} onclick={() => startEdit(shown)}><Icon name="pencil" size={21} /></button>
            <button class="tb-btn" aria-label={shown?.favorite ? "Remove from favorites" : "Add to favorites"} aria-pressed={!!shown?.favorite} disabled={!shown}
              title={shown?.favorite ? "Remove from favorites (Ctrl+D)" : "Add to favorites (Ctrl+D)"} onclick={() => detailEl?.toggleFavorite()}>
              <Morph a="star" b="star-fill" on={!!shown?.favorite} size={21} />
            </button>
            <button class="tb-btn" aria-label="Move to Trash" title="Move to Trash (Ctrl+Backspace)" onclick={doTrash}><Icon name="trash" size={21} /></button>
          {/if}
      </div>
      <div class="capsule" role="group" aria-label="Window actions">
        {#if !sideOpen}<button class="tb-btn" aria-label="Lock" title="Lock Keylet (Ctrl+L)" onclick={() => lock()}><Icon name="lock" size={21} /></button>{/if}
        <button class="tb-btn" aria-label="Devices" title="Devices and sync" aria-pressed={sheet === "devices"} onclick={() => (sheet = "devices")}><Icon name="devices" size={21} /></button>
        <button class="tb-btn" aria-label="Settings" title="Settings (Ctrl+,)" aria-pressed={sheet === "settings"} onclick={() => (sheet = "settings")}><Icon name="sliders" size={21} /></button>
      </div>
    </div>
    <div class="detail-scroll">
      {#if hasSel && selId}
        <Detail bind:this={detailEl} id={selId} {trashed} {rev} ongone={() => void load()} onchanged={() => void load(selId)} onitem={(d) => (shown = d)} />
      {:else}
        <div class="unavail detail-empty">
          <Icon name={trashed ? "trash" : "keyview"} size={40} />
          <p class="unavail-title">{loaded ? (trashed && ids.length === 0 ? "Nothing to restore" : "Select a login") : " "}</p>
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
    <div class="sheet big-sheet" class:settings-sheet={sheet === "settings"} aria-label={sheet === "settings" ? "Settings" : "Devices"}>
      <button class="icon-btn sheet-close" aria-label="Close" title="Close (Esc)" onclick={() => (sheet = null)}><Icon name="close" /></button>
      {#if sheet === "settings"}
        <Settings onaction={(k) => (dlg = k)} ondevices={() => (sheet = "devices")} />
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
