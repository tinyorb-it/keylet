<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    ApiError, copyField, getItem, hidePocket, list, lock, onPocketShown, openMain, revealField, search, settingsGet, totpCodes,
    type Field, type ItemDetail, type ItemSummary, type TotpCode,
  } from "./api.ts";
  import { applyTheme, friendly, groupCode, refreshStatus, status } from "./store.ts";
  import CodeButton from "./CodeButton.svelte";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import Mono from "./Mono.svelte";
  import Morph from "./Morph.svelte";
  import { COPY_FLASH_MS } from "./motion.ts";
  import Unlock from "./Unlock.svelte";

  let query = $state("");
  let recent = $state<ItemSummary[]>([]);
  let found = $state<ItemSummary[]>([]);
  let next = $state<string | null>(null);
  let codes = $state<TotpCode[]>([]);
  let sel = $state(0);
  let error = $state("");
  let copied = $state<{ id: string; field: Field } | null>(null);
  let openId = $state<string | null>(null);
  let item = $state<ItemDetail | null>(null);
  let shown = $state<string | null>(null);
  let genOpen = $state(false);
  /** The first list and the codes have both arrived: until then the list area is empty, not "No logins yet". */
  let ready = $state(false);
  let searchEl = $state<HTMLInputElement>();
  let seq = 0;
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  let revealTimer: ReturnType<typeof setTimeout> | undefined;

  const unlocked = $derived($status?.state === "unlocked");
  const searchMode = $derived(query.trim().length > 0);
  const rows = $derived(searchMode ? found : recent);
  const itemCode = $derived(codes.find((c) => c.itemId === openId));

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

  async function load() {
    await guard(async () => {
      const p = await list({ kind: "login", limit: 50 });
      recent = p.items;
      next = p.next;
      sel = 0;
    });
  }
  async function more() {
    if (!next) return;
    const cursor = next;
    await guard(async () => {
      const p = await list({ kind: "login", limit: 50, cursor });
      recent = [...recent, ...p.items];
      next = p.next;
    });
  }
  function onQuery() {
    const q = query.trim();
    const mine = ++seq;
    sel = 0;
    if (!q) return void (found = []);
    void guard(async () => {
      const r = await search(q, { kind: "login", limit: 50 });
      if (mine === seq) found = r;
    });
  }
  async function loadCodes() {
    try {
      codes = await totpCodes();
    } catch {
      codes = [];
    }
  }

  async function copy(id: string, field: Field): Promise<boolean> {
    if (!(await guard(() => copyField(id, field)))) return false;
    copied = { id, field };
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => (copied = null), COPY_FLASH_MS);
    return true;
  }
  async function copyAndHide(id: string, field: Field) {
    if (await copy(id, field)) setTimeout(() => void hidePocket().catch(() => {}), 350);
  }
  async function openItem(id: string) {
    openId = id;
    item = null;
    shown = null;
    error = "";
    genOpen = false;
    try {
      item = await getItem(id);
    } catch (e) {
      error = friendly(e);
      openId = null;
    }
  }
  async function back() {
    openId = null;
    item = null;
    shown = null;
    clearTimeout(revealTimer);
    await tick();
    searchEl?.focus();
  }
  async function reveal() {
    if (!openId) return;
    if (shown !== null) {
      shown = null;
      return;
    }
    await guard(async () => {
      shown = await revealField(openId!, "password");
      clearTimeout(revealTimer);
      revealTimer = setTimeout(() => (shown = null), 15000);
    });
  }

  function move(d: number) {
    if (!rows.length) return;
    sel = (sel + d + rows.length) % rows.length;
    void tick().then(() => document.getElementById(`row-${sel}`)?.scrollIntoView({ block: "nearest" }));
  }
  function onSearchKey(e: KeyboardEvent) {
    const r = rows[sel];
    if (e.key === "ArrowDown") (e.preventDefault(), move(1));
    else if (e.key === "ArrowUp") (e.preventDefault(), move(-1));
    else if (e.key === "ArrowRight" && r && !query) (e.preventDefault(), void openItem(r.id));
    else if (e.key === "Enter" && r) {
      e.preventDefault();
      if (e.altKey) {
        if (r.hasTotp) void copyAndHide(r.id, "totp");
        else error = "That login has no code.";
      } else void copyAndHide(r.id, e.shiftKey ? "username" : "password");
    }
  }
  function onWindowKey(e: KeyboardEvent) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "g" && unlocked) {
      e.preventDefault();
      genOpen = !genOpen;
      return;
    }
    if (e.key !== "Escape") return;
    e.preventDefault();
    if (genOpen) genOpen = false;
    else if (openId) void back();
    else if (query) {
      query = "";
      onQuery();
      searchEl?.focus();
    } else void hidePocket().catch(() => {});
  }

  function reset() {
    query = "";
    found = [];
    openId = null;
    item = null;
    shown = null;
    genOpen = false;
    error = "";
  }

  onMount(() => {
    // The Theme setting (Light / Dark) reaches the Pocket too, not only the OS's.
    const theme = () => void settingsGet().then((s) => applyTheme(s.theme)).catch(() => {});
    theme();
    const off = onPocketShown(() => {
      theme();
      void refreshStatus().then(() => {
        if (unlocked) {
          void Promise.all([load(), loadCodes()]).then(() => (ready = true));
          searchEl?.focus();
        }
      });
    });
    return () => void off.then((f) => f());
  });

  // Drop everything the moment the vault locks; reload when it unlocks.
  $effect(() => {
    if (!unlocked) {
      recent = [];
      found = [];
      codes = [];
      ready = false;
      reset();
    } else {
      void Promise.all([load(), loadCodes()]).then(() => (ready = true));
    }
  });
  $effect(() => {
    if (unlocked && !openId && !genOpen && searchEl) searchEl.focus();
  });
  $effect(() => {
    if (!unlocked) return;
    const h = setInterval(() => void loadCodes(), 1000);
    return () => clearInterval(h);
  });

  const RING = 2 * Math.PI * 9;
</script>

<svelte:window onkeydown={onWindowKey} />

{#snippet copyBtn(id: string, field: Field, label: string, ic: string)}
  {@const done = copied?.id === id && copied.field === field}
  <button type="button" class="icon-btn" class:done aria-label={done ? "Copied" : label} title={done ? "Copied" : label} tabindex={-1} onclick={(e) => (e.stopPropagation(), void copy(id, field))}>
    <Morph a={ic} b="check" on={done} />
  </button>
{/snippet}

<main class="shell" aria-label="Keylet Pocket">
  {#if !$status}
    <section class="center" aria-busy="true"><p class="muted">Opening…</p></section>
  {:else if $status.state === "removed"}
    <section class="center">
      <div class="hero-icon"><Icon name="shield" /></div>
      <h1>This device was removed from the vault</h1>
      <p class="muted">Open the Keylet window to set Keylet up again.</p>
      <button class="primary" onclick={() => openMain()}>Open Keylet</button>
    </section>
  {:else if $status.state === "none"}
    <section class="center">
      <div class="hero-icon"><Icon name="key" /></div>
      <h1>Set up Keylet</h1>
      <p class="muted">Create your vault in the Keylet window, then your logins will be here.</p>
      <button class="primary" onclick={() => openMain()}>Open Keylet</button>
    </section>
  {:else if !unlocked}
    <Unlock />
  {:else if openId}
    <div class="bar"><button class="ghost" onclick={back}><Icon name="back" />Back</button></div>
    <div class="body">
      {#if item}
        <div class="item-head">
          <Mono title={item.title} host={item.host} size={44} />
          <div class="item-title">
            <h2>{item.title}</h2>
            {#if item.urls[0]}<p class="muted trunc">{item.urls[0]}</p>{/if}
          </div>
        </div>
        <dl class="fields" style="margin-top:0">
          {#if item.username}
            <div class="field code-field">
              <div style="min-width:0"><dt>Username</dt><dd class="trunc">{item.username}</dd></div>
              {@render copyBtn(item.id, "username", "Copy username", "copy")}
            </div>
          {/if}
          {#if item.hasPassword}
            <div class="field code-field">
              <div style="min-width:0"><dt>Password</dt><dd class="trunc" style={shown !== null ? "font-family:var(--keylet-font-secret)" : ""}>{shown ?? "••••••••••"}</dd></div>
              <span style="display:flex">
                <button type="button" class="icon-btn" aria-label={shown !== null ? "Hide password" : "Show password"} aria-pressed={shown !== null} onclick={reveal}><Morph a="eye" b="eye-off" on={shown !== null} /></button>
                {@render copyBtn(item.id, "password", "Copy password", "copy")}
              </span>
            </div>
          {/if}
          {#if item.hasTotp}
            <!-- The code is the copy button (round 8, #22): press it, it says "Copied" for 1.5 s. -->
            <div class="field code-field">
              <div><dt>Code</dt><dd><CodeButton class="code" code={itemCode ? groupCode(itemCode.code) : "······"} low={!!itemCode && itemCode.remaining <= 5} copied={copied?.id === item.id && copied.field === "totp"} onclick={() => copy(item!.id, "totp")} /></dd></div>
              {#if itemCode}
                <span class="ring" class:low={itemCode.remaining <= 5} role="img" aria-label="{itemCode.remaining} seconds left">
                  <svg viewBox="0 0 22 22" width="30" height="30"><circle class="track" cx="11" cy="11" r="9" /><circle class="arc" cx="11" cy="11" r="9" stroke-dasharray={RING} stroke-dashoffset={RING * (1 - itemCode.remaining / itemCode.period)} /></svg>
                  <span>{itemCode.remaining}</span>
                </span>
              {/if}
            </div>
          {/if}
        </dl>
        {#if item.hasPasskey}<p class="chip-line"><span class="chip">Passkey saved</span></p>{/if}
      {:else}
        <!-- Same shape as the header, so the page does not jump when the login arrives. -->
        <div class="item-head" aria-busy="true" aria-label="Loading"><span class="mono skel" style="--s:44px"></span><div class="item-title"><div class="skel-text">&nbsp;</div></div></div>
      {/if}
      {#if error}<p class="notice pk-notice" role="alert">{error}</p>{/if}
    </div>
  {:else}
    <div class="search">
      <span class="search-ic"><Icon name="search" /></span>
      <input bind:this={searchEl} bind:value={query} oninput={onQuery} onkeydown={onSearchKey} type="text" placeholder="Search your logins" aria-label="Search your logins" aria-controls="rows" aria-activedescendant={rows.length ? `row-${sel}` : undefined} autocomplete="off" autocapitalize="off" spellcheck="false" />
      {#if query}
        <button class="clear" aria-label="Clear search" tabindex={-1} onclick={() => ((query = ""), onQuery(), searchEl?.focus())}><Icon name="close" /></button>
      {/if}
    </div>

    <div class="body" id="body">
      {#if !ready}
        <!-- The list area keeps its place until the logins and codes are both in. -->
        <div class="body-wait" aria-busy="true"></div>
      {:else}
      {#if !searchMode && codes.length}
        <h2 class="section">Codes</h2>
        <div class="codes" role="group" aria-label="Codes">
          {#each codes.slice(0, 8) as c (c.itemId)}
            <button type="button" class="code-card" class:low={c.remaining <= 5} aria-label="Copy code for {c.title}" onclick={() => copy(c.itemId, "totp")}>
              <span class="cc-title trunc">{c.title}</span>
              <span class="cc-code swap" class:on={copied?.id === c.itemId && copied.field === "totp"}><span class="sw-a">{groupCode(c.code)}</span><span class="sw-b">Copied</span></span>
              <span class="bar-t"><span style="width:{(c.remaining / c.period) * 100}%"></span></span>
            </button>
          {/each}
        </div>
      {/if}
      <h2 class="section">{searchMode ? "Results" : "Logins"}</h2>
      {#if rows.length}
        <ul id="rows" class="rows" role="listbox" aria-label={searchMode ? "Search results" : "Logins"}>
          {#each rows as r, i (r.id)}
            <li id={`row-${i}`} role="option" aria-selected={i === sel} class="row" class:sel={i === sel} onmousemove={() => (sel = i)}>
              <button class="row-main" tabindex={-1} onclick={() => openItem(r.id)}>
                <Mono title={r.title} host={r.host} size={30} />
                <span class="row-text">
                  <span class="row-title trunc" title={r.title}>{r.title}</span>
                  {#if r.subtitle}<span class="row-sub trunc">{r.subtitle}</span>{/if}
                </span>
              </button>
              <span class="row-actions" class:show={i === sel}>
                {@render copyBtn(r.id, "username", "Copy username", "user")}
                {@render copyBtn(r.id, "password", "Copy password", "key")}
                {#if r.hasTotp}{@render copyBtn(r.id, "totp", "Copy code", "code")}{/if}
              </span>
            </li>
          {/each}
        </ul>
        {#if !searchMode && next}<button class="ghost more" onclick={more}>Show more</button>{/if}
      {:else}
        <div class="empty">
          <p class="empty-title">{searchMode ? `Nothing found for “${query.trim()}”` : "No logins yet"}</p>
          <p class="muted">{searchMode ? "Check the spelling or try part of the name." : "Add logins in the Keylet window, or save them from your browser."}</p>
        </div>
      {/if}
      {/if}
      {#if error}<p class="notice pk-notice" role="alert">{error}</p>{/if}
    </div>

    <footer class="foot">
      <span class="hints" aria-label="Enter copies the password, Shift+Enter the username, Alt+Enter the code">
        <span class="hint"><kbd>↵</kbd>password</span><span class="hint"><kbd>⇧↵</kbd>user</span><span class="hint"><kbd>Alt↵</kbd>code</span>
      </span>
      <button class="icon-btn" aria-label="Open password generator (Ctrl+G)" title="Generator (Ctrl+G)" onclick={() => (genOpen = true)}><Icon name="spark" /></button>
      <button class="icon-btn" aria-label="Open Keylet window" title="Open Keylet" onclick={() => openMain()}><Icon name="shield" /></button>
      <button class="icon-btn" aria-label="Lock Keylet" title="Lock" onclick={() => lock()}><Icon name="lock" /></button>
    </footer>
  {/if}
  {#if genOpen && unlocked}<Generator onclose={() => (genOpen = false)} />{/if}
</main>
