<script lang="ts">
  import { onMount, tick } from "svelte";
  import { ClientError, onState, popup } from "./client.ts";
  import type { ActiveTabMatches, CopyField, ItemInfo, ListItem, MatchItem, TotpInfo, UiState } from "./types.ts";

  // ---------------------------------------------------------------- state
  let ui = $state<UiState | null>(null);
  let tab = $state<ActiveTabMatches | null>(null);
  let query = $state("");
  let results = $state<ListItem[]>([]);
  let next = $state<string | undefined>(undefined);
  let searching = $state(false);
  let sel = $state(0);
  let error = $state("");
  let copied = $state<{ id: string; field: CopyField } | null>(null);
  let busy = $state(false);
  let launching = $state(false);

  let openId = $state<string | null>(null);
  let item = $state<ItemInfo | null>(null);
  let totp = $state<TotpInfo | null>(null);
  let confirming = $state(false);

  let genOpen = $state(false);
  let genPw = $state("");
  let genCopied = $state(false);

  let searchEl = $state<HTMLInputElement>();
  let searchSeq = 0;
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  const ready = $derived(ui?.phase === "ready");
  const searchMode = $derived(query.trim().length > 0);
  const siteItems = $derived(tab?.items ?? []);
  const rowCount = $derived(searchMode ? results.length : siteItems.length);
  const tabHost = $derived(hostOf(tab?.origin ?? null));
  const forThisSite = $derived(!!item && siteItems.some((m) => m.id === item!.id));

  // ---------------------------------------------------------------- helpers
  const ERRORS: Record<string, string> = {
    locked: "Keylet is locked. Unlock it and try again.",
    not_found: "That login isn't in Keylet anymore.",
    no_match: "That login isn't for this site.",
    bad_request: "This page can't be used here. Try a regular website.",
    denied: "Keylet said no. Check the app and try again.",
    busy: "Keylet is busy. Try again in a moment.",
    no_tab: "Couldn't find the page you're on.",
    no_page: "Couldn't reach this page. Reload it and try again.",
    noapp: "Keylet isn't running.",
    disconnected: "Lost touch with Keylet. Try again.",
    session: "Lost touch with Keylet. Try again.",
    unpaired: "This browser isn't connected to Keylet yet.",
    timeout: "Keylet took too long to answer. Try again.",
    no_response: "Keylet isn't answering. Try again.",
    insecure: "Keylet won't fill a login on a page that isn't secure.",
  };
  const PAIR_ERRORS: Record<string, string> = {
    denied: "Keylet didn't approve this browser. You can try again.",
    busy: "Keylet is busy with another request. Try again in a moment.",
    timeout: "That took too long. Try connecting again.",
    noapp: "Keylet isn't running. Open it, then connect.",
    error: "Couldn't connect to Keylet. Try again.",
  };
  const friendly = (e: unknown) => ERRORS[e instanceof ClientError ? e.code : "error"] ?? "Something went wrong. Try again.";

  function hostOf(origin: string | null): string {
    if (!origin) return "";
    try {
      return new URL(origin).host;
    } catch {
      return origin;
    }
  }
  function urlHost(u: string): string {
    try {
      return new URL(u).host || u;
    } catch {
      return u;
    }
  }
  function initial(title: string): string {
    const m = title.trim().match(/[\p{L}\p{N}]/u);
    return (m ? m[0] : "•").toUpperCase();
  }
  const HUES = ["rose", "orange", "amber", "green", "teal", "blue", "indigo", "purple"];
  function hue(title: string): string {
    let h = 0;
    for (const c of title.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return `var(--keylet-mono-${HUES[h % HUES.length]})`;
  }
  function groupCode(code: string): string {
    if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
    if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
    return code;
  }
  function closePopup() {
    try {
      window.close();
    } catch {
      /* harness */
    }
  }
  async function guard(fn: () => Promise<unknown>): Promise<boolean> {
    error = "";
    try {
      await fn();
      return true;
    } catch (e) {
      error = friendly(e);
      return false;
    }
  }

  // ---------------------------------------------------------------- loading
  async function loadSite() {
    if (ui?.phase !== "ready") return;
    try {
      tab = await popup.matchesForActiveTab();
      sel = 0;
    } catch (e) {
      tab = { origin: null, secure: false, items: [] };
      error = friendly(e);
    }
  }
  async function runSearch(q: string, cursor?: string) {
    const seq = ++searchSeq;
    searching = true;
    try {
      const r = await popup.list(q.trim(), cursor);
      if (seq !== searchSeq) return;
      results = cursor ? [...results, ...r.items] : r.items;
      next = r.next;
      if (!cursor) sel = 0;
      error = "";
    } catch (e) {
      if (seq === searchSeq) error = friendly(e);
    } finally {
      if (seq === searchSeq) searching = false;
    }
  }
  let debounce: ReturnType<typeof setTimeout> | undefined;
  function onQuery() {
    clearTimeout(debounce);
    if (!query.trim()) {
      searchSeq++;
      results = [];
      next = undefined;
      searching = false;
      sel = 0;
      return;
    }
    searching = true;
    // A search is ~3 ms in the app: run it on every keystroke (one per frame at most); stale answers are dropped by seq.
    debounce = setTimeout(() => void runSearch(query), 0);
  }

  // ---------------------------------------------------------------- actions
  async function copy(id: string, field: CopyField) {
    if (!(await guard(() => popup.copy(id, field)))) return;
    copied = { id, field };
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => (copied = null), 1600);
  }
  async function fill(id: string, force = false) {
    busy = true;
    const ok = await guard(() => popup.fillActiveTab(id, force));
    busy = false;
    if (ok) closePopup();
  }
  async function openItem(id: string) {
    openId = id;
    item = null;
    totp = null;
    confirming = false;
    error = "";
    genOpen = false;
    try {
      item = await popup.item(id);
    } catch (e) {
      error = friendly(e);
      openId = null;
    }
  }
  async function back() {
    openId = null;
    item = null;
    totp = null;
    confirming = false;
    error = "";
    await tick();
    searchEl?.focus();
  }
  function startFill() {
    if (!item) return;
    if (forThisSite) return void fill(item.id);
    if (!tab?.origin) return;
    if (!tab.secure) {
      error = ERRORS.insecure!;
      return;
    }
    confirming = true;
  }
  function itemSite(i: ItemInfo): string {
    const u = i.urls[0];
    return u ? urlHost(u) : i.title;
  }

  async function openGen() {
    genOpen = true;
    genCopied = false;
    if (!genPw) await regenerate();
  }
  async function regenerate() {
    genCopied = false;
    await guard(async () => {
      genPw = (await popup.generate()).password;
    });
  }
  async function copyGen() {
    // A generated password is not a vault secret, so the page clipboard is acceptable here.
    try {
      await navigator.clipboard.writeText(genPw);
      genCopied = true;
      setTimeout(() => (genCopied = false), 1600);
    } catch {
      error = "Couldn't copy. Select the password and copy it by hand.";
    }
  }
  type Seg = { t: string; k: "d" | "s" | "c" };
  function segments(pw: string): Seg[] {
    const out: Seg[] = [];
    for (const ch of pw) {
      const k = /\d/.test(ch) ? "d" : /[\p{L}]/u.test(ch) ? "c" : "s";
      const last = out[out.length - 1];
      if (last && last.k === k) last.t += ch;
      else out.push({ t: ch, k });
    }
    return out;
  }

  async function launch() {
    launching = true;
    await guard(async () => {
      ui = await popup.launchApp();
    });
    // The poll below keeps refreshing; stop the spinner after a while.
    setTimeout(() => (launching = false), 12000);
  }

  // ---------------------------------------------------------------- keyboard
  function move(d: number) {
    if (!rowCount) return;
    sel = (sel + d + rowCount) % rowCount;
    void tick().then(() => document.getElementById(`row-${sel}`)?.scrollIntoView({ block: "nearest" }));
  }
  function activate() {
    if (searchMode) {
      const r = results[sel];
      if (r) void openItem(r.id);
    } else {
      const m = siteItems[sel];
      if (m) void fill(m.id);
    }
  }
  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown") (e.preventDefault(), move(1));
    else if (e.key === "ArrowUp") (e.preventDefault(), move(-1));
    else if (e.key === "Enter") (e.preventDefault(), activate());
    else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "c" && !searchMode) {
      const el = e.currentTarget as HTMLInputElement;
      if (el.selectionStart === el.selectionEnd && siteItems[sel]) (e.preventDefault(), void copy(siteItems[sel]!.id, "password"));
    }
  }
  function onWindowKey(e: KeyboardEvent) {
    if (e.key !== "Escape") return;
    e.preventDefault();
    if (genOpen) genOpen = false;
    else if (confirming) confirming = false;
    else if (openId) void back();
    else if (query) {
      query = "";
      onQuery();
      searchEl?.focus();
    }
  }

  // ---------------------------------------------------------------- lifecycle
  onMount(() => {
    const off = onState((s) => {
      const was = ui?.phase;
      ui = s;
      if (s.phase === "ready" && was !== "ready") void loadSite();
    });
    void guard(async () => {
      ui = await popup.getState();
      await loadSite();
    });
    return off;
  });

  // Auto-refresh while the app is not running.
  $effect(() => {
    if (ui?.phase !== "noapp") return;
    const t = setInterval(() => void popup.getState().then((s) => (ui = s)).catch(() => {}), 1500);
    return () => clearInterval(t);
  });
  $effect(() => {
    if (ui && ui.phase !== "noapp") launching = false;
  });

  // Focus the search field when the list is showing.
  $effect(() => {
    if (ready && !openId && searchEl) searchEl.focus();
  });

  // Countdown: poll only while the item view is open and the item has a code.
  $effect(() => {
    const id = openId;
    if (!id || !item?.has_totp || item.id !== id) return;
    let alive = true;
    const tickTotp = async () => {
      try {
        const t = await popup.totp(id);
        if (alive) totp = t;
      } catch (e) {
        if (alive) error = friendly(e);
      }
    };
    void tickTotp();
    const h = setInterval(tickTotp, 1000);
    return () => {
      alive = false;
      clearInterval(h);
    };
  });

  const RING = 2 * Math.PI * 9;
</script>

<svelte:window onkeydown={onWindowKey} />

{#snippet icon(name: string)}
  <!-- Lucide (ISC License, https://lucide.dev), as in the desktop app. -->
  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    {#if name === "user"}<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" /><circle cx="12" cy="7" r="4" />
    {:else if name === "key"}<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z" /><circle cx="16.5" cy="7.5" r=".5" fill="currentColor" />
    {:else if name === "code"}<rect width="20" height="12" x="2" y="6" rx="2" /><path d="M12 12h.01" /><path d="M17 12h.01" /><path d="M7 12h.01" />
    {:else if name === "check"}<path d="M20 6 9 17l-5-5" />
    {:else if name === "search"}<path d="m21 21-4.34-4.34" /><circle cx="11" cy="11" r="8" />
    {:else if name === "back"}<path d="m15 18-6-6 6-6" />
    {:else if name === "chev"}<path d="m9 18 6-6-6-6" />
    {:else if name === "lock"}<rect width="18" height="11" x="3" y="11" rx="2" ry="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" />
    {:else if name === "spark"}<path d="M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z" /><path d="M20 2v4" /><path d="M22 4h-4" /><circle cx="4" cy="20" r="2" />
    {:else if name === "refresh"}<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" /><path d="M21 3v5h-5" /><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" /><path d="M8 16H3v5" />
    {:else if name === "copy"}<path d="M15 2a2 2 0 0 1 1.414.586l4 4A2 2 0 0 1 21 8v7a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z" /><path d="M15 2v4a2 2 0 0 0 2 2h4" /><path d="M5 7a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h8a2 2 0 0 0 1.732-1" />
    {:else if name === "warn"}<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3" /><path d="M12 9v4" /><path d="M12 17h.01" />
    {:else if name === "close"}<path d="M18 6 6 18" /><path d="m6 6 12 12" />
    {:else if name === "plug"}<path d="M12 22v-5" /><path d="M9 8V2" /><path d="M15 8V2" /><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z" />
    {/if}
  </svg>
{/snippet}

{#snippet mono(title: string, size: number)}
  <span class="mono" style="--hue:{hue(title)}; --s:{size}px" aria-hidden="true">{initial(title)}</span>
{/snippet}

{#snippet copyBtn(id: string, field: CopyField, label: string, ic: string)}
  {@const done = copied?.id === id && copied.field === field}
  <button
    type="button"
    class="icon-btn"
    class:done
    aria-label={done ? "Copied" : label}
    title={done ? "Copied" : label}
    tabindex={-1}
    onclick={(e) => (e.stopPropagation(), void copy(id, field))}
  >
    {@render icon(done ? "check" : ic)}
  </button>
{/snippet}

<main class="pocket" aria-label="Keylet">
  {#if !ui}
    <section class="center" aria-busy="true"><p class="muted">Connecting…</p></section>
  {:else if ui.phase === "noapp"}
    <section class="center">
      <div class="hero-icon">{@render icon("plug")}</div>
      <h1>Keylet isn't running</h1>
      <p class="muted">Open the app and your logins will show up here.</p>
      <button class="primary" onclick={launch} disabled={launching}>{launching ? "Opening Keylet…" : "Open Keylet"}</button>
    </section>
  {:else if ui.phase === "unpaired"}
    <section class="center">
      <div class="hero-icon">{@render icon("key")}</div>
      <h1>Connect to Keylet</h1>
      <p class="muted">Connect this browser to Keylet on this computer.</p>
      <button class="primary" onclick={() => guard(popup.pair)}>Connect</button>
      {#if ui.pairError}<p class="notice" role="alert">{PAIR_ERRORS[ui.pairError] ?? PAIR_ERRORS.error}</p>{/if}
    </section>
  {:else if ui.phase === "pairing"}
    <section class="center">
      <p class="eyebrow">Pairing code</p>
      <p class="sas" aria-label={`Pairing code ${ui.sas ?? ""}`}>{ui.sas ?? "··· ···"}</p>
      <p class="muted">Confirm this code in Keylet.</p>
      <button class="secondary" onclick={closePopup}>Close</button>
      {#if ui.pairError}<p class="notice" role="alert">{PAIR_ERRORS[ui.pairError] ?? PAIR_ERRORS.error}</p>{/if}
    </section>
  {:else if ui.phase === "locked"}
    <section class="center">
      <div class="hero-icon">{@render icon("lock")}</div>
      <h1>Keylet is locked</h1>
      <p class="muted">Unlock it to use your logins.</p>
      <button class="primary" onclick={() => guard(popup.unlock)}>Unlock</button>
    </section>
  {:else if openId}
    <!-- ------------------------------------------------------ item view -->
    <header class="bar">
      <button class="ghost" onclick={back} aria-label="Back to list">{@render icon("back")}<span>Back</span></button>
    </header>
    <div class="body">
      {#if item}
        <div class="item-head">
          {@render mono(item.title, 52)}
          <div class="item-title">
            <h2 title={item.title}>{item.title}</h2>
            {#if item.urls[0]}<p class="muted trunc" title={item.urls[0]}>{urlHost(item.urls[0])}</p>{/if}
          </div>
        </div>

        <dl class="fields">
          <div class="field">
            <dt>Username</dt>
            <dd class="trunc" title={item.username}>{item.username || "None"}</dd>
          </div>
          {#if item.urls.length}
            <div class="field">
              <dt>{item.urls.length > 1 ? "Websites" : "Website"}</dt>
              {#each item.urls as u (u)}<dd class="trunc" title={u}>{u}</dd>{/each}
            </div>
          {/if}
          {#if item.has_passkey}
            <div class="field"><dt>Passkey</dt><dd><span class="chip">Passkey saved</span></dd></div>
          {/if}
          {#if item.has_totp}
            <div class="field code-field">
              <div>
                <dt>One-time code</dt>
                <dd class="code" aria-live="off">{totp ? groupCode(totp.code) : "··· ···"}</dd>
              </div>
              {#if totp}
                <div class="ring" class:low={totp.remaining <= 5} role="img" aria-label={`Changes in ${totp.remaining} seconds`}>
                  <svg viewBox="0 0 22 22" width="30" height="30" aria-hidden="true">
                    <circle cx="11" cy="11" r="9" class="track" />
                    <circle cx="11" cy="11" r="9" class="arc" stroke-dasharray={RING} stroke-dashoffset={RING * (1 - Math.max(0, Math.min(1, totp.remaining / totp.period)))} />
                  </svg>
                  <span>{totp.remaining}</span>
                </div>
              {/if}
            </div>
          {/if}
        </dl>

        <div class="copy-row">
          <button class="secondary" onclick={() => copy(item!.id, "username")}>{@render icon(copied?.id === item.id && copied.field === "username" ? "check" : "user")}<span>{copied?.id === item.id && copied.field === "username" ? "Copied" : "Username"}</span></button>
          <button class="secondary" onclick={() => copy(item!.id, "password")}>{@render icon(copied?.id === item.id && copied.field === "password" ? "check" : "key")}<span>{copied?.id === item.id && copied.field === "password" ? "Copied" : "Password"}</span></button>
          {#if item.has_totp}
            <button class="secondary" onclick={() => copy(item!.id, "totp")}>{@render icon(copied?.id === item.id && copied.field === "totp" ? "check" : "code")}<span>{copied?.id === item.id && copied.field === "totp" ? "Copied" : "Code"}</span></button>
          {/if}
        </div>

        {#if confirming}
          <div class="confirm" role="group" aria-label="Confirm fill">
            <p>This login is for <strong>{itemSite(item)}</strong>. Fill on <strong>{tabHost}</strong>?</p>
            <div class="confirm-actions">
              <button class="secondary" onclick={() => (confirming = false)}>Cancel</button>
              <button class="primary" disabled={busy} onclick={() => fill(item!.id, true)}>Fill here</button>
            </div>
          </div>
        {:else if !tab?.origin}
          <p class="muted hint">Open a website to fill this login.</p>
        {:else if !tab.secure && !forThisSite}
          <p class="notice" role="note">{ERRORS.insecure}</p>
        {:else}
          <button class="primary wide" disabled={busy} onclick={startFill}>Fill on {tabHost}</button>
          {#if !tab.secure}<p class="chip-line"><span class="chip warn">Not secure</span></p>{/if}
        {/if}
      {:else}
        <p class="muted pad">Loading…</p>
      {/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
    </div>
  {:else}
    <!-- ------------------------------------------------------ list view -->
    <div class="search">
      <span class="search-ic">{@render icon("search")}</span>
      <input
        bind:this={searchEl}
        bind:value={query}
        oninput={onQuery}
        onkeydown={onSearchKey}
        type="text"
        placeholder="Search your logins"
        aria-label="Search your logins"
        aria-controls="rows"
        aria-activedescendant={rowCount ? `row-${sel}` : undefined}
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
      />
      {#if query}
        <button class="clear" aria-label="Clear search" tabindex={-1} onclick={() => (void (query = ""), onQuery(), searchEl?.focus())}>{@render icon("close")}</button>
      {/if}
    </div>

    <div class="body" id="body">
      {#if !searchMode}
        <h2 class="section">
          This site{#if tabHost}<span class="host"> · {tabHost}</span>{/if}
          {#if tab?.origin && !tab.secure}<span class="chip warn">Not secure</span>{/if}
        </h2>
        {#if !tab}
          <p class="muted pad">Looking…</p>
        {:else if siteItems.length}
          <ul id="rows" class="rows" role="listbox" aria-label="Logins for this site">
            {#each siteItems as m, i (m.id)}
              {@render siteRow(m, i)}
            {/each}
          </ul>
        {:else}
          <div class="empty">
            <p class="empty-title">{tab.origin ? "No logins for this site" : "Open a website to see its logins"}</p>
            <p class="muted">Type above to search all of your logins.</p>
          </div>
        {/if}
      {:else}
        <h2 class="section">Results</h2>
        {#if results.length}
          <ul id="rows" class="rows" role="listbox" aria-label="Search results">
            {#each results as r, i (r.id)}
              <li id={`row-${i}`} role="option" aria-selected={i === sel} class="row" class:sel={i === sel} onmousemove={() => (sel = i)}>
                <button class="row-main" tabindex={-1} onclick={() => openItem(r.id)}>
                  {@render mono(r.title, 32)}
                  <span class="row-text"><span class="row-title trunc" title={r.title}>{r.title}</span>{#if r.has_passkey}<span class="row-sub">Passkey</span>{/if}</span>
                  <span class="row-chev">{@render icon("chev")}</span>
                </button>
              </li>
            {/each}
          </ul>
          {#if next}
            <button class="ghost more" disabled={searching} onclick={() => runSearch(query, next)}>Show more</button>
          {/if}
        {:else if !searching}
          <div class="empty">
            <p class="empty-title">Nothing found for “{query.trim()}”</p>
            <p class="muted">Check the spelling or try part of the name.</p>
          </div>
        {/if}
      {/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
    </div>

    {#snippet siteRow(m: MatchItem, i: number)}
      <li id={`row-${i}`} role="option" aria-selected={i === sel} class="row" class:sel={i === sel} onmousemove={() => (sel = i)}>
        <button class="row-main" tabindex={-1} disabled={busy} onclick={() => fill(m.id)} title={`Fill ${m.title}`}>
          {@render mono(m.title, 32)}
          <span class="row-text">
            <span class="row-title trunc" title={m.title}>{m.title}</span>
            <span class="row-sub trunc" title={m.username}>{m.has_passkey ? "Passkey · " : ""}{m.username || "No username"}</span>
          </span>
        </button>
        <span class="row-actions" class:show={i === sel}>
          {@render copyBtn(m.id, "username", `Copy username for ${m.title}`, "user")}
          {@render copyBtn(m.id, "password", `Copy password for ${m.title}`, "key")}
          {#if m.has_totp}{@render copyBtn(m.id, "totp", `Copy code for ${m.title}`, "code")}{/if}
        </span>
      </li>
    {/snippet}

    <footer class="foot">
      <span class="brand">Keylet</span>
      <span class="hints" aria-hidden="true"><kbd>↑↓</kbd> choose <kbd>↵</kbd> {searchMode ? "open" : "fill"}</span>
      <button class="ghost" aria-expanded={genOpen} aria-controls="gen" onclick={() => (genOpen ? (genOpen = false) : openGen())}>
        {@render icon("spark")}<span>Generator</span>
      </button>
    </footer>
  {/if}

  {#if ready && genOpen}
    <!-- The sheet's backdrop: dims what's behind it; a click closes the generator (Esc does too). -->
    <div class="scrim" aria-hidden="true" onclick={() => (genOpen = false)}></div>
    <div class="gen" id="gen" role="dialog" aria-label="Password generator">
      <div class="gen-head">
        <h2 class="section nopad">Generated password</h2>
        <button class="icon-btn" aria-label="Close generator" onclick={() => (genOpen = false)}>{@render icon("close")}</button>
      </div>
      <p class="secret" aria-label="Generated password" data-testid="gen-pw">
        {#each segments(genPw) as s, i (i)}<span class={s.k}>{s.t}</span>{/each}
      </p>
      <div class="gen-actions">
        <button class="secondary" onclick={regenerate}>{@render icon("refresh")}<span>Regenerate</span></button>
        <button class="primary" onclick={copyGen}>{@render icon(genCopied ? "check" : "copy")}<span>{genCopied ? "Copied" : "Copy"}</span></button>
      </div>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
    </div>
  {/if}

  <div class="sr" role="status" aria-live="polite">{copied ? "Copied" : genCopied ? "Copied" : ""}</div>
</main>

<style>
  :global(*) { box-sizing: border-box; }
  :global(body) { margin: 0; }
  .pocket {
    position: relative;
    display: flex;
    flex-direction: column;
    width: var(--keylet-layout-panel-width, 360px);
    min-height: var(--keylet-layout-panel-min-height, 240px);
    max-height: 560px;
    overflow: hidden;
    background: var(--keylet-paper);
    color: var(--keylet-ink);
    font: var(--keylet-type-body-weight) var(--keylet-type-body-size) / var(--keylet-type-body-leading) var(--keylet-font-ui);
    -webkit-font-smoothing: antialiased;
  }
  button { font: inherit; color: inherit; cursor: pointer; border: 0; background: none; padding: 0; }
  button:disabled { cursor: default; opacity: 0.55; }
  :focus-visible { outline: 2px solid var(--keylet-lining); outline-offset: 2px; }
  .trunc { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .muted { color: var(--keylet-ink-2); margin: 0; }
  .pad { padding: 8px 12px; }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  h1, h2 { margin: 0; }

  /* ---- centred states */
  .center { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 10px; padding: 36px 28px 32px; min-height: 280px; justify-content: center; }
  .center h1 { font: var(--keylet-type-headline-weight) var(--keylet-type-headline-size) / var(--keylet-type-headline-leading) var(--keylet-font-display); letter-spacing: var(--keylet-type-headline-tracking); }
  .center .muted { max-width: 260px; text-wrap: balance; }
  .center .primary { margin-top: 10px; min-width: 180px; }
  .hero-icon { width: 56px; height: 56px; display: grid; place-items: center; border-radius: 18px; background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); color: var(--keylet-lining-ink); margin-bottom: 4px; }
  .hero-icon :global(svg) { width: 26px; height: 26px; }
  .eyebrow { margin: 0; font: var(--keylet-type-label-weight) var(--keylet-type-label-size) / 1 var(--keylet-font-ui); letter-spacing: var(--keylet-type-label-tracking); text-transform: uppercase; color: var(--keylet-ink-2); }
  .sas { margin: 4px 0 6px; font: 700 44px / 1 var(--keylet-font-display); letter-spacing: 0.05em; font-variant-numeric: tabular-nums; padding: 16px 22px; border-radius: var(--keylet-radius-card); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }

  /* ---- buttons */
  .primary, .secondary { display: inline-flex; align-items: center; justify-content: center; gap: 7px; height: var(--keylet-layout-button-height); padding: 0 16px; border-radius: var(--keylet-radius-button); font-weight: 600; transition: transform var(--keylet-dur-press) var(--keylet-ease-out), background var(--keylet-dur-color); }
  .primary { background: var(--keylet-lining); color: var(--keylet-lining-on); box-shadow: var(--keylet-shadow-primary); }
  .secondary { background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }
  .secondary:hover:not(:disabled) { background: var(--keylet-fill-2); }
  .primary:active:not(:disabled), .secondary:active:not(:disabled) { transform: scale(0.97); }
  .primary.wide { width: 100%; height: 42px; margin-top: 14px; }
  .ghost { display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 10px; border-radius: var(--keylet-radius-button); color: var(--keylet-ink-2); font-weight: 600; }
  .ghost:hover:not(:disabled) { background: var(--keylet-fill); color: var(--keylet-ink); }
  .more { margin: 6px auto 0; display: flex; }
  .icon-btn { width: var(--keylet-hit-desktop); height: var(--keylet-hit-desktop); display: grid; place-items: center; border-radius: 9px; color: var(--keylet-ink-2); transition: background var(--keylet-dur-color), color var(--keylet-dur-color); }
  .icon-btn:hover { background: var(--keylet-fill-2); color: var(--keylet-ink); }
  .icon-btn.done { color: var(--keylet-ok); }

  .notice { margin: 10px 12px 0; padding: 9px 12px; border-radius: var(--keylet-radius-chip); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); color: var(--keylet-danger); font-weight: 500; text-align: left; }
  .center .notice { margin: 8px 0 0; }

  /* ---- search */
  .search { position: relative; padding: 12px 12px 8px; }
  .search input { width: 100%; height: var(--keylet-layout-search-height); padding: 0 40px 0 40px; border: 0; border-radius: var(--keylet-radius-field); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); color: var(--keylet-ink); font: var(--keylet-type-input-weight) var(--keylet-type-input-size) / 1.2 var(--keylet-font-ui); }
  .search input::placeholder { color: var(--keylet-ink-2); opacity: 0.85; }
  .search input:focus-visible { outline: 2px solid var(--keylet-lining); outline-offset: 0; }
  .search-ic { position: absolute; left: 28px; top: 50%; margin-top: 2px; transform: translateY(-50%); color: var(--keylet-ink-2); display: grid; }
  .clear { position: absolute; right: 20px; top: 50%; margin-top: 2px; transform: translateY(-50%); width: 24px; height: 24px; display: grid; place-items: center; border-radius: 50%; color: var(--keylet-ink-2); }
  .clear:hover { background: var(--keylet-fill-2); }
  .clear :global(svg) { width: 12px; height: 12px; }

  /* ---- body + rows */
  .body { flex: 1; overflow-y: auto; padding: 0 0 10px; min-height: 120px; }
  .section { display: flex; align-items: center; gap: 6px; padding: 8px 16px 6px; font: var(--keylet-type-label-weight) var(--keylet-type-label-size) / 1.2 var(--keylet-font-ui); letter-spacing: var(--keylet-type-label-tracking); text-transform: uppercase; color: var(--keylet-ink-2); }
  .section.nopad { padding: 0; }
  .section .host { text-transform: none; letter-spacing: 0; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .rows { list-style: none; margin: 0; padding: 0 6px; }
  .row { display: flex; align-items: center; gap: 2px; border-radius: var(--keylet-radius-row); padding-right: 4px; }
  .row.sel { background: var(--keylet-fill-2); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }
  .row-main { flex: 1; min-width: 0; display: flex; align-items: center; gap: 10px; padding: 7px 8px; border-radius: var(--keylet-radius-row); text-align: left; }
  .row-text { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .row-title { font: var(--keylet-type-title-weight) var(--keylet-type-title-size) / var(--keylet-type-title-leading) var(--keylet-font-ui); display: block; }
  .row-sub { color: var(--keylet-ink-2); display: block; }
  .row-chev { color: var(--keylet-ink-2); display: grid; opacity: 0.7; }
  .row-actions { display: flex; gap: 0; flex: none; opacity: 0.6; transition: opacity var(--keylet-dur-color); }
  .row:hover .row-actions, .row-actions.show, .row-actions:focus-within { opacity: 1; }
  .mono { flex: none; width: var(--s); height: var(--s); display: grid; place-items: center; border-radius: calc(var(--s) * var(--keylet-mono-radius-ratio, 0.3)); background: var(--hue); color: var(--keylet-mono-text); font: 700 calc(var(--s) * 0.46) / 1 var(--keylet-font-display); box-shadow: inset 0 0 0 1px rgba(255,255,255,.18); }
  .empty { padding: 28px 24px 20px; text-align: center; display: flex; flex-direction: column; gap: 4px; }
  .empty-title { margin: 0; font-weight: 600; font-size: 14px; }

  /* ---- chips */
  .chip { display: inline-flex; align-items: center; height: 18px; padding: 0 8px; border-radius: 9px; background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); font: 600 11px / 1 var(--keylet-font-ui); letter-spacing: 0; text-transform: none; }
  .chip.warn { color: var(--keylet-warn); }
  .chip-line { margin: 8px 0 0; text-align: center; }

  /* ---- footer */
  .foot { display: flex; align-items: center; gap: 10px; height: 48px; padding: 0 10px 0 16px; border-top: 1px solid var(--keylet-hairline); flex: none; }
  .brand { font: 700 14px / 1 var(--keylet-font-display); letter-spacing: -0.01em; }
  .hints { flex: 1; color: var(--keylet-ink-2); font-size: 11.5px; text-align: right; }
  kbd { font: 600 11px / 1 var(--keylet-font-ui); padding: 2px 5px; margin: 0 2px 0 4px; border-radius: 5px; background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }

  /* ---- item view */
  .bar { padding: 10px 8px 2px; flex: none; }
  .item-head { display: flex; gap: 12px; align-items: center; padding: 8px 16px 10px; }
  .item-title { min-width: 0; flex: 1; }
  .item-title h2 { font: var(--keylet-type-headline-weight) 18px / 1.2 var(--keylet-font-display); letter-spacing: var(--keylet-type-headline-tracking); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .fields { margin: 4px 12px 0; border-radius: var(--keylet-radius-card); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); overflow: hidden; }
  .field { padding: 9px 14px; min-width: 0; }
  .field + .field { border-top: 1px solid var(--keylet-hairline); }
  .fields dt { font: var(--keylet-type-label-weight) 10.5px / 1.2 var(--keylet-font-ui); letter-spacing: var(--keylet-type-label-tracking); text-transform: uppercase; color: var(--keylet-ink-2); margin-bottom: 2px; }
  .fields dd { margin: 0; font-size: 13.5px; }
  .code-field { display: flex; align-items: center; justify-content: space-between; }
  .code { font: var(--keylet-type-code-weight) var(--keylet-type-code-size) / 1.15 var(--keylet-font-display) !important; letter-spacing: var(--keylet-type-code-tracking); font-variant-numeric: tabular-nums; }
  .ring { position: relative; width: 30px; height: 30px; flex: none; color: var(--keylet-lining-ink); }
  .ring svg { transform: rotate(-90deg); }
  .ring circle { fill: none; stroke-width: 2.4; }
  .ring .track { stroke: var(--keylet-fill-2); }
  .ring .arc { stroke: currentColor; stroke-linecap: round; transition: stroke-dashoffset 1s linear; }
  .ring span { position: absolute; inset: 0; display: grid; place-items: center; font: 700 10.5px / 1 var(--keylet-font-ui); font-variant-numeric: tabular-nums; color: var(--keylet-ink); }
  .ring.low { color: var(--keylet-warn); }
  .copy-row { display: flex; gap: 8px; padding: 12px 12px 0; }
  .copy-row .secondary { flex: 1; padding: 0 8px; min-width: 0; }
  .item-view-actions { padding: 0 12px; }
  .body > .primary.wide, .body > .chip-line, .body > .hint, .confirm { margin-left: 12px; margin-right: 12px; }
  .body > .primary.wide { width: calc(100% - 24px); }
  .hint { margin-top: 14px; text-align: center; }
  .confirm { margin-top: 14px; padding: 12px; border-radius: var(--keylet-radius-card); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }
  .confirm p { margin: 0 0 10px; overflow-wrap: anywhere; }
  .confirm-actions { display: flex; gap: 8px; justify-content: flex-end; }

  /* ---- generator sheet */
  .gen { position: absolute; left: 0; right: 0; bottom: 0; padding: 12px 12px 14px; background: var(--keylet-paper); border-top-left-radius: var(--keylet-radius-sheet); border-top-right-radius: var(--keylet-radius-sheet); box-shadow: 0 -10px 30px -8px rgba(15,16,20,.28), 0 0 0 1px var(--keylet-hairline); animation: sheet var(--keylet-dur-sheet-open) var(--keylet-ease-drawer); z-index: 5; }
  .scrim { position: absolute; inset: 0; z-index: 4; background: rgba(15, 16, 20, 0.28); animation: fade var(--keylet-dur-sheet-open) ease-out; }
  @keyframes fade { from { opacity: 0; } to { opacity: 1; } }
  .gen-head { display: flex; align-items: center; justify-content: space-between; padding: 0 4px 8px 4px; }
  .secret { margin: 0 0 12px; padding: 14px; border-radius: var(--keylet-radius-card); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); font: var(--keylet-type-secret-weight) var(--keylet-type-secret-size) / var(--keylet-type-secret-leading) var(--keylet-font-secret); letter-spacing: var(--keylet-type-secret-tracking); overflow-wrap: anywhere; word-break: break-all; min-height: 52px; }
  .secret .d { color: var(--keylet-lining-ink); font-weight: 800; }
  .secret .s { color: var(--keylet-warn); text-decoration: underline; text-underline-offset: 3px; text-decoration-thickness: 1.5px; }
  .gen-actions { display: flex; gap: 8px; }
  .gen-actions .secondary, .gen-actions .primary { flex: 1; }
  @keyframes sheet { from { transform: translateY(24px); opacity: 0; } to { transform: none; opacity: 1; } }

  @media (prefers-reduced-motion: reduce) {
    .gen, .scrim { animation: none; }
    .ring .arc, .primary, .secondary, .icon-btn { transition: none; }
  }
</style>
