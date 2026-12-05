<script lang="ts">
  import { onMount } from "svelte";
  import { ClientError, menu } from "./client.ts";
  import type { MatchItem, PasskeyRow } from "./types.ts";

  type View = "loading" | "list" | "empty" | "locked" | "noapp" | "unpaired" | "error";

  const token = menu.token();
  const MONO = ["rose", "orange", "amber", "green", "teal", "blue", "indigo", "purple"];

  type Row = { kind: "passkey"; p: PasskeyRow } | { kind: "login"; m: MatchItem };
  let items = $state<MatchItem[]>([]);
  let passkeys = $state<PasskeyRow[]>([]);
  // Passkeys first (ADR 0006 §7), then passwords.
  const rows = $derived<Row[]>([...passkeys.map((p): Row => ({ kind: "passkey", p })), ...items.map((m): Row => ({ kind: "login", m }))]);
  let view = $state<View>("loading");
  let sel = $state(0);
  let busy = $state(false);
  let root: HTMLElement | undefined = $state();
  let poll: number | undefined;

  function tell(msg: { type: "close" } | { type: "size"; h: number }): void {
    window.parent.postMessage({ keylet: 1, ...msg }, "*");
  }
  const close = (): void => tell({ type: "close" });

  function tone(title: string): string {
    let h = 0;
    for (const ch of title) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    return `var(--keylet-mono-${MONO[h % MONO.length]})`;
  }
  const letter = (t: string): string => ([...t.trim()][0] ?? "?").toUpperCase();

  function classify(e: unknown): View {
    const code = e instanceof ClientError ? e.code : "error";
    if (code === "locked") return "locked";
    if (code === "unpaired") return "unpaired";
    if (code === "noapp" || code === "disconnected" || code === "timeout" || code === "session") return "noapp";
    return "error";
  }

  async function load(): Promise<void> {
    try {
      const r = await menu.matches(token);
      items = r.items;
      passkeys = r.passkeys ?? [];
      sel = 0;
      view = items.length || passkeys.length ? "list" : "empty";
      stopPoll();
    } catch (e) {
      view = classify(e);
      // Unlocking happens in the app: keep looking until it's open.
      if ((view === "locked" || view === "noapp") && poll === undefined) poll = window.setInterval(load, 1500);
    }
  }
  function stopPoll(): void {
    if (poll !== undefined) clearInterval(poll);
    poll = undefined;
  }

  async function fill(row: Row | undefined): Promise<void> {
    if (!row || busy) return;
    busy = true;
    try {
      if (row.kind === "passkey") await menu.passkey(token, row.p.item_id);
      else await menu.fill(token, row.m.id);
      close();
    } catch (e) {
      view = classify(e);
      busy = false;
    }
  }

  async function unlock(): Promise<void> {
    try {
      await menu.unlock(token);
    } catch {
      /* the poll keeps trying */
    }
  }
  async function launch(): Promise<void> {
    try {
      await menu.launch(token);
    } catch {
      /* the poll keeps trying */
    }
  }

  function onKey(e: KeyboardEvent): void {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (view === "list") {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        sel = (sel + 1) % rows.length;
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        sel = (sel - 1 + rows.length) % rows.length;
      } else if (e.key === "Enter") {
        e.preventDefault();
        void fill(rows[sel]);
      }
    }
  }

  onMount(() => {
    void load();
    window.focus();
    const ro = new ResizeObserver(() => root && tell({ type: "size", h: root.offsetHeight }));
    if (root) ro.observe(root);
    return () => {
      ro.disconnect();
      stopPoll();
    };
  });

  $effect(() => {
    // Keep the selected row in view.
    root?.querySelector<HTMLElement>('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
    void sel;
  });
</script>

<svelte:window onkeydown={onKey} />

<main bind:this={root}>
  {#if view === "loading"}
    <p class="note" aria-live="polite">&nbsp;</p>
  {:else if view === "list"}
    <ul role="listbox" aria-label="Logins for this site">
      {#each rows as row, i (row.kind === "passkey" ? `p:${row.p.item_id}` : row.m.id)}
        {@const title = row.kind === "passkey" ? row.p.title : row.m.title}
        <li role="option" aria-selected={i === sel}>
          <button class:on={i === sel} onmouseenter={() => (sel = i)} onclick={() => fill(row)} tabindex="-1">
            <span class="mono" style:background={tone(title)} aria-hidden="true">{letter(title)}</span>
            <span class="text">
              <span class="title">{title}</span>
              <span class="user">
                {#if row.kind === "passkey"}<span class="pk">Passkey</span> {row.p.user_name || ""}{:else}{row.m.username || "No username"}{/if}
              </span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
  {:else if view === "locked"}
    <div class="state">
      <p class="head">Keylet is locked</p>
      <p class="note">Unlock it to fill this login.</p>
      <button class="primary" onclick={unlock}>Unlock</button>
    </div>
  {:else if view === "noapp"}
    <div class="state">
      <p class="head">Keylet isn't open</p>
      <p class="note">Open the app to fill from your vault.</p>
      <button class="primary" onclick={launch}>Open Keylet</button>
    </div>
  {:else if view === "unpaired"}
    <div class="state">
      <p class="head">Not connected yet</p>
      <p class="note">Connect in the Keylet extension popup.</p>
    </div>
  {:else if view === "empty"}
    <div class="state">
      <p class="head">No logins for this site</p>
    </div>
  {:else}
    <div class="state">
      <p class="head">Something went wrong</p>
      <p class="note">Try again from the Keylet popup.</p>
    </div>
  {/if}
</main>

<style>
  :global(html), :global(body) { margin: 0; background: var(--keylet-paper); overflow: hidden; }
  main {
    box-sizing: border-box;
    color: var(--keylet-ink);
    background: var(--keylet-paper);
    font: 13px/1.35 var(--keylet-font-ui);
    -webkit-font-smoothing: antialiased;
    min-height: 40px;
  }
  ul { list-style: none; margin: 0; padding: var(--keylet-space-xs); max-height: 288px; overflow-y: auto; }
  li { margin: 0; }
  li button {
    all: unset;
    box-sizing: border-box;
    display: flex;
    align-items: center;
    gap: var(--keylet-space-md);
    width: 100%;
    padding: 6px var(--keylet-space-sm);
    border-radius: var(--keylet-radius-row);
    cursor: pointer;
  }
  li button.on { background: var(--keylet-fill); }
  li button:focus-visible { outline: 2px solid var(--keylet-lining); outline-offset: -2px; }
  .mono {
    flex: none;
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    border-radius: calc(32px * var(--keylet-mono-radius-ratio));
    color: var(--keylet-mono-text);
    font: 600 14px/1 var(--keylet-font-display);
  }
  .text { display: flex; flex-direction: column; min-width: 0; }
  .title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .user { color: var(--keylet-ink-2); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .pk { font-weight: 600; color: var(--keylet-ink); }
  .state { padding: var(--keylet-space-lg); display: flex; flex-direction: column; gap: var(--keylet-space-xs); }
  .head { margin: 0; font-weight: 600; }
  .note { margin: 0; color: var(--keylet-ink-2); font-size: 12px; }
  .primary {
    all: unset;
    box-sizing: border-box;
    margin-top: var(--keylet-space-sm);
    align-self: flex-start;
    padding: 7px var(--keylet-space-lg);
    border-radius: var(--keylet-radius-button);
    background: var(--keylet-lining);
    color: var(--keylet-lining-on);
    font-weight: 600;
    cursor: pointer;
  }
  .primary:focus-visible { outline: 2px solid var(--keylet-lining-ink); outline-offset: 2px; }
</style>
