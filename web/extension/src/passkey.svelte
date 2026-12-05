<script lang="ts">
  import { onMount } from "svelte";
  import { ClientError, passkey } from "./client.ts";
  import type { PasskeyInfo } from "./types.ts";

  const token = passkey.token();
  let info = $state<PasskeyInfo | null>(null);
  let gone = $state(false);
  let busy = $state(false);
  let err = $state("");
  let root: HTMLElement | undefined = $state();
  let poll: number | undefined;

  function tell(msg: { type: "close" } | { type: "size"; h: number }): void {
    window.parent.postMessage({ keylet: 1, ...msg }, "*");
  }

  async function load(): Promise<void> {
    try {
      info = await passkey.info(token);
      if (info.view === "ready" && poll !== undefined) stop();
      // Unlocking and launching happen in the app: keep looking until it's ready.
      else if ((info.view === "locked" || info.view === "noapp") && poll === undefined) poll = window.setInterval(load, 1500);
    } catch {
      gone = true;
      tell({ type: "close" });
    }
  }
  function stop(): void {
    if (poll !== undefined) clearInterval(poll);
    poll = undefined;
  }

  async function run(fn: () => Promise<unknown>, closeAfter = true): Promise<void> {
    if (busy) return;
    busy = true;
    err = "";
    try {
      await fn();
      if (closeAfter) tell({ type: "close" });
    } catch (e) {
      const code = e instanceof ClientError ? e.code : "error";
      if (code === "locked" || code === "noapp" || code === "disconnected" || code === "timeout") void load();
      else if (code === "denied") tell({ type: "close" }); // token gone: the page was told already
      else {
        err = code === "exists" ? "Keylet already has a passkey for this account." : "Couldn't use the passkey.";
        setTimeout(() => tell({ type: "close" }), 2200); // the page got its error
      }
    } finally {
      busy = false;
    }
  }

  const choose = (id?: string): Promise<void> => run(() => passkey.choose(token, id));
  const other = (): Promise<void> => run(() => passkey.other(token));
  const cancel = (): Promise<void> => run(() => passkey.cancel(token));
  const unlock = (): Promise<void> => run(() => passkey.unlock(token), false);
  const launch = (): Promise<void> => run(() => passkey.launch(token), false);

  onMount(() => {
    void load();
    window.focus();
    const ro = new ResizeObserver(() => root && tell({ type: "size", h: root.offsetHeight }));
    if (root) ro.observe(root);
    return () => {
      ro.disconnect();
      stop();
    };
  });
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && void cancel()} />

<main bind:this={root}>
  {#if info && !gone}
    <h1>
      {#if info.kind === "create"}Save a passkey?{:else}Sign in with a passkey{/if}
    </h1>
    {#if info.kind === "create" && info.view === "ready"}
      <p class="lead">Save a passkey for <b>{info.rpName}</b> ({info.host}) as <b>{info.userName}</b>?</p>
    {:else if info.view === "ready"}
      <p class="lead">Choose a passkey for <b>{info.host}</b>.</p>
    {:else if info.view === "locked"}
      <p class="lead">Keylet is locked. Unlock it to use a passkey for <b>{info.host}</b>.</p>
    {:else if info.view === "noapp"}
      <p class="lead">Keylet isn't open. Open it to use a passkey for <b>{info.host}</b>.</p>
    {:else}
      <p class="lead">Keylet has no passkey for <b>{info.host}</b>.</p>
    {/if}

    {#if info.kind === "get" && info.view === "ready"}
      <ul>
        {#each info.candidates as c (c.item_id)}
          <li>
            <button class="row" disabled={busy} onclick={() => choose(c.item_id)}>
              <span class="title">{c.title}</span>
              <span class="user">{c.user_name || "No username"}</span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
    {#if err}<p class="err" role="alert">{err}</p>{/if}

    <div class="actions">
      <button class="ghost" disabled={busy} onclick={other}>Use another device</button>
      {#if info.view === "locked"}
        <button class="primary" disabled={busy} onclick={unlock}>Unlock</button>
      {:else if info.view === "noapp"}
        <button class="primary" disabled={busy} onclick={launch}>Open Keylet</button>
      {:else if info.kind === "create" && info.view === "ready"}
        <button class="primary" disabled={busy} onclick={() => choose()}>Save in Keylet</button>
      {/if}
      <button class="ghost" disabled={busy} onclick={cancel}>Cancel</button>
    </div>
  {/if}
</main>

<style>
  :global(html), :global(body) { margin: 0; background: var(--keylet-paper); overflow: hidden; }
  main {
    box-sizing: border-box;
    padding: var(--keylet-space-lg);
    color: var(--keylet-ink);
    background: var(--keylet-paper);
    font: 13px/1.35 var(--keylet-font-ui);
    -webkit-font-smoothing: antialiased;
    display: flex;
    flex-direction: column;
    gap: var(--keylet-space-md);
    min-height: 120px;
  }
  h1 { margin: 0; font-size: 15px; font-weight: 600; }
  .lead { margin: 0; color: var(--keylet-ink-2); overflow-wrap: anywhere; }
  .lead b { color: var(--keylet-ink); font-weight: 600; }
  ul { list-style: none; margin: 0; padding: 0; max-height: 200px; overflow-y: auto; display: flex; flex-direction: column; gap: 2px; }
  .row {
    all: unset;
    box-sizing: border-box;
    display: flex;
    flex-direction: column;
    width: 100%;
    padding: 6px var(--keylet-space-sm);
    border-radius: var(--keylet-radius-row);
    cursor: pointer;
  }
  .row:hover, .row:focus-visible { background: var(--keylet-fill); }
  .row:focus-visible { outline: 2px solid var(--keylet-lining); outline-offset: -2px; }
  .title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .user { color: var(--keylet-ink-2); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .err { margin: 0; color: var(--keylet-danger); font-size: 12px; }
  .actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: var(--keylet-space-sm); }
  .actions button {
    all: unset;
    box-sizing: border-box;
    padding: 7px var(--keylet-space-lg);
    border-radius: var(--keylet-radius-button);
    font-weight: 600;
    cursor: pointer;
  }
  .actions button:focus-visible { outline: 2px solid var(--keylet-lining-ink); outline-offset: 2px; }
  .actions button:disabled { opacity: 0.55; cursor: default; }
  .primary { background: var(--keylet-lining); color: var(--keylet-lining-on); }
  .ghost { background: var(--keylet-fill); color: var(--keylet-ink); }
</style>
