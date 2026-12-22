<script lang="ts">
  import { onMount } from "svelte";
  import { savebar } from "./client.ts";
  import type { SaveInfo } from "./types.ts";

  type Phase = "loading" | "ask" | "saving" | "saved" | "failed" | "gone";

  const token = savebar.token();
  let info = $state<SaveInfo | null>(null);
  let phase = $state<Phase>("loading");
  let root: HTMLElement | undefined = $state();

  let username = $state("");
  const edited = $derived(info !== null && username.trim() !== info.username);
  const verb = $derived(info?.state === "changed" && !edited ? "Update" : "Save");

  function tell(msg: { type: "close" } | { type: "size"; h: number }): void {
    window.parent.postMessage({ keylet: 1, ...msg }, "*");
  }

  async function commit(): Promise<void> {
    phase = "saving";
    try {
      await savebar.commit(token, username.trim());
      phase = "saved";
      setTimeout(() => tell({ type: "close" }), 1400);
    } catch {
      phase = "failed";
    }
  }
  async function dismiss(): Promise<void> {
    try {
      await savebar.dismiss(token);
    } catch {
      /* already gone */
    }
    tell({ type: "close" });
  }

  onMount(() => {
    void (async () => {
      try {
        info = await savebar.info(token);
        username = info.username;
        phase = "ask";
      } catch {
        phase = "gone";
        tell({ type: "close" });
      }
    })();
    const ro = new ResizeObserver(() => root && tell({ type: "size", h: root.offsetHeight }));
    if (root) ro.observe(root);
    return () => ro.disconnect();
  });
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && void dismiss()} />

<main bind:this={root}>
  {#if (phase === "ask" || phase === "saving" || phase === "failed") && info}
    <div class="body">
      <p class="head">
        {#if info.state === "changed" && !edited}
          Update password on {info.host}?
        {:else if info.signup}
          Save new login for {info.host}?
        {:else}
          Save login for {info.host}?
        {/if}
      </p>
      <label class="user">
        <span>Username</span>
        <input
          type="text"
          bind:value={username}
          disabled={phase === "saving"}
          placeholder="No username"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          onkeydown={(e) => e.key === "Enter" && phase !== "saving" && void commit()}
        />
      </label>
      {#if phase === "failed"}
        <p class="err" role="alert">Couldn't save. Is Keylet unlocked?</p>
      {/if}
    </div>
    <div class="actions">
      <button class="ghost" onclick={dismiss} disabled={phase === "saving"}>Not now</button>
      <button class="primary" onclick={commit} disabled={phase === "saving"}>{phase === "failed" ? "Try again" : verb}</button>
    </div>
  {:else if phase === "saved"}
    <p class="saved" role="status">Saved to Keylet</p>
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
    min-height: 56px;
  }
  .body { display: flex; flex-direction: column; gap: 2px; }
  .head { margin: 0; font-weight: 600; overflow-wrap: anywhere; }
  .user { display: flex; flex-direction: column; gap: 3px; margin-top: var(--keylet-space-sm); color: var(--keylet-ink-2); font-size: 12px; }
  .user input {
    box-sizing: border-box;
    width: 100%;
    padding: 7px var(--keylet-space-md);
    border: 0.5px solid var(--keylet-separator, rgba(120, 120, 140, 0.35));
    border-radius: var(--keylet-radius-button);
    background: var(--keylet-fill);
    color: var(--keylet-ink);
    font: inherit;
  }
  .user input:focus-visible { outline: 2px solid var(--keylet-lining-ink); outline-offset: 1px; }
  .err { margin: 4px 0 0; color: var(--keylet-danger); font-size: 12px; }
  .saved { margin: 0; font-weight: 600; color: var(--keylet-ok); }
  .actions { display: flex; justify-content: flex-end; gap: var(--keylet-space-sm); }
  button {
    all: unset;
    box-sizing: border-box;
    padding: 7px var(--keylet-space-lg);
    border-radius: var(--keylet-radius-button);
    font-weight: 600;
    cursor: pointer;
  }
  button:focus-visible { outline: 2px solid var(--keylet-lining-ink); outline-offset: 2px; }
  button:disabled { opacity: 0.55; cursor: default; }
  .primary { background: var(--keylet-lining); color: var(--keylet-lining-on); }
  .ghost { background: var(--keylet-fill); color: var(--keylet-ink); }
</style>
