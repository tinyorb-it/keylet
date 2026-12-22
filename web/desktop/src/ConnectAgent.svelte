<script lang="ts">
  // Connect an agent (ADR 0009 section 8): name it, pick its app, then see the exact config and choose whether
  // Keylet writes it. Nothing is written until the person confirms and picks the file in the save dialog; the rest
  // of the file is kept. Keylet never writes a client's config on its own.
  import { save } from "@tauri-apps/plugin-dialog";
  import { agentConfigWrite, agentConnect, copySecret, type AgentConnect } from "./api.ts";
  import { friendly } from "./store.ts";
  import Modal from "./Modal.svelte";

  let { onclose }: { onclose: () => void } = $props();

  type Client = "claude_code" | "claude_desktop" | "cursor";
  const CLIENTS: readonly { id: Client; name: string }[] = [
    { id: "claude_code", name: "Claude Code" },
    { id: "claude_desktop", name: "Claude Desktop" },
    { id: "cursor", name: "Cursor" },
  ];

  let client = $state<Client>("claude_code");
  let label = $state("Claude Code");
  let made = $state<AgentConnect | null>(null);
  let confirming = $state(false);
  let busy = $state(false);
  let error = $state("");
  let result = $state("");
  let copied = $state("");

  const name = $derived(CLIENTS.find((c) => c.id === client)?.name ?? "");

  function pick(e: Event) {
    const was = name;
    client = (e.currentTarget as HTMLSelectElement).value as Client;
    // The suggested name follows the app until the person types their own.
    if (label === was) label = name;
  }

  async function create(e: Event) {
    e.preventDefault();
    if (busy || !label.trim()) return;
    busy = true;
    error = "";
    try {
      made = await agentConnect(label.trim(), client);
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      await copySecret(text).catch(() => {});
    }
    copied = what;
    setTimeout(() => (copied = ""), 1500);
  }

  /** The save dialog is the person's go-ahead for this one file. */
  async function write() {
    if (!made || busy) return;
    busy = true;
    error = "";
    result = "";
    try {
      const path = await save({
        title: `Add Keylet to ${made.clientName}`,
        defaultPath: made.configPath || undefined,
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (path) {
        const w = await agentConfigWrite(made.agent.id, client, path);
        result = `Added “${w.name}” to ${w.path}. Restart ${made.clientName} to load it.`;
        confirming = false;
      }
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }
</script>

<Modal title="Connect an agent" {onclose} wide>
  {#if !made}
    <form class="mform" onsubmit={create}>
      <p class="muted">An agent can ask Keylet to sign in for it. It never gets a password: Keylet fills the page itself, after you allow it.</p>
      <label for="ag-app">App</label>
      <select id="ag-app" class="field-in" value={client} onchange={pick}>
        {#each CLIENTS as c (c.id)}<option value={c.id}>{c.name}</option>{/each}
      </select>
      <label for="ag-name">Name shown in prompts</label>
      <input id="ag-name" class="field-in" type="text" maxlength="40" bind:value={label} autocomplete="off" spellcheck="false" />
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" type="button" onclick={onclose}>Cancel</button>
        <button class="primary" type="submit" disabled={busy || !label.trim()}>Connect</button>
      </div>
    </form>
  {:else}
    <div class="mform">
      <p>Add this to {made.clientName}'s MCP settings{made.configPath ? ` in ${made.configPath}` : ""}:</p>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <pre class="ag-snippet" tabindex="0" aria-label="MCP settings to add">{made.snippet}</pre>
      {#if made.claudeCommand}
        <p class="muted">Or run in a terminal:</p>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <pre class="ag-snippet" tabindex="0" aria-label="Terminal command">{made.claudeCommand}</pre>
      {/if}
      {#if confirming}
        <p class="notice-plain" role="alert">Keylet adds the entry above to {made.configPath || "the file you choose"}. Nothing else in the file changes. You confirm the file next.</p>
      {/if}
      {#if result}<p class="muted" role="status">{result}</p>{/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="confirm-actions">
        {#if confirming}
          <button class="secondary" type="button" disabled={busy} onclick={() => (confirming = false)}>Cancel</button>
          <button class="primary" type="button" disabled={busy} onclick={write}>Choose file and add</button>
        {:else}
          <button class="secondary" type="button" onclick={() => copy(made!.snippet, "snippet")}>{copied === "snippet" ? "Copied" : "Copy"}</button>
          <button class="secondary" type="button" onclick={() => ((confirming = true), (result = ""))}>Add to {made.clientName}…</button>
          <button class="primary" type="button" onclick={onclose}>Done</button>
        {/if}
      </div>
    </div>
  {/if}
</Modal>
