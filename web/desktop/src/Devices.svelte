<script lang="ts">
  import { onMount } from "svelte";
  import {
    deviceRemove, devices as loadDevices, onSyncChanged, onSyncStatus, syncNow, syncSetServer, syncStatus,
    type DeviceInfo, type SyncStatus,
  } from "./api.ts";
  import { friendly } from "./store.ts";
  import Modal from "./Modal.svelte";
  import PairDialog from "./PairDialog.svelte";

  let list = $state<DeviceInfo[]>([]);
  let sync = $state<SyncStatus | null>(null);
  let server = $state("");
  let error = $state("");
  let serverError = $state("");
  let pairing = $state(false);
  let removing = $state<DeviceInfo | null>(null);
  let lost = $state(false);
  let rpw = $state("");
  let rerr = $state("");
  let rbusy = $state(false);
  let syncing = $state(false);

  const active = $derived(list.filter((d) => d.status === "active"));
  const gone = $derived(list.filter((d) => d.status !== "active"));

  async function load() {
    error = "";
    try {
      list = await loadDevices();
    } catch (e) {
      error = friendly(e);
    }
  }
  async function loadSync() {
    sync = await syncStatus().catch(() => null);
    if (sync && document.activeElement?.id !== "sy-url") server = sync.server ?? "";
  }
  async function saveServer(e: Event) {
    e.preventDefault();
    serverError = "";
    try {
      sync = await syncSetServer(server.trim() || null);
      server = sync.server ?? "";
    } catch (err) {
      serverError = friendly(err);
    }
  }
  async function now() {
    syncing = true;
    serverError = "";
    try {
      sync = await syncNow();
      await load();
    } catch (err) {
      serverError = friendly(err);
    }
    syncing = false;
  }
  function askRemove(d: DeviceInfo) {
    removing = d;
    lost = false;
    rpw = "";
    rerr = "";
  }
  async function doRemove(e: Event) {
    e.preventDefault();
    if (!removing || !rpw || rbusy) return;
    rbusy = true;
    rerr = "";
    try {
      await deviceRemove(removing.id, rpw, lost);
      rpw = "";
      removing = null;
      await load();
    } catch (err) {
      rerr = friendly(err);
    }
    rbusy = false;
  }
  function label(d: DeviceInfo) {
    return d.name?.trim() || "Unnamed device";
  }
  function sub(d: DeviceInfo) {
    const bits = [d.platform, d.model].filter((b): b is string => !!b && b.trim() !== "");
    return bits.join(" · ");
  }
  const when = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : "Never");

  onMount(() => {
    void load();
    void loadSync();
    const offs = [
      onSyncStatus((s) => {
        sync = s;
      }),
      onSyncChanged(() => void load()),
    ];
    return () => {
      for (const o of offs) void o.then((f) => f());
    };
  });
</script>

<section aria-label="Devices" class="devices">
  <header class="pane-head">
    <h2 class="dlg-title">Devices</h2>
    <button class="primary" onclick={() => (pairing = true)}>Add a device</button>
  </header>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}

  <h3 class="s-h">Your devices</h3>
  {#each active as d (d.id)}
    <div class="s-row">
      <div class="f-main">
        <p class="row-title">{label(d)}{#if d.thisDevice} <span class="chip">This device</span>{/if}</p>
        {#if sub(d)}<p class="muted">{sub(d)}</p>{/if}
        <p class="muted">
          {d.upToDate ? "Up to date" : "Catching up"}
          {#if d.clockDrift} · its clock is more than a day ahead{/if}
          {#if d.equivocation} · <span class="chip warn">Possible problem: it sent two different records</span>{/if}
          {#if !d.trusted} · <span class="chip warn">Not trusted</span>{/if}
        </p>
      </div>
      {#if !d.thisDevice}<button class="secondary danger" onclick={() => askRemove(d)}>Remove…</button>{/if}
    </div>
  {:else}
    <p class="muted">Loading…</p>
  {/each}
  {#if gone.length}
    <h3 class="s-h">Removed</h3>
    {#each gone as d (d.id)}
      <div class="s-row">
        <div class="f-main"><p class="row-title">{label(d)}</p><p class="muted">{d.status === "lost" ? "Marked lost" : "Removed"}{sub(d) ? ` · ${sub(d)}` : ""}</p></div>
      </div>
    {/each}
  {/if}

  <h3 class="s-h">Sync</h3>
  <p class="muted">Keylet keeps your devices in step through a sync server you choose. It sees only encrypted data. Use https, or http for a server on your own network.</p>
  <form class="s-short" onsubmit={saveServer}>
    <label for="sy-url">Sync server</label>
    <div class="e-pw-row">
      <input id="sy-url" class="field-in" type="url" bind:value={server} placeholder="https://sync.example.com" autocomplete="off" spellcheck="false" />
      <button class="secondary" type="submit" disabled={server.trim() === (sync?.server ?? "")}>Save</button>
    </div>
  </form>
  {#if serverError}<p class="notice" role="alert">{serverError}</p>{/if}
  {#if sync?.configured}
    <div class="s-row">
      <div class="f-main">
        <p class="row-title">{sync.syncing ? "Syncing…" : sync.lastError ? "Sync failed" : sync.lastSyncedAt ? "Synced" : "Not synced yet"}</p>
        <p class="muted" role="status">{sync.lastError ?? (sync.lastSyncedAt ? `Last synced ${when(sync.lastSyncedAt)}` : "Keylet syncs after each change and every five minutes.")}</p>
      </div>
      <button class="secondary" onclick={now} disabled={syncing || sync.syncing}>Sync now</button>
    </div>
  {:else}
    <p class="muted">No sync server is set. Your vault stays on this computer until you add one.</p>
  {/if}
</section>

{#if pairing}
  <PairDialog role="sponsor" onclose={() => { pairing = false; void load(); }} ondone={() => void load()} />
{/if}
{#if removing}
  <Modal title="Remove {label(removing)}" onclose={() => (removing = null)}>
    <form class="mform" onsubmit={doRemove}>
      <p class="muted">It stops getting your new changes, and Keylet changes the key your vault is locked with. What's already on it stays there, so if it was lost or stolen, change your most important passwords.</p>
      <label class="check"><input type="checkbox" bind:checked={lost} />It was lost or stolen</label>
      <label for="rm-pw">Master password</label>
      <input id="rm-pw" class="field-in" type="password" autocomplete="current-password" bind:value={rpw} />
      {#if rerr}<p class="notice" role="alert">{rerr}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" type="button" onclick={() => (removing = null)}>Cancel</button>
        <button class="primary danger-fill" type="submit" disabled={!rpw || rbusy}>Remove</button>
      </div>
    </form>
  </Modal>
{/if}
