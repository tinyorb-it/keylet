<script lang="ts">
  import { onMount } from "svelte";
  import {
    deviceRemove, deviceWipe, devices as loadDevices, onSyncChanged, onSyncStatus, syncNow, syncSetServer, syncStatus,
    type DeviceInfo, type SyncStatus,
  } from "./api.ts";
  import { friendly } from "./store.ts";
  import { passwordChangeSuggested } from "./protectionState.ts";
  import Modal from "./Modal.svelte";
  import Menu, { type MenuItem } from "./Menu.svelte";
  import PairDialog from "./PairDialog.svelte";
  import { WIPED_CONFIRMATION, WIPE_BODY, lockAllNote, wipeConfirmed, wipePrompt, wipeStatus, wipeTitle } from "./devices.ts";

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
  // "Remove and wipe" (ADR 0008 section 3): Select… picks devices, or right-click one. Never this device.
  let selecting = $state(false);
  let picked = $state<string[]>([]);
  let wiping = $state<DeviceInfo[]>([]);
  let wpw = $state("");
  let typed = $state("");
  let werr = $state("");
  let wbusy = $state(false);
  let done = $state("");
  let menu = $state<{ d: DeviceInfo; x: number; y: number } | null>(null);

  const active = $derived(list.filter((d) => d.status === "active"));
  const gone = $derived(list.filter((d) => d.status !== "active"));
  const others = $derived(active.filter((d) => !d.thisDevice));
  const syncOn = $derived(!!sync?.configured);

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
      passwordChangeSuggested.set(true);
      rpw = "";
      removing = null;
      await load();
    } catch (err) {
      rerr = friendly(err);
    }
    rbusy = false;
  }
  function askWipe(ds: DeviceInfo[]) {
    const ok = ds.filter((d) => !d.thisDevice && d.status === "active");
    if (!ok.length) return;
    wiping = ok;
    wpw = "";
    typed = "";
    werr = "";
    menu = null;
  }
  function closeWipe() {
    wiping = [];
    wpw = "";
  }
  async function doWipe(e: Event) {
    e.preventDefault();
    if (!wiping.length || !wpw || wbusy || !wipeConfirmed(typed, wiping)) return;
    wbusy = true;
    werr = "";
    try {
      await deviceWipe(wiping.map((d) => d.id), wpw);
      passwordChangeSuggested.set(true);
      wpw = "";
      wiping = [];
      picked = [];
      selecting = false;
      done = WIPED_CONFIRMATION;
      await load();
    } catch (err) {
      werr = friendly(err);
    }
    wbusy = false;
  }
  function toggle(id: string) {
    picked = picked.includes(id) ? picked.filter((p) => p !== id) : [...picked, id];
  }
  function endSelect() {
    selecting = false;
    picked = [];
  }
  function openMenu(e: MouseEvent, d: DeviceInfo) {
    if (d.thisDevice || d.status !== "active") return;
    e.preventDefault();
    menu = { d, x: e.clientX, y: e.clientY };
  }
  const menuItems: MenuItem[] = [{ id: "wipe", label: "Remove and wipe…", icon: "trash", danger: true }, { id: "remove", label: "Remove…", icon: "close" }];
  function onMenu(id: string) {
    const d = menu?.d;
    menu = null;
    if (!d) return;
    if (id === "wipe") askWipe([d]);
    else askRemove(d);
  }
  // Rows leaving the list (removed elsewhere, a sync) leave the selection too.
  $effect(() => {
    const ids = new Set(others.map((d) => d.id));
    if (picked.some((p) => !ids.has(p))) picked = picked.filter((p) => ids.has(p));
  });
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
    <div class="pane-actions">
      {#if selecting}
        <button class="secondary danger" disabled={!picked.length} onclick={() => askWipe(others.filter((d) => picked.includes(d.id)))}>Remove and wipe…</button>
        <button class="secondary" onclick={endSelect}>Done</button>
      {:else}
        {#if others.length}<button class="secondary" onclick={() => (selecting = true)}>Select…</button>{/if}
        <button class="primary" onclick={() => (pairing = true)}>Add a device</button>
      {/if}
    </div>
  </header>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  {#if done}<p class="notice ok" role="status">{done}</p>{/if}

  <h3 class="s-h">Your devices</h3>
  {#each active as d (d.id)}
    <div class="s-row" role="group" aria-label={label(d)} oncontextmenu={(e) => openMenu(e, d)}>
      {#if selecting && !d.thisDevice}
        <input type="checkbox" class="dev-pick" aria-label="Select {label(d)}" checked={picked.includes(d.id)} onchange={() => toggle(d.id)} />
      {/if}
      <div class="f-main">
        <p class="row-title">{label(d)}{#if d.thisDevice} <span class="chip">This device</span>{/if}</p>
        {#if sub(d)}<p class="muted">{sub(d)}</p>{/if}
        <p class="muted">
          {d.upToDate ? "Up to date" : "Catching up"}
          {#if d.clockDrift} · its clock is more than a day ahead{/if}
          {#if d.equivocation} · <span class="chip warn">Possible problem: it sent two different records</span>{/if}
          {#if !d.trusted} · <span class="chip warn">Not trusted</span>{/if}
        </p>
        {#if lockAllNote(d, syncOn)}<p class="muted">{lockAllNote(d, syncOn)}</p>{/if}
      </div>
      {#if !d.thisDevice && !selecting}<button class="secondary danger" onclick={() => askRemove(d)}>Remove…</button>{/if}
    </div>
  {:else}
    <p class="muted">Loading…</p>
  {/each}
  {#if gone.length}
    <h3 class="s-h">Removed</h3>
    {#each gone as d (d.id)}
      <div class="s-row">
        <div class="f-main"><p class="row-title">{label(d)}</p><p class="muted">{wipeStatus(d) ?? (d.status === "lost" ? "Marked lost" : "Removed")}{sub(d) ? ` · ${sub(d)}` : ""}</p></div>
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
{#if menu}
  <Menu items={menuItems} x={menu.x} y={menu.y} label={label(menu.d)} onpick={onMenu} onclose={() => (menu = null)} />
{/if}
{#if wiping.length}
  <Modal title={wipeTitle(wiping)} onclose={closeWipe} admin>
    <form class="mform" onsubmit={doWipe}>
      <p class="muted">{WIPE_BODY}</p>
      <label for="wp-pw">Master password</label>
      <input id="wp-pw" class="field-in" type="password" autocomplete="current-password" bind:value={wpw} />
      <label for="wp-ty">{wipePrompt(wiping)}</label>
      <input id="wp-ty" class="field-in" type="text" autocomplete="off" spellcheck="false" bind:value={typed} />
      {#if werr}<p class="notice" role="alert">{werr}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" type="button" onclick={closeWipe}>Cancel</button>
        <button class="primary danger-fill" type="submit" disabled={!wpw || wbusy || !wipeConfirmed(typed, wiping)}>Remove and wipe</button>
      </div>
    </form>
  </Modal>
{/if}
{#if removing}
  <Modal title="Remove {label(removing)}" onclose={() => (removing = null)} admin>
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
