<script lang="ts">
  import { onMount } from "svelte";
  import {
    extList, extRemove, nmInstall, nmInstallStatus, quickDisable, quickEnable, quickMethods, settingsGet, settingsSet, verifyPassword,
    ApiError, type ExtDevice, type NmBrowser, type QuickMethodInfo, type Settings,
  } from "./api.ts";
  import { applyTheme, friendly, refreshStatus, resetIcons, status } from "./store.ts";
  import Reauth from "./Reauth.svelte";

  let { onaction }: { onaction: (k: "change" | "kit" | "import" | "export") => void } = $props();

  type Tab = "unlock" | "browser" | "general" | "vault";
  const TABS: { id: Tab; label: string }[] = [
    { id: "unlock", label: "Unlock" }, { id: "browser", label: "Browser" }, { id: "general", label: "General" }, { id: "vault", label: "Vault" },
  ];
  let tab = $state<Tab>("unlock");
  let s = $state<Settings | null>(null);
  let methods = $state<QuickMethodInfo[]>([]);
  let devices = $state<ExtDevice[]>([]);
  let browsers = $state<NmBrowser[]>([]);
  let error = $state("");
  let note = $state("");
  let shortcut = $state("");
  let enabling = $state<QuickMethodInfo | null>(null);
  let removing = $state<ExtDevice | null>(null);
  let installing = $state(false);
  const isWindows = /Windows/.test(navigator.userAgent);

  async function guard(fn: () => Promise<void>) {
    error = "";
    try {
      await fn();
    } catch (e) {
      error = friendly(e);
    }
  }
  async function load() {
    await guard(async () => {
      s = await settingsGet();
      shortcut = s.shortcut;
    });
    // Each of these may be unsupported on this OS; don't let one failure blank the others.
    methods = await quickMethods().catch(() => []);
    devices = await extList().catch(() => []);
    browsers = await nmInstallStatus().catch(() => []);
  }
  async function patch(p: Partial<Settings>) {
    await guard(async () => {
      s = await settingsSet(p);
      shortcut = s.shortcut;
      if (p.theme) applyTheme(s.theme);
    });
    // A refused change (a switch that can't be turned on) puts the controls back.
    if (error) s = await settingsGet().catch(() => s);
  }
  async function saveShortcut(e: Event) {
    e.preventDefault();
    if (!s || shortcut.trim() === s.shortcut) return;
    note = "";
    await patch({ shortcut: shortcut.trim() });
    if (!error) note = "Shortcut changed.";
  }
  async function toggleMethod(m: QuickMethodInfo) {
    if (m.enabled) {
      await guard(async () => {
        methods = await quickDisable(m.method);
        await refreshStatus();
      });
    } else enabling = m;
  }
  async function enable(pw: string) {
    if (!enabling) return;
    methods = await quickEnable(enabling.method, pw);
    await refreshStatus();
  }
  async function removeDevice(pw: string) {
    if (!removing) return;
    if (!(await verifyPassword(pw))) throw new ApiError("wrong_password", "wrong password");
    await extRemove(removing.id);
    devices = await extList();
  }
  async function install() {
    installing = true;
    await guard(async () => {
      browsers = await nmInstall();
    });
    installing = false;
  }
  const seen = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : "Never");
  const LOCKS = [[0, "Never"], [1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"]] as const;
  // 90 s is the default (same as the Mac). A stored value that isn't listed still gets an option.
  const CLEARS = [[0, "Never"], [10, "10 seconds"], [30, "30 seconds"], [60, "1 minute"], [90, "90 seconds"], [120, "2 minutes"]] as const;
  const LOCK_VALUES: readonly number[] = LOCKS.map(([v]) => v);
  const CLEAR_VALUES: readonly number[] = CLEARS.map(([v]) => v);

  function tabKey(e: KeyboardEvent) {
    const i = TABS.findIndex((t) => t.id === tab);
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = TABS[(i + d + TABS.length) % TABS.length];
    if (n) {
      tab = n.id;
      document.getElementById(`st-${n.id}`)?.focus();
    }
  }
  onMount(() => void load());
</script>

<section class="settings" aria-label="Settings">
  <header class="pane-head"><h2 class="dlg-title">Settings</h2></header>
  <div class="seg tabs" role="tablist" aria-label="Settings sections" tabindex="-1" onkeydown={tabKey}>
    {#each TABS as t (t.id)}
      <button id="st-{t.id}" role="tab" aria-selected={tab === t.id} aria-controls="sp-{t.id}" tabindex={tab === t.id ? 0 : -1}
        class:on={tab === t.id} onclick={() => (tab = t.id)}>{t.label}</button>
    {/each}
  </div>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  {#if note}<p class="muted pad" role="status">{note}</p>{/if}

  <div class="panel" id="sp-{tab}" role="tabpanel" aria-labelledby="st-{tab}" tabindex="-1">
    {#if tab === "unlock"}
      {#if s}
        <div class="s-group">
          <label for="s-lock">Lock after</label>
          <select id="s-lock" class="field-in" value={String(s.autoLockMinutes)} onchange={(e) => patch({ autoLockMinutes: Number(e.currentTarget.value) })}>
            {#each LOCKS as [v, l]}<option value={String(v)}>{l}</option>{/each}
            {#if !LOCK_VALUES.includes(s.autoLockMinutes)}<option value={String(s.autoLockMinutes)}>{s.autoLockMinutes} minutes</option>{/if}
          </select>
          <label class="check"><input type="checkbox" checked={s.lockOnScreenLock} onchange={(e) => patch({ lockOnScreenLock: e.currentTarget.checked })} />Lock when the computer sleeps or the screen locks</label>
        </div>
      {/if}
      <h3 class="s-h">Unlock without typing your password</h3>
      {#each methods as m (m.method)}
        <div class="s-row">
          <div class="f-main">
            <p class="row-title">{m.label}</p>
            <p class="muted">{m.description}</p>
            {#if !m.available}<p class="muted">Not available on this computer.</p>{/if}
          </div>
          <label class="switch"><input type="checkbox" checked={m.enabled} disabled={!m.available} aria-label={m.label} onchange={() => toggleMethod(m)} /><span class="sw-track" aria-hidden="true"></span></label>
        </div>
      {:else}
        <p class="muted">No quick unlock methods are available here.</p>
      {/each}
      <p class="muted">Turning one on asks for your master password. Changing your master password turns them all off.</p>
    {:else if tab === "browser"}
      <h3 class="s-h">Connected browsers</h3>
      {#each devices as d (d.id)}
        <div class="s-row">
          <div class="f-main"><p class="row-title">{d.name}</p><p class="muted">Connected {seen(d.pairedAt)} · last used {seen(d.lastSeen)}</p></div>
          <button class="secondary danger" onclick={() => (removing = d)}>Remove…</button>
        </div>
      {:else}
        <p class="muted">No browser is connected yet. Install the Keylet extension, then connect it from its popup.</p>
      {/each}
      <h3 class="s-h">Browser helper</h3>
      <p class="muted">Lets the extension talk to this app. Install it once for the browsers on this computer.</p>
      {#each browsers as b (b.browser)}
        <div class="s-row">
          <div class="f-main"><p class="row-title">{b.browser}</p>{#if b.detail}<p class="muted">{b.detail}</p>{/if}</div>
          <span class="chip" class:warn={!b.installed}>{b.installed ? "Installed" : "Not installed"}</span>
        </div>
      {/each}
      <button class="secondary" onclick={install} disabled={installing}>{installing ? "Installing…" : "Install for browsers"}</button>
    {:else if tab === "general"}
      {#if s}
        <div class="s-group">
          {#if isWindows}
            <label class="check"><input type="checkbox" checked={s.windowsPasskeys} onchange={(e) => patch({ windowsPasskeys: e.currentTarget.checked })} />Use Keylet for passkeys in Windows</label>
            <p class="muted">Windows offers Keylet whenever a website or app asks for a passkey. Needs Windows 11 and Keylet installed with its installer.</p>
          {/if}
          <label class="check"><input type="checkbox" checked={s.siteIcons} onchange={async (e) => { await patch({ siteIcons: e.currentTarget.checked }); resetIcons(); }} />Show website icons</label>
          <p class="muted">Keylet asks each website for its own icon, straight from that site. Saved addresses on your network and IP addresses are never asked.</p>
          <label class="check"><input type="checkbox" checked={s.openAtLogin} onchange={(e) => patch({ openAtLogin: e.currentTarget.checked })} />Open Keylet when I sign in</label>
          <form onsubmit={saveShortcut} class="s-short">
            <label for="s-sc">Pocket shortcut</label>
            <div class="e-pw-row">
              <input id="s-sc" class="field-in" type="text" bind:value={shortcut} autocomplete="off" spellcheck="false" />
              <button class="secondary" type="submit" disabled={shortcut.trim() === s.shortcut || !shortcut.trim()}>Change</button>
            </div>
            <p class="muted">For example Ctrl+Shift+Space.</p>
          </form>
          <label for="s-clip">Clear the clipboard after</label>
          <select id="s-clip" class="field-in" value={String(s.clipboardClearSeconds)} onchange={(e) => patch({ clipboardClearSeconds: Number(e.currentTarget.value) })}>
            {#each CLEARS as [v, l]}<option value={String(v)}>{l}</option>{/each}
            {#if !CLEAR_VALUES.includes(s.clipboardClearSeconds)}<option value={String(s.clipboardClearSeconds)}>{s.clipboardClearSeconds} seconds</option>{/if}
          </select>
          <label for="s-theme">Appearance</label>
          <select id="s-theme" class="field-in" value={s.theme} onchange={(e) => patch({ theme: e.currentTarget.value as Settings["theme"] })}>
            <option value="system">Match system</option><option value="light">Light</option><option value="dark">Dark</option>
          </select>
        </div>
      {/if}
    {:else}
      <div class="s-group v-actions">
        <button class="secondary" onclick={() => onaction("change")}>Change master password…</button>
        <button class="secondary" onclick={() => onaction("kit")}>Recovery Kit…</button>
        <button class="secondary" onclick={() => onaction("import")}>Import…</button>
        <button class="secondary" onclick={() => onaction("export")}>Export…</button>
      </div>
      <p class="muted">Change password, Recovery Kit and Export ask for your master password.</p>
      {#if $status?.keyringWarning}
        <p class="notice" role="note">Your system has no keyring; device keys are stored in a private file.</p>
      {/if}
    {/if}
  </div>
</section>

{#if enabling}
  <Reauth title="Turn on {enabling.label}" body="Enter your master password to turn this on." action="Turn on" onclose={() => (enabling = null)} run={enable} />
{/if}
{#if removing}
  <Reauth title="Remove {removing.name}" body="That browser will have to connect again. Enter your master password to confirm." action="Remove" onclose={() => (removing = null)} run={removeDevice} />
{/if}
