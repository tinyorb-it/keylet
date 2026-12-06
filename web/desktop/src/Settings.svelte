<script lang="ts">
  import { onMount } from "svelte";
  import {
    browserInstall, browserOpen, browsers as loadBrowsers, extList, extRemove, quickDisable, quickEnable, quickMethods, settingsGet, settingsSet, verifyPassword,
    ApiError, type BrowserId, type BrowserRow, type ExtDevice, type QuickMethodInfo, type Settings, type StayUnlocked,
  } from "./api.ts";
  import { applyTheme, friendly, refreshStatus, resetIcons, status } from "./store.ts";
  import Icon from "./Icon.svelte";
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
  let rows = $state<BrowserRow[]>([]);
  /** Everything has been asked once: until then the panels hold their place and show nothing. */
  let ready = $state(false);
  let error = $state("");
  let note = $state("");
  let shortcut = $state("");
  let enabling = $state<QuickMethodInfo | null>(null);
  let removing = $state<ExtDevice | null>(null);
  /** The browser whose button is working, so its row can dim without changing size. */
  let working = $state<BrowserId | null>(null);
  const isWindows = /Windows/.test(navigator.userAgent);
  const pc = isWindows ? "PC" : "computer";

  async function guard(fn: () => Promise<void>) {
    error = "";
    try {
      await fn();
    } catch (e) {
      error = friendly(e);
    }
  }
  async function load() {
    // Each of these may be unsupported on this OS; don't let one failure blank the others. All are
    // asked together, and the panels appear once, so rows don't pop in one after another.
    const [st, m, d, b] = await Promise.all([
      settingsGet().catch((e) => { error = friendly(e); return null; }),
      quickMethods().catch(() => []),
      extList().catch(() => []),
      loadBrowsers().catch(() => []),
    ]);
    if (st) {
      s = st;
      shortcut = st.shortcut;
    }
    methods = m;
    devices = d;
    rows = b;
    ready = true;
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
    rows = await loadBrowsers().catch(() => rows);
  }

  // ---- browsers (one row each: Not installed / Installed / Connected)
  type BState = "missing" | "installed" | "connected";
  const stateOf = (b: BrowserRow): BState => (b.connected ? "connected" : b.helperInstalled ? "installed" : "missing");
  const STATE_LABEL: Record<BState, string> = { missing: "Not installed", installed: "Installed", connected: "Connected" };
  const STATE_HELP: Record<BState, string> = {
    missing: "Keylet's helper isn't set up for this browser yet, so its extension can't reach the app.",
    installed: "The helper is set up. Add the Keylet extension to the browser, then connect it from its popup.",
    connected: "The extension is paired with this app.",
  };
  const found = $derived(rows.filter((b) => b.detected));
  const missing = $derived(rows.filter((b) => !b.detected));
  let hint = $state<{ id: BrowserId; text: string } | null>(null);

  async function installHelper(b: BrowserRow) {
    working = b.id;
    hint = null;
    await guard(async () => {
      rows = await browserInstall(b.id);
    });
    working = null;
    if (!error) hint = { id: b.id, text: "Helper installed. Now add the extension to " + b.name + "." };
  }
  async function reconnect(b: BrowserRow) {
    working = b.id;
    hint = null;
    await guard(async () => {
      rows = await browserInstall(b.id);
    });
    working = null;
    if (!error) hint = { id: b.id, text: "Helper refreshed. In " + b.name + ", click the Keylet button, then Connect." };
  }
  async function openIn(b: BrowserRow, target: "store" | "extensions") {
    hint = null;
    await guard(() => browserOpen(b.id, target));
  }
  const seen = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : "Never");

  const LOCKS = [[0, "Never"], [1, "1 minute"], [5, "5 minutes"], [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"]] as const;
  // 90 s is the default (same as the Mac). A stored value that isn't listed still gets an option.
  const CLEARS = [[0, "Never"], [10, "10 seconds"], [30, "30 seconds"], [60, "1 minute"], [90, "90 seconds"], [120, "2 minutes"]] as const;
  const LOCK_VALUES: readonly number[] = LOCKS.map(([v]) => v);
  const CLEAR_VALUES: readonly number[] = CLEARS.map(([v]) => v);
  const STAYS: readonly [StayUnlocked, string][] = [
    ["session", `While I'm using this ${pc}`], ["1h", "For 1 hour"], ["4h", "For 4 hours"], ["8h", "For 8 hours"],
  ];
  const sessionMode = $derived(!s || s.stayUnlocked === "session");
  const stayHelp = $derived(
    sessionMode
      ? isWindows
        ? "One unlock covers the window, the Pocket and the browser extension. Keylet locks when Windows locks (Win+L), sleeps or you sign out, and after the idle time below with no keyboard or mouse use."
        : "One unlock covers the window, the Pocket and the browser extension. Keylet locks when the screen locks or the computer sleeps, and after the idle time below with no use of Keylet."
      : `One unlock covers the window, the Pocket and the browser extension, until the time is up. Locking the screen or sleeping does not lock Keylet. Anyone using this ${pc} meanwhile can use it. Lock now with Ctrl+L.`,
  );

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
  <div class="panel" id="sp-{tab}" role="tabpanel" aria-labelledby="st-{tab}" tabindex="-1" aria-busy={!ready}>
    {#if !ready}
      <!-- the panel keeps its height while the first answers arrive -->
    {:else if tab === "unlock"}
      {#if s}
        <div class="s-group">
          <label for="s-stay">Stay unlocked</label>
          <select id="s-stay" class="field-in" value={s.stayUnlocked} onchange={(e) => patch({ stayUnlocked: e.currentTarget.value as StayUnlocked })}>
            {#each STAYS as [v, l]}<option value={v}>{l}</option>{/each}
          </select>
          <p class="muted help-slot">{stayHelp}</p>
          <label for="s-lock">Lock after being idle for</label>
          <select id="s-lock" class="field-in" disabled={!sessionMode} value={String(s.autoLockMinutes)} onchange={(e) => patch({ autoLockMinutes: Number(e.currentTarget.value) })}>
            {#each LOCKS as [v, l]}<option value={String(v)}>{l}</option>{/each}
            {#if !LOCK_VALUES.includes(s.autoLockMinutes)}<option value={String(s.autoLockMinutes)}>{s.autoLockMinutes} minutes</option>{/if}
          </select>
          <label class="check" class:dim={!sessionMode}><input type="checkbox" disabled={!sessionMode} checked={s.lockOnScreenLock} onchange={(e) => patch({ lockOnScreenLock: e.currentTarget.checked })} />Lock when the computer sleeps or the screen locks</label>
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
      <h3 class="s-h">Browsers</h3>
      <p class="muted">Keylet fills in your browser through its extension. Each browser needs a small helper (so the extension can reach this app) and the extension itself.</p>
      {#each found as b (b.id)}
        {@const st = stateOf(b)}
        <div class="s-row browser-row" class:busy={working === b.id} data-browser={b.id} data-state={st}>
          <div class="b-top">
            <span class="b-ic" aria-hidden="true"><Icon name="globe" size={20} /></span>
            <div class="f-main">
              <p class="row-title">{b.name}</p>
              <p class="muted">{STATE_HELP[st]}</p>
            </div>
            <span class="chip b-state" class:warn={st === "missing"} class:ok={st === "connected"}>
              {#if st === "connected"}<Icon name="check" size={12} />{/if}{STATE_LABEL[st]}
            </span>
          </div>
          <div class="b-actions">
            {#if st === "missing"}
              <button class="secondary small" disabled={working === b.id} onclick={() => installHelper(b)}>Install native host</button>
              <button class="ghost" onclick={() => openIn(b, "store")}><Icon name="external" size={14} />Extension store page</button>
            {:else if st === "installed"}
              <button class="secondary small" onclick={() => openIn(b, "store")}><Icon name="external" size={14} />Open extension store page</button>
              <button class="ghost" onclick={() => openIn(b, "extensions")}>Load by hand…</button>
            {:else}
              <button class="secondary small" disabled={working === b.id} onclick={() => reconnect(b)}><Icon name="refresh" size={14} />Reconnect</button>
              <button class="ghost" onclick={() => openIn(b, "store")}><Icon name="external" size={14} />Extension store page</button>
            {/if}
            <span class="b-hint muted" role="status">{hint?.id === b.id ? hint.text : ""}</span>
          </div>
        </div>
      {:else}
        <div class="s-row"><p class="muted">No supported browser was found on this computer. Keylet works with Chrome, Edge, Brave, Chromium and Vivaldi.</p></div>
      {/each}
      {#if missing.length}
        <p class="muted">Not found on this computer: {missing.map((b) => b.name).join(", ")}.</p>
      {/if}
      <details class="howto">
        <summary>The extension isn't in the store yet: load it by hand</summary>
        <ol>
          <li>Unzip <code>keylet-extension</code> (it comes with the Keylet installer) to a folder you'll keep.</li>
          <li>Click “Load by hand…” on the browser's row to open its extensions page, and turn on Developer mode.</li>
          <li>Choose “Load unpacked” and pick that folder, then pin Keylet to the toolbar.</li>
          <li>Unlock Keylet, click the Keylet button in the browser, then Connect, and check the 6-digit code matches.</li>
        </ol>
      </details>
      <h3 class="s-h">Connected browsers</h3>
      {#each devices as d (d.id)}
        <div class="s-row">
          <div class="f-main"><p class="row-title">{d.name}</p><p class="muted">Connected {seen(d.pairedAt)} · last used {seen(d.lastSeen)}</p></div>
          <button class="secondary danger" onclick={() => (removing = d)}>Remove…</button>
        </div>
      {:else}
        <p class="muted">No browser is connected yet. Install the Keylet extension, then connect it from its popup.</p>
      {/each}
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
        <button class="secondary" onclick={() => onaction("kit")}>Make a new Recovery Kit…</button>
        <button class="secondary" onclick={() => onaction("import")}>Import…</button>
        <button class="secondary" onclick={() => onaction("export")}>Export…</button>
      </div>
      <p class="muted">Change password, a new Recovery Kit and Export ask for your master password.</p>
      {#if $status?.keyringWarning}
        <p class="notice" role="note">Your system has no keyring; device keys are stored in a private file.</p>
      {/if}
    {/if}
  </div>
  <!-- Notices and errors float over the foot of the sheet: they appear without moving the panel. -->
  <div class="status-slot" aria-live="polite">
    {#if error}<p class="notice" role="alert">{error}</p>{:else if note}<p class="muted toast" role="status">{note}</p>{/if}
  </div>
</section>

{#if enabling}
  <Reauth title="Turn on {enabling.label}" body="Enter your master password to turn this on." action="Turn on" onclose={() => (enabling = null)} run={enable} />
{/if}
{#if removing}
  <Reauth title="Remove {removing.name}" body="That browser will have to connect again. Enter your master password to confirm." action="Remove" onclose={() => (removing = null)} run={removeDevice} />
{/if}
