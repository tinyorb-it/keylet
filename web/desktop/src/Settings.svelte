<script lang="ts">
  // Settings (round 8, #19, #34): grouped cards, one icon tile per row, short labels, a line of help
  // only where it earns its place, and a drawing for the choices you can see (auto-lock, website
  // icons). The same structure as the Mac's: General · Security · Autofill & browsers · Devices ·
  // Appearance · Advanced (DESIGN.md "Settings (Mac reference)"). A row never claims to change what
  // Keylet can't change: the browser's own password saving is shown as steps, not a switch.
  import { onMount } from "svelte";
  import {
    accountHistoryGet, accountHistorySet, historyDeleteAll, blockedSiteAdd, blockedSiteRemove, browserInstall, browserOpen, browsers as loadBrowsers,
    copySecret, devices as loadSyncDevices, extList, extRemove, lock, quickDisable, quickEnable, quickMethods, settingsGet, settingsSet,
    syncStatus, verifyPassword,
    ApiError, type BrowserId, type BrowserRow, type ExtDevice, type QuickMethodId, type QuickMethodInfo, type Settings, type StayUnlocked,
    type SyncStatus,
  } from "./api.ts";
  import { applyTheme, friendly, historyRevision, refreshStatus, resetIcons, status } from "./store.ts";
  import { DELETED_NOTICE, DELETE_ALL_BODY, deleteAllTitle } from "./historyText.ts";
  import AgentsSettings from "./AgentsSettings.svelte";
  import Icon from "./Icon.svelte";
  import Morph from "./Morph.svelte";
  import Reauth from "./Reauth.svelte";
  import Segmented from "./Segmented.svelte";
  import SettingsCard from "./SettingsCard.svelte";
  import SettingsRow from "./SettingsRow.svelte";
  import { pairedDetail } from "./extension.ts";
  import { ACTION_TEXT, protectionItems, TEXT as PQ } from "./protection.ts";
  import { earlierDismissed, passwordChangeSuggested, performProtection, protection, refreshProtection, removedDismissed } from "./protectionState.ts";

  let { onaction, ondevices }: { onaction: (k: "change" | "kit" | "import" | "export" | "lock-all") => void; ondevices: () => void } = $props();

  let s = $state<Settings | null>(null);
  /** "Save account history": null until the vault has answered. */
  let history = $state<boolean | null>(null);
  /** "Delete existing history…" waits for the master password (ADR 0010 C). */
  let deletingHistory = $state(false);
  /** Shows the ADR's wording under the row once history was deleted. */
  let historyDeleted = $state(false);
  let methods = $state<QuickMethodInfo[]>([]);
  let paired = $state<ExtDevice[]>([]);
  let rows = $state<BrowserRow[]>([]);
  let deviceCount = $state(0);
  let sync = $state<SyncStatus | null>(null);
  /** Everything has been asked once: until then the sheet holds its place and shows nothing. */
  let ready = $state(false);
  let error = $state("");
  let note = $state("");
  let shortcut = $state("");
  let enabling = $state<QuickMethodInfo | null>(null);
  let removing = $state<ExtDevice | null>(null);
  /** The browser whose button is working, so its row can dim without changing size. */
  let working = $state<BrowserId | null>(null);
  let defaultOpen = $state(false);
  let blockedOpen = $state(false);
  let handOpen = $state(false);
  let blockDraft = $state("");
  let blockProblem = $state("");
  let copied = $state("");
  let copyTimer: ReturnType<typeof setTimeout> | undefined;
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
    // asked together, and the sheet appears once, so rows don't pop in one after another.
    const [st, h, m, d, b, dv, sy] = await Promise.all([
      settingsGet().catch((e) => { error = friendly(e); return null; }),
      accountHistoryGet().catch(() => null),
      quickMethods().catch(() => []),
      extList().catch(() => []),
      loadBrowsers().catch(() => []),
      loadSyncDevices().catch(() => []),
      syncStatus().catch(() => null),
      refreshProtection(),
    ]);
    if (st) {
      s = st;
      shortcut = st.shortcut;
    }
    history = h;
    methods = m;
    paired = d;
    rows = b;
    deviceCount = dv.filter((x) => x.status === "active").length;
    sync = sy;
    ready = true;
  }
  /** Vault protection (ADR 0013 3e): every row, the same as the Apple apps' Settings. */
  const pqItems = $derived(
    $protection
      ? protectionItems($protection.status, $protection.names, Date.now(), $removedDismissed, {
          earlierDismissed: $earlierDismissed, changeSuggested: $passwordChangeSuggested,
        })
      : [],
  );
  const PQ_HUE: Record<string, "amber" | "green" | "teal" | "indigo" | "blue"> = { on: "green", upgrade: "indigo", reset: "blue" };
  async function patch(p: Partial<Omit<Settings, "blockedSites">>) {
    await guard(async () => {
      s = await settingsSet(p);
      shortcut = s.shortcut;
      if (p.theme) applyTheme(s.theme);
    });
    // A refused change (a switch that can't be turned on) puts the controls back.
    if (error) s = await settingsGet().catch(() => s);
  }
  /** A switch bound to one setting: after a refusal the switch goes back to what is saved. */
  const flip = (key: "openAtLogin" | "windowsPasskeys" | "requireMasterAfterRestart" | "showListOnFocus" | "lockOnScreenLock") =>
    async (e: Event) => {
      const el = e.currentTarget as HTMLInputElement;
      await patch({ [key]: el.checked });
      el.checked = !!s?.[key];
    };
  async function setHistory(e: Event) {
    const el = e.currentTarget as HTMLInputElement;
    await guard(async () => {
      history = await accountHistorySet(el.checked);
    });
    el.checked = history !== false;
  }
  /** Run by the master-password prompt: a wrong password throws and the prompt stays open. */
  async function deleteHistory(password: string) {
    await historyDeleteAll(password);
    historyDeleted = true;
    historyRevision.update((n) => n + 1);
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
    paired = await extList();
    rows = await loadBrowsers().catch(() => rows);
  }

  const METHOD_TILE: Record<QuickMethodId, { icon: string; hue: "green" | "blue" | "teal" | "indigo" }> = {
    hello: { icon: "face", hue: "green" },
    session: { icon: "monitor", hue: "blue" },
    keyring: { icon: "key", hue: "teal" },
    polkit: { icon: "shield", hue: "indigo" },
  };
  const anyQuick = $derived(methods.some((m) => m.available));
  const restartHelp = $derived(
    isWindows
      ? "After a restart, Windows Hello and Windows sign-in wait until you've typed your master password once."
      : "After a restart, quick unlock waits until you've typed your master password once.",
  );

  // ---- Stay unlocked, auto-lock and what it draws
  const STAYS: readonly [StayUnlocked, string][] = [
    ["session", `While I'm using this ${pc}`], ["1h", "For 1 hour"], ["4h", "For 4 hours"], ["8h", "For 8 hours"],
  ];
  const LOCKS = [[0, "Never", "never"], [1, "1 min", "after 1 minute"], [5, "5 min", "after 5 minutes"], [15, "15 min", "after 15 minutes"],
    [30, "30 min", "after 30 minutes"], [60, "1 hr", "after 1 hour"]] as const;
  const lockOptions = $derived.by(() => {
    const o: { value: number; label: string }[] = LOCKS.map(([value, label]) => ({ value, label }));
    const v = s?.autoLockMinutes;
    // A stored value that isn't listed still gets a segment.
    if (v !== undefined && !LOCKS.some(([x]) => x === v)) o.push({ value: v, label: `${v} min` });
    return o;
  });
  const lockWords = $derived(LOCKS.find(([v]) => v === s?.autoLockMinutes)?.[2] ?? `after ${s?.autoLockMinutes} minutes`);
  /** How far along the idle track the lock sits: the five timed choices spread evenly, "Never" is empty. */
  const lockFraction = $derived.by(() => {
    const i = LOCKS.findIndex(([v]) => v === s?.autoLockMinutes);
    return i <= 0 ? (i === 0 ? 0 : 1) : i / (LOCKS.length - 1);
  });
  const lockWithTitle = isWindows ? "Lock with Windows" : "Lock with the screen";
  const sessionMode = $derived(!s || s.stayUnlocked === "session");
  const stayHelp = $derived(
    sessionMode
      ? isWindows
        ? "Locks when Windows locks or sleeps, and when idle."
        : "Locks when the screen locks or the computer sleeps, and when idle."
      : `Stays unlocked until the time is up, even if the screen locks. Anyone using this ${pc} can open it.`,
  );
  const CLEARS = [[0, "Never"], [10, "10 s"], [30, "30 s"], [60, "1 min"], [90, "90 s"], [120, "2 min"]] as const;
  const clearOptions = $derived.by(() => {
    const o: { value: number; label: string }[] = CLEARS.map(([value, label]) => ({ value, label }));
    const v = s?.clipboardClearSeconds;
    if (v !== undefined && !CLEARS.some(([x]) => x === v)) o.push({ value: v, label: `${v} s` });
    return o;
  });

  // ---- Default password manager: steps, honest about what Keylet can't do
  const SAVING_PAGES = [
    { browser: "Chrome", address: "chrome://password-manager/settings" },
    { browser: "Edge", address: "edge://settings/passwords" },
    { browser: "Brave", address: "brave://settings/passwords" },
  ] as const;
  const connectedNames = $derived(rows.filter((b) => b.connected).map((b) => b.name));
  const listFormat = new Intl.ListFormat("en", { style: "long", type: "conjunction" });
  const defaultDetail = $derived(
    connectedNames.length ? `Fills in ${listFormat.format(connectedNames)}. Turn off the browser's own saving.` : "Connect a browser, then turn off its own saving.",
  );
  async function copyAddress(address: string) {
    try {
      await navigator.clipboard.writeText(address);
    } catch {
      await copySecret(address).catch(() => {});
    }
    copied = address;
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => (copied = ""), 1500);
  }

  // ---- Blocked websites
  async function addBlocked(e: Event) {
    e.preventDefault();
    const v = blockDraft.trim();
    if (!v) return;
    try {
      s = await blockedSiteAdd(v);
      blockDraft = "";
      blockProblem = "";
    } catch (err) {
      blockProblem = friendly(err);
    }
  }
  async function unblock(site: string) {
    blockProblem = "";
    await guard(async () => {
      s = await blockedSiteRemove(site);
    });
  }
  const blockedDetail = $derived(
    !s || s.blockedSites.length === 0
      ? "Keylet works everywhere."
      : `${s.blockedSites.length} ${s.blockedSites.length === 1 ? "site" : "sites"} where Keylet stays quiet.`,
  );

  // ---- browsers (one row each: Not installed / Installed / Connected)
  type BState = "missing" | "installed" | "connected";
  const stateOf = (b: BrowserRow): BState => (b.connected ? "connected" : b.helperInstalled ? "installed" : "missing");
  const STATE_HELP: Record<BState, string> = {
    missing: "Needs Keylet's helper, so the extension can reach this app.",
    installed: "Add the Keylet extension, then connect it from its popup.",
    connected: "Connected.",
  };
  const found = $derived(rows.filter((b) => b.detected));
  const missing = $derived(rows.filter((b) => !b.detected));
  let hint = $state<{ id: BrowserId; text: string } | null>(null);

  async function installHelper(b: BrowserRow, again: boolean) {
    working = b.id;
    hint = null;
    await guard(async () => {
      rows = await browserInstall(b.id);
    });
    working = null;
    if (!error) {
      hint = { id: b.id, text: again ? `Helper refreshed. In ${b.name}, click the Keylet button, then Connect.` : `Helper installed. Now add the extension to ${b.name}.` };
    }
  }
  async function openIn(b: BrowserRow, target: "store" | "extensions") {
    hint = null;
    await guard(() => browserOpen(b.id, target));
  }
  const seen = (ms: number | null) => (ms ? new Date(ms).toLocaleString() : "never");
  const syncDetail = $derived(
    sync?.server ? (sync.lastError ? "The last sync didn't work. Open Devices for details." : "Set up. Open Devices to sync now.") : "Add your own server to sync over the internet.",
  );

  onMount(() => {
    void load();
    return () => clearTimeout(copyTimer);
  });
</script>

<section class="settings" aria-label="Settings">
  <header class="pane-head"><h2 class="dlg-title">Settings</h2></header>
  <div class="sx-scroll" aria-busy={!ready}>
    {#if ready && s}
      <SettingsCard title="General">
        <SettingsRow icon="lock" hue="indigo" title="Lock now">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={() => lock()}>Lock</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="power" hue="teal" title="Open at login">
          {#snippet trailing()}
            <label class="switch"><input type="checkbox" role="switch" checked={s?.openAtLogin} aria-label="Open at login" onchange={flip("openAtLogin")} /><span class="sw-track" aria-hidden="true"></span></label>
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="clipboard" hue="orange" title="Clear clipboard" wide>
          {#snippet trailing()}
            <Segmented label="Clear clipboard" options={clearOptions} value={s?.clipboardClearSeconds ?? 90} onchoose={(v) => patch({ clipboardClearSeconds: Number(v) })} />
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="keyboard" hue="blue" title="Pocket shortcut" detail="For example Ctrl+Shift+Space." wide>
          {#snippet trailing()}
            <form class="sx-short" onsubmit={saveShortcut}>
              <input id="s-sc" class="field-in" type="text" bind:value={shortcut} autocomplete="off" spellcheck="false" aria-label="Pocket shortcut" />
              <button class="secondary small" type="submit" disabled={shortcut.trim() === s?.shortcut || !shortcut.trim()}>Change</button>
            </form>
          {/snippet}
        </SettingsRow>
      </SettingsCard>

      <SettingsCard title="Security">
        {#each methods as m (m.method)}
          <SettingsRow icon={METHOD_TILE[m.method].icon} hue={METHOD_TILE[m.method].hue} title={m.label} detail={m.available ? m.description : "Not available on this computer."}>
            {#snippet trailing()}
              <label class="switch"><input type="checkbox" role="switch" checked={m.enabled} disabled={!m.available} aria-label={m.label}
                onclick={(e) => { e.preventDefault(); void toggleMethod(m); }} /><span class="sw-track" aria-hidden="true"></span></label>
            {/snippet}
          </SettingsRow>
        {/each}
        {#if anyQuick}
          <SettingsRow icon="refresh" hue="orange" title="Password after restart" detail={restartHelp}>
            {#snippet trailing()}
              <label class="switch"><input type="checkbox" role="switch" checked={s?.requireMasterAfterRestart} aria-label="Password after restart" onchange={flip("requireMasterAfterRestart")} /><span class="sw-track" aria-hidden="true"></span></label>
            {/snippet}
          </SettingsRow>
        {/if}
        <SettingsRow icon="hourglass" hue="purple" title="Stay unlocked" detail={stayHelp} wide>
          {#snippet trailing()}
            <select id="s-stay" class="field-in sx-select" aria-label="Stay unlocked" value={s?.stayUnlocked} onchange={(e) => patch({ stayUnlocked: e.currentTarget.value as StayUnlocked })}>
              {#each STAYS as [v, l]}<option value={v}>{l}</option>{/each}
            </select>
          {/snippet}
        </SettingsRow>
        {#if sessionMode}
          <SettingsRow icon="timer" hue="indigo" title="Auto-lock" detail={s?.autoLockMinutes === 0 ? "Never locks when idle." : `Locks ${lockWords}.`} wide>
            {#snippet trailing()}
              <Segmented label="Auto-lock" options={lockOptions} value={s?.autoLockMinutes ?? 5} onchoose={(v) => patch({ autoLockMinutes: Number(v) })} />
            {/snippet}
            {#snippet drawer()}
              <!-- An idle stretch from now to a lock, drawn to the scale of the choices. -->
              <div class="sx-track" aria-hidden="true">
                <Icon name="unlock" size={14} />
                <span class="sx-rail"><span class="sx-fill" style="--f:{lockFraction}"></span></span>
                <Icon name="lock-fill" size={14} />
              </div>
            {/snippet}
          </SettingsRow>
          <SettingsRow icon="monitor" hue="blue" title={lockWithTitle} detail={isWindows ? "When Windows locks, sleeps or you sign out." : "When the screen locks or the computer sleeps."}>
            {#snippet trailing()}
              <label class="switch"><input type="checkbox" role="switch" checked={s?.lockOnScreenLock} aria-label={lockWithTitle} onchange={flip("lockOnScreenLock")} /><span class="sw-track" aria-hidden="true"></span></label>
            {/snippet}
          </SettingsRow>
        {/if}
        <SettingsRow icon="key" hue="rose" title="Master password">
          {#snippet trailing()}<button type="button" class="secondary small" aria-label="Change master password…" onclick={() => onaction("change")}>Change…</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="lifebuoy" hue="green" title="Recovery Kit" detail="Your way back in if you forget your master password.">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={() => onaction("kit")}>Make a new Recovery Kit…</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="history" hue="teal" title="Save account history" detail="Keeps earlier usernames, passwords and notes so you can see or restore them.">
          {#snippet trailing()}
            <label class="switch"><input type="checkbox" role="switch" checked={history !== false} disabled={history === null} aria-label="Save account history" onchange={setHistory} /><span class="sw-track" aria-hidden="true"></span></label>
          {/snippet}
          {#snippet drawer()}
            {#if history === false}
              <p class="sx-note" id="s-history-note">Values entered from now on aren't kept when they change. History saved before stays, and devices that haven't updated Keylet keep saving until they do.</p>
            {/if}
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="trash" hue="rose" title="Delete existing history" detail="Removes earlier values from every login. Current values stay.">
          {#snippet trailing()}
            <button type="button" class="secondary small" onclick={() => { historyDeleted = false; deletingHistory = true; }}>Delete existing history…</button>
          {/snippet}
          {#snippet drawer()}
            {#if historyDeleted}
              <p class="sx-note" id="s-history-deleted" role="status">{DELETED_NOTICE}</p>
            {/if}
          {/snippet}
        </SettingsRow>
        {#if $status?.keyringWarning}
          <SettingsRow icon="alert" hue="amber" title="No system keyring" detail="Device keys are kept in a private file." warn />
        {/if}
      </SettingsCard>

      {#if pqItems.length}
        <SettingsCard title="Vault protection">
          {#each pqItems as it (it.id)}
            <SettingsRow icon={it.icon} hue={it.warn ? "amber" : (PQ_HUE[it.id] ?? "teal")} title={it.title} detail={it.detail ?? ""} warn={it.warn} data-pq={it.id}>
              {#snippet trailing()}
                {#if it.secondary}
                  <button type="button" class="ghost small" aria-label="{it.title}: {ACTION_TEXT[it.secondary]}"
                    onclick={() => performProtection(it.secondary!)}>{ACTION_TEXT[it.secondary]}</button>
                {/if}
                {#if it.action}
                  <button type="button" class="secondary small" aria-label={it.action === "newKit" ? PQ.newKitTitle : it.action === "dismissRemoved" ? "Dismiss" : it.title}
                    onclick={() => performProtection(it.action!)}>{ACTION_TEXT[it.action]}</button>
                {/if}
              {/snippet}
            </SettingsRow>
          {/each}
        </SettingsCard>
      {/if}

      <SettingsCard title="Autofill & browsers">
        <SettingsRow icon="shield-check" hue="indigo" title="Default password manager" detail={defaultDetail} disclose bind:expanded={defaultOpen}>
          {#snippet drawer()}
            <ol class="sx-steps">
              <li>
                <span class="sx-n" class:done={connectedNames.length > 0}>{#if connectedNames.length}<Icon name="check" size={12} /><span class="sr-only">Step 1, done.</span>{:else}1{/if}</span>
                <div><p class="sx-ttl">Connect your browser</p><p class="sx-help">{connectedNames.length ? `${listFormat.format(connectedNames)} is connected.` : "Install Keylet's extension and pair it with this app."}</p></div>
              </li>
              <li>
                <span class="sx-n">2</span>
                <div>
                  <p class="sx-ttl">Turn off your browser's own saving</p>
                  <p class="sx-help">Keylet can't change this for you. Copy the address, open it in a new tab and switch off saving passwords.</p>
                  <ul class="sx-addrs">
                    {#each SAVING_PAGES as p (p.browser)}
                      <li>
                        <span class="sx-ttl">{p.browser}</span>
                        <code class="sx-addr">{p.address}</code>
                        <button type="button" class="icon-btn compact" aria-label="Copy {p.browser} address" title="Copy address" onclick={() => copyAddress(p.address)}><Morph a="copy" b="check" on={copied === p.address} size={14} /></button>
                      </li>
                    {/each}
                  </ul>
                </div>
              </li>
              <li>
                <span class="sx-n">3</span>
                <div><p class="sx-ttl">Other browsers and Windows apps</p><p class="sx-help">Keylet fills in Chrome, Edge, Brave, Chromium and Vivaldi with its extension. Other apps can't use Keylet to fill passwords yet.</p></div>
              </li>
            </ol>
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="list" hue="blue" title="Open the list on focus" detail="Click a login field and Keylet's list opens. Off: only the key icon shows.">
          {#snippet trailing()}
            <label class="switch"><input type="checkbox" role="switch" checked={s?.showListOnFocus} aria-label="Open the list on focus" onchange={flip("showListOnFocus")} /><span class="sw-track" aria-hidden="true"></span></label>
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="ban" hue="rose" title="Blocked websites" detail={blockedDetail} disclose bind:expanded={blockedOpen}>
          {#snippet drawer()}
            <form class="sx-add" onsubmit={addBlocked}>
              <input id="s-block" class="field-in" type="text" placeholder="example.com" bind:value={blockDraft} autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Website to block" aria-describedby="s-block-note" />
              <button class="secondary small" type="submit" disabled={!blockDraft.trim()}>Block</button>
            </form>
            {#if blockProblem}<p class="sx-help warn" role="alert">{blockProblem}</p>{/if}
            {#if (s?.blockedSites.length ?? 0) > 0}
              <ul class="sx-blocked">
                {#each s?.blockedSites ?? [] as site (site)}
                  <li><span class="trunc">{site}</span><button type="button" class="icon-btn compact" aria-label="Stop blocking {site}" title="Allow {site} again" onclick={() => unblock(site)}><Icon name="close" size={12} /></button></li>
                {/each}
              </ul>
            {/if}
            <p class="sx-help" id="s-block-note">Includes subdomains. No key icon, no list and no save offers there.</p>
          {/snippet}
        </SettingsRow>
        {#if isWindows}
          <SettingsRow icon="key" hue="purple" title="Passkeys in Windows" detail="Windows offers Keylet when a website or app asks for a passkey. Needs Windows 11 and the installer.">
            {#snippet trailing()}
              <label class="switch"><input type="checkbox" role="switch" checked={s?.windowsPasskeys} aria-label="Passkeys in Windows" onchange={flip("windowsPasskeys")} /><span class="sw-track" aria-hidden="true"></span></label>
            {/snippet}
          </SettingsRow>
        {/if}
        {#each found as b (b.id)}
          {@const st = stateOf(b)}
          <SettingsRow icon="globe" hue="teal" title={b.name} detail={hint?.id === b.id ? hint.text : STATE_HELP[st]} live disclose data-browser={b.id} data-state={st}>
            {#snippet trailing()}
              {#if st === "missing"}
                <button type="button" class="secondary small" disabled={working === b.id} onclick={() => installHelper(b, false)}>Install native host</button>
              {:else if st === "installed"}
                <button type="button" class="secondary small" onclick={() => openIn(b, "store")}>Open extension store page</button>
              {:else}
                <button type="button" class="secondary small" disabled={working === b.id} onclick={() => installHelper(b, true)}>Reconnect</button>
              {/if}
            {/snippet}
            {#snippet drawer()}
              <div class="sx-actions">
                {#if st !== "installed"}<button type="button" class="ghost" onclick={() => openIn(b, "store")}><Icon name="external" size={14} />Extension store page</button>{/if}
                {#if st !== "connected"}<button type="button" class="ghost" onclick={() => openIn(b, "extensions")}>Load by hand…</button>{/if}
              </div>
            {/snippet}
          </SettingsRow>
        {:else}
          <SettingsRow icon="globe" hue="teal" title="No supported browser found" detail="Keylet works with Chrome, Edge, Brave, Chromium and Vivaldi." />
        {/each}
        {#if missing.length}
          <SettingsRow icon="globe" hue="teal" title="Not found on this computer" detail={missing.map((b) => b.name).join(", ")} />
        {/if}
        {#each paired as d (d.id)}
          {@const row = pairedDetail(d, seen)}
          <SettingsRow icon="globe" hue="teal" title={d.name} detail={row.detail} warn={row.warn}>
            {#snippet trailing()}<button type="button" class="secondary small danger" aria-label="Remove {d.name}" onclick={() => (removing = d)}>Remove…</button>{/snippet}
          </SettingsRow>
        {/each}
        <SettingsRow icon="puzzle" hue="purple" title="Load the extension by hand" detail="While it isn't in the store yet." disclose bind:expanded={handOpen}>
          {#snippet drawer()}
            <ol class="sx-list">
              <li>Unzip <code>keylet-extension</code> (it comes with the Keylet installer) to a folder you'll keep.</li>
              <li>Choose “Load by hand…” on the browser's row to open its extensions page, and turn on Developer mode.</li>
              <li>Choose “Load unpacked” and pick that folder, then pin Keylet to the toolbar.</li>
              <li>Unlock Keylet, click the Keylet button in the browser, then Connect, and check the 6-digit code matches.</li>
            </ol>
          {/snippet}
        </SettingsRow>
      </SettingsCard>

      <AgentsSettings onerror={(m) => (error = m)} />

      <SettingsCard title="Devices">
        <SettingsRow icon="devices" hue="green" title="Your devices" detail="{deviceCount > 0 ? `${deviceCount} ${deviceCount === 1 ? 'device' : 'devices'}. ` : ''}Add one, or remove a lost one.">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={ondevices}>Manage</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="lock-all" hue="orange" title="Lock all devices" detail="Locks Keylet on every device that syncs with this vault.">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={() => onaction("lock-all")}>Lock all…</button>{/snippet}
        </SettingsRow>
      </SettingsCard>

      <SettingsCard title="Appearance">
        <SettingsRow icon="image" hue="purple" title="Website icons" detail="Each site's own icon, kept encrypted on this PC. Never from a favicon service.">
          {#snippet drawer()}
            <div class="sx-previews" role="radiogroup" aria-label="Website icons">
              {#each [{ icons: false, name: "Letters" }, { icons: true, name: "Site icons" }] as p (p.name)}
                {@const on = s?.siteIcons === p.icons}
                <button type="button" role="radio" aria-checked={on} class="sx-prev" class:on id={p.icons ? "s-icons-on" : "s-icons-off"}
                  onclick={async () => { if (!on) { await patch({ siteIcons: p.icons }); resetIcons(); } }}>
                  <span class="sx-samples" aria-hidden="true">
                    {#each [{ n: "Bank", hue: "blue", ic: "landmark" }, { n: "Shop", hue: "orange", ic: "bag" }] as r (r.n)}
                      <span class="sx-sample">
                        {#if p.icons}
                          <span class="mono site" style="--s:24px; --hue: var(--keylet-mono-{r.hue})"><Icon name={r.ic} size={13} /></span>
                        {:else}
                          <span class="mono" style="--s:24px; --hue: var(--keylet-mono-{r.hue})">{r.n[0]}</span>
                        {/if}
                        <span class="sx-s-text"><span class="sx-s-name">{r.n}</span><span class="sx-s-sub">person@mail.com</span></span>
                      </span>
                    {/each}
                  </span>
                  <span class="sx-prev-name">{#if on}<Icon name="check" size={12} />{/if}{p.name}</span>
                </button>
              {/each}
            </div>
          {/snippet}
        </SettingsRow>
        <SettingsRow icon="sun" hue="indigo" title="Theme" wide>
          {#snippet trailing()}
            <Segmented label="Theme" options={[{ value: "system", label: "System" }, { value: "light", label: "Light" }, { value: "dark", label: "Dark" }]}
              value={s?.theme ?? "system"} onchoose={(v) => patch({ theme: v as Settings["theme"] })} />
          {/snippet}
        </SettingsRow>
      </SettingsCard>

      <SettingsCard title="Advanced">
        <SettingsRow icon="refresh" hue="blue" title="Keylet Sync" detail={syncDetail}>
          {#snippet trailing()}<button type="button" class="secondary small" onclick={ondevices}>Open</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="download" hue="green" title="Import" detail="From another password manager.">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={() => onaction("import")}>Import…</button>{/snippet}
        </SettingsRow>
        <SettingsRow icon="upload" hue="orange" title="Export" detail="A copy of your vault. Asks for your master password.">
          {#snippet trailing()}<button type="button" class="secondary small" onclick={() => onaction("export")}>Export…</button>{/snippet}
        </SettingsRow>
      </SettingsCard>
    {/if}
  </div>
  <!-- Notices and errors float over the foot of the sheet: they appear without moving the page. -->
  <div class="status-slot" aria-live="polite">
    {#if error}<p class="notice" role="alert">{error}</p>{:else if note}<p class="muted toast" role="status">{note}</p>{/if}
  </div>
</section>

{#if enabling}
  <Reauth title="Turn on {enabling.label}" body="Enter your master password to turn this on." action="Turn on" onclose={() => (enabling = null)} run={enable} />
{/if}
{#if deletingHistory}
  <Reauth title={deleteAllTitle} body={DELETE_ALL_BODY} action="Delete history" onclose={() => (deletingHistory = false)} run={deleteHistory} />
{/if}
{#if removing}
  <Reauth title="Remove {removing.name}" body="That browser will have to connect again. Enter your master password to confirm." action="Remove" onclose={() => (removing = null)} run={removeDevice} />
{/if}
