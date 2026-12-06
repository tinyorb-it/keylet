<script lang="ts">
  import { onMount } from "svelte";
  import { ApiError, copyField, copySecret, favoriteMany, getItem, revealField, sshPrivateCopy, totpCodes, updateItem, type CollectionInfo, type Field, type ItemDetail, type TotpCode } from "./api.ts";
  import { friendly, groupCode } from "./store.ts";
  import { COPY_FLASH_MS } from "./motion.ts";
  import { cardLine, expired, expiryText, groupNumber, kindInfo, maskedNumber } from "./kinds.ts";
  import CodeButton from "./CodeButton.svelte";
  import CollectionChips from "./CollectionChips.svelte";
  import HistoryCard from "./HistoryCard.svelte";
  import Icon from "./Icon.svelte";
  import ItemTile from "./ItemTile.svelte";
  import Morph from "./Morph.svelte";
  import Reauth from "./Reauth.svelte";
  import Ring from "./Ring.svelte";

  let { id, trashed, rev, ongone, collections = [], onnewcollection = () => {}, onchanged = () => {}, onitem = () => {} }: {
    id: string; trashed: boolean; rev: number; ongone: () => void;
    /** Every collection, for the chips. */
    collections?: CollectionInfo[];
    /** "New Collection" chip: make a collection and put this item in it. */
    onnewcollection?: (itemIds: string[]) => void;
    /** The login changed here (favorite): reload the list. */
    onchanged?: () => void;
    /** The login now shown (null while loading or gone), for the window's toolbar. */
    onitem?: (d: ItemDetail | null) => void;
  } = $props();

  export async function toggleFavorite() {
    if (!item || trashed) return;
    error = "";
    try {
      if (item.kind === "login") item = await updateItem(item.id, { title: item.title, favorite: !item.favorite });
      else {
        await favoriteMany([item.id], !item.favorite);
        item = await getItem(item.id);
      }
      onitem(item);
      onchanged();
    } catch (e) {
      error = friendly(e);
    }
  }

  let item = $state<ItemDetail | null>(null);
  let shown = $state<string | null>(null);
  let code = $state<TotpCode | null>(null);
  let copied = $state<Field | null>(null);
  let error = $state("");
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  let revealTimer: ReturnType<typeof setTimeout> | undefined;

  export function current(): ItemDetail | null {
    return item;
  }
  export async function copy(field: Field) {
    // The login shortcuts (username, password, code) mean nothing on the other kinds.
    if (item && item.kind !== "login" && (field === "username" || field === "password" || field === "totp")) return;
    error = "";
    try {
      await copyField(id, field);
      copied = field;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copied = null), COPY_FLASH_MS);
    } catch (e) {
      error = friendly(e);
    }
  }

  async function load() {
    shown = null;
    code = null;
    error = "";
    hideAll();
    clearTimeout(revealTimer);
    onitem(null);
    try {
      item = await getItem(id);
      onitem(item);
    } catch (e) {
      item = null;
      error = friendly(e);
      ongone();
    }
  }
  async function reveal() {
    if (shown !== null) {
      shown = null;
      return;
    }
    try {
      shown = await revealField(id, "password");
      clearTimeout(revealTimer);
      revealTimer = setTimeout(() => (shown = null), 15000);
    } catch (e) {
      error = friendly(e);
    }
  }
  async function tick() {
    if (!item?.hasTotp || trashed) return void (code = null);
    try {
      code = (await totpCodes([id]))[0] ?? null;
    } catch {
      code = null;
    }
  }

  $effect(() => {
    void id;
    void rev;
    void load().then(tick);
  });
  onMount(() => {
    const t = setInterval(() => void tick(), 1000);
    return () => {
      clearInterval(t);
      clearTimeout(copiedTimer);
      clearTimeout(revealTimer);
      shown = null;
      hideAll();
    };
  });

  const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  /** Always the same length, so the mask never tells how long the password is. */
  const MASK = "••••••••••••";
  const host = $derived.by(() => {
    const u = item?.urls[0];
    if (!u) return "";
    try {
      return new URL(u.includes("://") ? u : `https://${u}`).hostname.replace(/^www\./, "");
    } catch {
      return u;
    }
  });
  /** Digits and symbols drawn differently (weight, underline), as in the generator. */
  function segs(t: string): { t: string; k: "d" | "s" | "c" }[] {
    const r: { t: string; k: "d" | "s" | "c" }[] = [];
    for (const ch of t) {
      const k = /\d/.test(ch) ? "d" : /\p{L}/u.test(ch) ? "c" : "s";
      const last = r[r.length - 1];
      if (last && last.k === k) last.t += ch;
      else r.push({ t: ch, k });
    }
    return r;
  }
  // ---- the secrets of cards and identities: hidden until asked, hidden again after 15 seconds
  let revealed = $state<Partial<Record<Field, string>>>({});
  const hideTimers = new Map<Field, ReturnType<typeof setTimeout>>();
  function hide(f: Field) {
    clearTimeout(hideTimers.get(f));
    hideTimers.delete(f);
    const { [f]: _gone, ...rest } = revealed;
    revealed = rest;
  }
  function hideAll() {
    for (const t of hideTimers.values()) clearTimeout(t);
    hideTimers.clear();
    revealed = {};
  }
  async function revealSecret(f: Field) {
    if (revealed[f] !== undefined) return hide(f);
    try {
      const v = await revealField(id, f);
      revealed = { ...revealed, [f]: v };
      hideTimers.set(f, setTimeout(() => hide(f), 15000));
    } catch (e) {
      error = friendly(e);
    }
  }
  /** A value of a card, an identity or an SSH key that isn't a secret: copied through the protected clipboard. */
  let copiedKey = $state<string | null>(null);
  async function copyPlain(key: string, value: string) {
    try {
      await copySecret(value);
      copiedKey = key;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copiedKey = null), COPY_FLASH_MS);
    } catch (e) {
      error = friendly(e);
    }
  }
  const fullName = $derived(item?.identity ? [item.identity.nameTitle, item.identity.firstName, item.identity.middleName, item.identity.lastName].filter(Boolean).join(" ") : "");
  const address = $derived.by(() => {
    const a = item?.identity;
    if (!a) return "";
    const cityLine = [a.city, a.region, a.postalCode].filter(Boolean).join(" ");
    return [a.address1, a.address2, a.address3, cityLine, a.country].filter(Boolean).join("\n");
  });
  const subline = $derived.by(() => {
    if (!item) return "";
    if (item.kind === "login") return host;
    if (item.kind === "note") return kindInfo(item.kind).label;
    if (item.card) return cardLine(item.card.brandShown, item.card.lastFour) || kindInfo(item.kind).label;
    if (item.ssh) return item.ssh.keyType || kindInfo(item.kind).label;
    return item.subtitle || kindInfo(item.kind).label;
  });
  const cardExpired = $derived(!!item?.card && expired(item.card.expiryMonth, item.card.expiryYear));

  // ---- SSH "Copy private key": Windows Hello first; the master password when Hello isn't available.
  let sshAsk = $state(false);
  let sshCopied = $state(false);
  function flashSsh() {
    sshCopied = true;
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => (sshCopied = false), COPY_FLASH_MS);
  }
  async function copyPrivate() {
    error = "";
    try {
      await sshPrivateCopy(id);
      flashSsh();
    } catch (e) {
      if (e instanceof ApiError && e.code === "password_required") sshAsk = true;
      else if (e instanceof ApiError && e.code === "cancelled") return;
      else error = friendly(e);
    }
  }
  /** The master password dialog: a wrong password shows inside it and keeps it open. */
  async function copyPrivateWith(password: string): Promise<void> {
    await sshPrivateCopy(id, password);
    flashSsh();
  }

  let copiedUrl = $state<number | null>(null);
  async function copyUrl(u: string, i: number) {
    try {
      await copySecret(u);
      copiedUrl = i;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copiedUrl = null), COPY_FLASH_MS);
    } catch (e) {
      error = friendly(e);
    }
  }
</script>

{#snippet secretRow(label: string, f: Field, mask: string, group: (s: string) => string = (s) => s)}
  <div class="field f-row">
    <div class="f-main"><dt>{label}</dt><dd class="pw sel-text" aria-label={revealed[f] === undefined ? "Hidden" : undefined}>{revealed[f] === undefined ? mask : group(revealed[f] ?? "")}</dd></div>
    <button class="icon-btn" aria-label={revealed[f] === undefined ? `Show ${label.toLowerCase()}` : `Hide ${label.toLowerCase()}`} title={revealed[f] === undefined ? `Show ${label.toLowerCase()}` : `Hide ${label.toLowerCase()}`} aria-pressed={revealed[f] !== undefined} onclick={() => revealSecret(f)}><Morph a="eye" b="eye-off" on={revealed[f] !== undefined} /></button>
    <button class="icon-btn" class:done={copied === f} aria-label="Copy {label.toLowerCase()}" title="Copy {label.toLowerCase()}" onclick={() => copy(f)}><Morph a="copy" b="check" on={copied === f} /></button>
  </div>
{/snippet}
{#snippet plainRow(key: string, label: string, value: string, multiline = false)}
  {#if value}
    <div class="field f-row">
      <div class="f-main"><dt>{label}</dt><dd class="sel-text" class:notes={multiline}>{value}</dd></div>
      <button class="icon-btn" class:done={copiedKey === key} aria-label="Copy {label.toLowerCase()}" title="Copy {label.toLowerCase()}" onclick={() => copyPlain(key, value)}><Morph a="copy" b="check" on={copiedKey === key} /></button>
    </div>
  {/if}
{/snippet}

<section class="detail" aria-label="{item ? kindInfo(item.kind).label : 'Item'} details">
  {#if item}
    <header class="d-head">
      <ItemTile kind={item.kind} title={item.title} host={item.host} size={56} />
      <div class="item-title">
        <h2 class="d-title">{item.title}</h2>
        {#if subline}<p class="muted trunc">{subline}</p>{/if}
      </div>
    </header>
    <dl class="fields d-fields">
      {#if item.kind === "note"}
        {#if item.notes}
          <div class="field f-row">
            <div class="f-main"><dt>Text</dt><dd class="notes sel-text">{item.notes}</dd></div>
            <button class="icon-btn" class:done={copied === "body"} aria-label="Copy text" title="Copy text" onclick={() => copy("body")}><Morph a="copy" b="check" on={copied === "body"} /></button>
          </div>
        {/if}
      {:else if item.card}
        {@render plainRow("holder", "Cardholder", item.card.holder)}
        {#if item.card.hasNumber}{@render secretRow("Number", "cardnumber", maskedNumber(item.card.lastFour), groupNumber)}{/if}
        {#if item.card.expiryMonth || item.card.expiryYear}
          <div class="field f-row">
            <div class="f-main"><dt>Expires</dt><dd class="sel-text">{expiryText(item.card.expiryMonth, item.card.expiryYear)}{#if cardExpired} <span class="chip warn expired">Expired</span>{/if}</dd></div>
          </div>
        {/if}
        {#if item.card.hasCode}{@render secretRow("Security code", "cardcode", "•••")}{/if}
        {#if item.notes}
          <div class="field f-row">
            <div class="f-main"><dt>Notes</dt><dd class="notes sel-text">{item.notes}</dd></div>
            <button class="icon-btn" class:done={copied === "notes"} aria-label="Copy notes" title="Copy notes" onclick={() => copy("notes")}><Morph a="copy" b="check" on={copied === "notes"} /></button>
          </div>
        {/if}
      {:else if item.identity}
        {@render plainRow("name", "Name", fullName)}
        {@render plainRow("company", "Company", item.identity.company)}
        {@render plainRow("email", "Email", item.identity.email)}
        {@render plainRow("phone", "Phone", item.identity.phone)}
        {@render plainRow("username", "Username", item.identity.username)}
        {@render plainRow("address", "Address", address, true)}
        {#if item.identity.hasNationalId}{@render secretRow("National ID", "nationalid", "••••••••••", (s) => s)}{/if}
        {#if item.identity.hasPassport}{@render secretRow("Passport", "passport", "••••••••••", (s) => s)}{/if}
        {#if item.identity.hasLicense}{@render secretRow("Licence", "license", "••••••••••", (s) => s)}{/if}
        {#if item.notes}
          <div class="field f-row">
            <div class="f-main"><dt>Notes</dt><dd class="notes sel-text">{item.notes}</dd></div>
            <button class="icon-btn" class:done={copied === "notes"} aria-label="Copy notes" title="Copy notes" onclick={() => copy("notes")}><Morph a="copy" b="check" on={copied === "notes"} /></button>
          </div>
        {/if}
      {:else if item.ssh}
        {@render plainRow("pub", "Public key", item.ssh.publicKey, true)}
        {@render plainRow("fp", "Fingerprint", item.ssh.fingerprint)}
        {@render plainRow("cmt", "Comment", item.ssh.comment)}
        <div class="field f-row">
          <div class="f-main">
            <dt>Private key</dt>
            <dd class="muted ssh-note">Hidden. Copying it needs Windows Hello, or your master password if Hello isn't set up.</dd>
          </div>
          <button class="secondary small ssh-copy" class:done={sshCopied} disabled={trashed} onclick={copyPrivate}><Icon name={sshCopied ? "check" : "copy"} size={15} />{sshCopied ? "Copied" : "Copy private key"}</button>
        </div>
        {#if item.notes}
          <div class="field f-row">
            <div class="f-main"><dt>Notes</dt><dd class="notes sel-text">{item.notes}</dd></div>
            <button class="icon-btn" class:done={copied === "notes"} aria-label="Copy notes" title="Copy notes" onclick={() => copy("notes")}><Morph a="copy" b="check" on={copied === "notes"} /></button>
          </div>
        {/if}
      {:else}
      {#if item.username}
        <div class="field f-row">
          <div class="f-main"><dt>Username</dt><dd class="sel-text">{item.username}</dd></div>
          <button class="icon-btn" class:done={copied === "username"} aria-label="Copy username" title="Copy username (Ctrl+Alt+C)" onclick={() => copy("username")}><Morph a="copy" b="check" on={copied === "username"} /></button>
        </div>
      {/if}
      {#if item.hasPassword}
        <div class="field f-row">
          <div class="f-main">
            <dt>Password</dt>
            <dd class="pw" aria-label={shown === null ? "Hidden" : undefined}>{#if shown === null}{MASK}{:else}{#each segs(shown) as g}<span class={g.k}>{g.t}</span>{/each}{/if}</dd>
          </div>
          <button class="icon-btn" aria-label={shown === null ? "Show password" : "Hide password"} title={shown === null ? "Show password" : "Hide password"} aria-pressed={shown !== null} onclick={reveal}><Morph a="eye" b="eye-off" on={shown !== null} /></button>
          <button class="icon-btn" class:done={copied === "password"} aria-label="Copy password" title="Copy password (Ctrl+Shift+C)" onclick={() => copy("password")}><Morph a="copy" b="check" on={copied === "password"} /></button>
        </div>
      {/if}
      {#if item.hasTotp && !trashed}
        <!-- No copy icon: pressing the code copies it and the digits turn into "Copied" (round 8, #22). -->
        <div class="field f-row">
          <div class="f-main"><dt>One-time code</dt><dd><CodeButton class="d-code" code={code ? groupCode(code.code) : "••• •••"} low={!!code && code.remaining <= 5} copied={copied === "totp"} onclick={() => copy("totp")} /></dd></div>
          <span class="ring-slot">{#if code}<Ring remaining={code.remaining} period={code.period} size={26} />{/if}</span>
        </div>
      {/if}
      {#if item.hasPasskey}
        <div class="field f-row">
          <div class="f-main"><dt>Passkey</dt><dd>{host || "Saved"}{item.username ? ` · ${item.username}` : ""}</dd></div>
          <span class="f-ic" aria-hidden="true"><Icon name="key" size={17} /></span>
        </div>
      {/if}
      {#each item.urls as u, i (u + i)}
        <div class="field f-row">
          <div class="f-main"><dt>Website</dt><dd class="sel-text trunc">{u}</dd></div>
          <button class="icon-btn" class:done={copiedUrl === i} aria-label="Copy website" title="Copy website" onclick={() => copyUrl(u, i)}><Morph a="copy" b="check" on={copiedUrl === i} /></button>
        </div>
      {/each}
      {#if item.notes}
        <div class="field f-row">
          <div class="f-main"><dt>Notes</dt><dd class="notes sel-text">{item.notes}</dd></div>
          <button class="icon-btn" class:done={copied === "notes"} aria-label="Copy notes" title="Copy notes" onclick={() => copy("notes")}><Morph a="copy" b="check" on={copied === "notes"} /></button>
        </div>
      {/if}
      {/if}
    </dl>
    {#if !trashed}
      <CollectionChips {item} {collections} onchanged={() => { void getItem(id).then((d) => { item = d; onitem(d); }).catch(() => {}); onchanged(); }} onnew={() => onnewcollection([id])} onerror={(m) => (error = m)} />
    {/if}
    <!-- Round 8 #35: earlier values. Closed by default, hidden when there are none. -->
    {#if item.kind === "login"}
      <HistoryCard {id} {trashed} stamp={item.updatedAt} onrestored={(d) => { item = d; onitem(d); onchanged(); }} />
    {/if}
    <span class="sr-only" role="status" aria-live="polite">{(copied && copied !== "totp") || copiedUrl !== null || copiedKey !== null || sshCopied ? "Copied" : ""}</span>
    {#if error}<p class="notice d-notice" role="alert">{error}</p>{/if}
    {#if trashed}<p class="muted d-foot">In the Trash · updated {when(item.updatedAt)}</p>{/if}
  {:else if error}
    <p class="notice" role="alert">{error}</p>
  {:else}
    <!-- Same shape as the header, so the page does not jump when the login arrives. -->
    <header class="d-head" aria-busy="true" aria-label="Loading">
      <span class="mono skel" style="--s:56px"></span>
      <div class="item-title"><div class="d-title skel-text">&nbsp;</div></div>
    </header>
  {/if}
</section>

{#if sshAsk}
  <Reauth title="Copy private key" body="Windows Hello isn't available, so confirm it's you: enter your master password. The key is copied without showing it, and the clipboard is cleared after a short time."
    action="Copy private key" onclose={() => (sshAsk = false)} run={copyPrivateWith} />
{/if}
