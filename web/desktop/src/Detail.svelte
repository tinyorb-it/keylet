<script lang="ts">
  import { onMount } from "svelte";
  import { copyField, copySecret, getItem, revealField, totpCodes, updateItem, type Field, type ItemDetail, type TotpCode } from "./api.ts";
  import { friendly, groupCode } from "./store.ts";
  import { COPY_FLASH_MS } from "./motion.ts";
  import CodeButton from "./CodeButton.svelte";
  import HistoryCard from "./HistoryCard.svelte";
  import Icon from "./Icon.svelte";
  import Morph from "./Morph.svelte";
  import Mono from "./Mono.svelte";
  import Ring from "./Ring.svelte";

  let { id, trashed, rev, ongone, onchanged = () => {}, onitem = () => {} }: {
    id: string; trashed: boolean; rev: number; ongone: () => void;
    /** The login changed here (favorite): reload the list. */
    onchanged?: () => void;
    /** The login now shown (null while loading or gone), for the window's toolbar. */
    onitem?: (d: ItemDetail | null) => void;
  } = $props();

  export async function toggleFavorite() {
    if (!item || trashed) return;
    error = "";
    try {
      item = await updateItem(item.id, { title: item.title, favorite: !item.favorite });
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

<section class="detail" aria-label="Login details">
  {#if item}
    <header class="d-head">
      <Mono title={item.title} host={item.host} size={56} />
      <div class="item-title">
        <h2 class="d-title">{item.title}</h2>
        {#if host}<p class="muted trunc">{host}</p>{/if}
      </div>
    </header>
    <dl class="fields d-fields">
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
    </dl>
    <!-- Round 8 #35: earlier values. Closed by default, hidden when there are none. -->
    <HistoryCard {id} {trashed} stamp={item.updatedAt} onrestored={(d) => { item = d; onitem(d); onchanged(); }} />
    <span class="sr-only" role="status" aria-live="polite">{(copied && copied !== "totp") || copiedUrl !== null ? "Copied" : ""}</span>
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
