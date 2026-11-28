<script lang="ts">
  import { onMount } from "svelte";
  import { copyField, getItem, revealField, totpCodes, updateItem, type Field, type ItemDetail, type TotpCode } from "./api.ts";
  import { friendly, groupCode } from "./store.ts";
  import Icon from "./Icon.svelte";
  import Mono from "./Mono.svelte";
  import Ring from "./Ring.svelte";

  let { id, trashed, rev, onedit, ontrash, onrestore, ondelete, ongone, onchanged = () => {} }: {
    id: string; trashed: boolean; rev: number;
    onedit: (d: ItemDetail) => void; ontrash: () => void; onrestore: () => void; ondelete: () => void; ongone: () => void;
    onchanged?: () => void;
  } = $props();

  export async function toggleFavorite() {
    if (!item || trashed) return;
    error = "";
    try {
      item = await updateItem(item.id, { title: item.title, favorite: !item.favorite });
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
      copiedTimer = setTimeout(() => (copied = null), 1600);
    } catch (e) {
      error = friendly(e);
    }
  }

  async function load() {
    shown = null;
    code = null;
    error = "";
    clearTimeout(revealTimer);
    try {
      item = await getItem(id);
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

  const when = (ms: number) => new Date(ms).toLocaleString();
</script>

<section class="detail" aria-label="Login details">
  {#if item}
    <header class="d-head">
      <Mono title={item.title} size={52} />
      <div class="item-title">
        <h2 class="trunc">{item.title}</h2>
        <p class="muted trunc">{item.subtitle}</p>
      </div>
      <div class="d-actions">
        {#if trashed}
          <button class="secondary" onclick={onrestore}>Restore</button>
          <button class="secondary danger" onclick={ondelete}>Delete forever…</button>
        {:else}
          <button class="icon-btn fav" class:on={item.favorite} aria-pressed={item.favorite} aria-label={item.favorite ? "Remove from favorites" : "Add to favorites"} title={item.favorite ? "Favorite (Ctrl+D)" : "Add to favorites (Ctrl+D)"} onclick={toggleFavorite}><Icon name={item.favorite ? "star-fill" : "star"} /></button>
          <button class="secondary" onclick={() => item && onedit(item)}>Edit</button>
          <button class="icon-btn" aria-label="Move to Trash" title="Move to Trash" onclick={ontrash}>
            <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h12M8 6V4h4v2M6 6l.7 10h6.6L14 6" /></svg>
          </button>
        {/if}
      </div>
    </header>
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
    <dl class="fields d-fields">
      {#if item.username}
        <div class="field f-row">
          <div class="f-main"><dt>Username</dt><dd class="trunc">{item.username}</dd></div>
          <button class="icon-btn" class:done={copied === "username"} aria-label="Copy username" onclick={() => copy("username")}><Icon name={copied === "username" ? "check" : "copy"} /></button>
        </div>
      {/if}
      {#if item.hasPassword}
        <div class="field f-row">
          <div class="f-main"><dt>Password</dt><dd class="trunc pw">{shown ?? "••••••••••"}</dd></div>
          <button class="icon-btn" aria-label={shown === null ? "Show password" : "Hide password"} aria-pressed={shown !== null} onclick={reveal}><Icon name="eye" /></button>
          <button class="icon-btn" class:done={copied === "password"} aria-label="Copy password" onclick={() => copy("password")}><Icon name={copied === "password" ? "check" : "copy"} /></button>
        </div>
      {/if}
      {#if item.hasTotp && !trashed}
        <div class="field f-row">
          <div class="f-main"><dt>One-time code</dt><dd class="code">{code ? groupCode(code.code) : "••• •••"}</dd></div>
          {#if code}<Ring remaining={code.remaining} period={code.period} />{/if}
          <button class="icon-btn" class:done={copied === "totp"} aria-label="Copy code" onclick={() => copy("totp")}><Icon name={copied === "totp" ? "check" : "copy"} /></button>
        </div>
      {/if}
      {#each item.urls as u (u)}
        <div class="field"><dt>Website</dt><dd class="trunc">{u}</dd></div>
      {/each}
      {#if item.hasPasskey}
        <div class="field"><dt>Passkey</dt><dd>Saved. Passkeys are managed in your browser.</dd></div>
      {/if}
      {#if item.notes}
        <div class="field"><dt>Notes</dt><dd class="notes">{item.notes}</dd></div>
      {/if}
    </dl>
    <p class="muted d-foot">Updated {when(item.updatedAt)}</p>
  {:else if error}
    <p class="notice" role="alert">{error}</p>
  {:else}
    <p class="muted pad" aria-busy="true">Loading…</p>
  {/if}
</section>
