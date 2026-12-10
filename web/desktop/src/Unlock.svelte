<script lang="ts">
  import { onMount } from "svelte";
  import { recover, unlock, unlockQuick, type QuickMethodId } from "./api.ts";
  import { friendly, refreshStatus, status } from "./store.ts";
  import Icon from "./Icon.svelte";
  import { remoteLockText } from "./devices.ts";

  const QUICK: Record<QuickMethodId, string> = {
    hello: "Unlock with Windows Hello",
    session: "Unlock with my sign-in",
    keyring: "Unlock with my login keyring",
    polkit: "Unlock with my system password",
  };

  let pw = $state("");
  let rk = $state("");
  let pw2 = $state("");
  let mode = $state<"unlock" | "recover">("unlock");
  let busy = $state(false);
  let error = $state("");
  let input = $state<HTMLInputElement>();

  const quick = $derived($status?.quick ?? []);
  // "Locked from Office Mac at 2:02 PM.": another device used Lock all (ADR 0008 section 2).
  const remote = $derived(remoteLockText($status?.remoteLock));

  async function submit() {
    if (!pw || busy) return;
    busy = true;
    error = "";
    try {
      await unlock(pw);
      pw = ""; // the password never stays in the page
      await refreshStatus();
    } catch (e) {
      error = friendly(e);
      input?.select();
    } finally {
      busy = false;
    }
  }
  async function viaQuick(m: QuickMethodId) {
    busy = true;
    error = "";
    try {
      await unlockQuick(m);
      await refreshStatus();
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code !== "cancelled") error = code === "wrong_password" ? "Quick unlock expired. Use your password." : friendly(e);
    } finally {
      busy = false;
    }
  }
  async function doRecover() {
    if (!rk.trim() || pw.length < 8 || pw !== pw2 || busy) return;
    busy = true;
    error = "";
    try {
      await recover(rk.trim(), pw);
      rk = "";
      pw = "";
      pw2 = "";
      await refreshStatus();
    } catch (e) {
      error = friendly(e);
    } finally {
      busy = false;
    }
  }
  onMount(() => input?.focus());
  $effect(() => {
    if (mode === "unlock") input?.focus();
  });
</script>

{#if mode === "unlock"}
  <section class="center">
    <div class="hero-icon"><Icon name="lock" /></div>
    <h1>Keylet is locked</h1>
    {#if remote}<p class="muted restart-note" role="status">{remote}</p>{/if}
    {#if $status?.quickNeedsPassword}
      <!-- "Password after restart" (ADR 0005 section 8): quick unlock is on but waits for the password once. -->
      <p class="muted restart-note">The PC restarted. Type your master password once, then quick unlock works again.</p>
    {/if}
    <form class="form" onsubmit={(e) => (e.preventDefault(), submit())}>
      <label for="mp">Master password</label>
      <input id="mp" class="field-in" type="password" bind:this={input} bind:value={pw} autocomplete="current-password" aria-invalid={!!error} />
      <!-- A slot for the error, always there: it appears without pushing the buttons down. -->
      <div class="err-slot">{#if error}<p class="notice" role="alert">{error}</p>{/if}</div>
      <button class="primary" type="submit" disabled={busy || !pw}>{busy ? "Unlocking…" : "Unlock"}</button>
      {#each quick as m (m)}
        <button class="secondary" type="button" disabled={busy} onclick={() => viaQuick(m)}><Icon name="shield" />{QUICK[m]}</button>
      {/each}
    </form>
    <button class="link sub-link" onclick={() => ((mode = "recover"), (error = ""), (pw = ""))}>Forgot password?</button>
  </section>
{:else}
  <section class="center">
    <h1>Use your Recovery Key</h1>
    <p class="muted">Enter the key from your Recovery Kit and choose a new master password.</p>
    <form class="form" onsubmit={(e) => (e.preventDefault(), doRecover())}>
      <label for="rk">Recovery Key</label>
      <input id="rk" class="field-in" type="text" bind:value={rk} autocomplete="off" spellcheck="false" />
      <label for="np">New master password</label>
      <input id="np" class="field-in" type="password" bind:value={pw} autocomplete="new-password" />
      <label for="np2">Type it again</label>
      <input id="np2" class="field-in" type="password" bind:value={pw2} autocomplete="new-password" />
      {#if pw2 && pw !== pw2}<p class="notice" role="alert">The two passwords don't match.</p>{/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <button class="primary" type="submit" disabled={busy || !rk.trim() || pw.length < 8 || pw !== pw2}>{busy ? "Working…" : "Recover my vault"}</button>
      <button class="ghost" type="button" onclick={() => ((mode = "unlock"), (error = ""), (pw = ""), (pw2 = ""))}>Back</button>
    </form>
  </section>
{/if}
