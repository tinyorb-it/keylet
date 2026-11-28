<script lang="ts">
  import { onMount } from "svelte";
  import { addItem, estimateStrength, generatePassword, revealField, updateItem, type ItemDetail, type ItemDraft, type Strength } from "./api.ts";
  import { friendly } from "./store.ts";
  import Icon from "./Icon.svelte";

  let { item, onsaved, oncancel, ongenerator }: {
    item: ItemDetail | null; onsaved: (d: ItemDetail) => void; oncancel: () => void; ongenerator: () => void;
  } = $props();

  // Captured once: the editor is remounted for every new target.
  // svelte-ignore state_referenced_locally
  const start = item;
  let title = $state(start?.title ?? "");
  let username = $state(start?.username ?? "");
  let urls = $state((start?.urls ?? []).join("\n"));
  let notes = $state(start?.notes ?? "");
  let password = $state("");
  let pwTouched = $state(false);
  let pwShown = $state(false);
  let totp = $state("");
  let totpClear = $state(false);
  let strength = $state<Strength | null>(null);
  let busy = $state(false);
  let error = $state("");
  let titleEl = $state<HTMLInputElement>();
  let seq = 0;

  const keepsPassword = $derived(!!start?.hasPassword && !pwTouched);
  const canSave = $derived(title.trim().length > 0 && !busy);

  $effect(() => {
    const p = password;
    const mine = ++seq;
    if (!p) return void (strength = null);
    void estimateStrength(p).then((s) => { if (mine === seq) strength = s; }).catch(() => {});
  });
  onMount(() => titleEl?.focus());

  function touch(v: string) {
    password = v;
    pwTouched = true;
  }
  async function generate() {
    try {
      touch(await generatePassword({ length: 20 }));
      pwShown = true;
    } catch (e) {
      error = friendly(e);
    }
  }
  async function showCurrent() {
    if (!start) return;
    try {
      password = await revealField(start.id, "password");
      pwTouched = false;
      pwShown = true;
    } catch (e) {
      error = friendly(e);
    }
  }
  async function save(e: Event) {
    e.preventDefault();
    if (!canSave) return;
    busy = true;
    error = "";
    const draft: ItemDraft = {
      title: title.trim(),
      username: username.trim(),
      urls: urls.split("\n").map((s) => s.trim()).filter(Boolean),
      notes,
    };
    if (pwTouched) draft.password = password;
    if (totpClear) draft.totpSecret = "";
    else if (totp.trim()) draft.totpSecret = totp.trim();
    try {
      const saved = start ? await updateItem(start.id, draft) : await addItem(draft);
      password = "";
      totp = "";
      onsaved(saved);
    } catch (err) {
      error = friendly(err);
      busy = false;
    }
  }
  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape" && !document.querySelector("[role=dialog]")) {
      oncancel();
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<form class="detail editor" aria-label={start ? "Edit login" : "New login"} onsubmit={save}>
  <header class="d-head">
    <h2 class="dlg-title grow">{start ? "Edit login" : "New login"}</h2>
    <button class="secondary" type="button" onclick={oncancel}>Cancel</button>
    <button class="primary" type="submit" disabled={!canSave}>Save</button>
  </header>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  <div class="e-grid">
    <label for="e-title">Title</label>
    <input id="e-title" class="field-in" type="text" bind:this={titleEl} bind:value={title} autocomplete="off" />

    <label for="e-user">Username</label>
    <input id="e-user" class="field-in" type="text" bind:value={username} autocomplete="off" autocapitalize="off" spellcheck="false" />

    <label for="e-pw">Password</label>
    <div class="e-pw">
      <div class="e-pw-row">
        <input id="e-pw" class="field-in" type={pwShown ? "text" : "password"} value={password} oninput={(e) => touch(e.currentTarget.value)}
          placeholder={keepsPassword ? "Unchanged" : ""} autocomplete="off" spellcheck="false" />
        <button class="icon-btn" type="button" aria-label={pwShown ? "Hide password" : "Show password"} aria-pressed={pwShown} onclick={() => (pwShown = !pwShown)}><Icon name="eye" /></button>
        <button class="secondary" type="button" onclick={generate}><Icon name="refresh" />Generate</button>
        <button class="ghost" type="button" onclick={ongenerator}>Options…</button>
      </div>
      <div class="e-pw-meta">
        {#if strength}<div class="meter" role="img" aria-label="Strength: {strength.label}"><span style="width:{(strength.score + 1) * 20}%"></span></div><span class="muted">{strength.label}</span>{/if}
        {#if keepsPassword && !password}<button class="link" type="button" onclick={showCurrent}>Show current password</button>{/if}
      </div>
    </div>

    <label for="e-urls">Websites</label>
    <textarea id="e-urls" class="field-in area" rows="2" bind:value={urls} placeholder="One address per line" spellcheck="false"></textarea>

    <label for="e-totp">One-time code</label>
    <div class="e-pw">
      <input id="e-totp" class="field-in" type="text" bind:value={totp} disabled={totpClear} autocomplete="off" spellcheck="false"
        placeholder={start?.hasTotp ? (totpClear ? "Code will be removed" : "Unchanged. Paste a new setup key to replace it.") : "Paste the setup key or otpauth link"} />
      {#if start?.hasTotp}
        <label class="check e-clear"><input type="checkbox" bind:checked={totpClear} />Remove the one-time code</label>
      {/if}
    </div>

    <label for="e-notes">Notes</label>
    <textarea id="e-notes" class="field-in area" rows="4" bind:value={notes}></textarea>
  </div>
  {#if start?.hasPasskey}<p class="muted pad">This login has a passkey. Passkeys are read-only here.</p>{/if}
</form>
