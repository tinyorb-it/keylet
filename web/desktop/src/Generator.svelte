<script lang="ts">
  import { onMount } from "svelte";
  import { copySecret, estimateStrength, generatePassphrase, generatePassword, type Strength } from "./api.ts";
  import { friendly } from "./store.ts";
  import Icon from "./Icon.svelte";

  let { onclose }: { onclose: () => void } = $props();

  let mode = $state<"password" | "passphrase">("password");
  let length = $state(20);
  let words = $state(5);
  let symbols = $state(true);
  let digits = $state(true);
  let out = $state("");
  let strength = $state<Strength | null>(null);
  let copied = $state(false);
  let error = $state("");
  let closeBtn = $state<HTMLButtonElement>();

  type Seg = { t: string; k: "d" | "s" | "c" };
  const segs = $derived.by(() => {
    const r: Seg[] = [];
    for (const ch of out) {
      const k = /\d/.test(ch) ? "d" : /\p{L}/u.test(ch) ? "c" : "s";
      const last = r[r.length - 1];
      if (last && last.k === k) last.t += ch;
      else r.push({ t: ch, k });
    }
    return r;
  });

  async function regenerate() {
    copied = false;
    error = "";
    try {
      out = mode === "password" ? await generatePassword({ length, symbols, digits }) : await generatePassphrase({ words });
      strength = await estimateStrength(out);
    } catch (e) {
      error = friendly(e);
    }
  }
  async function copy() {
    // A generated password usually becomes a real one: same protected clipboard as the vault.
    try {
      await copySecret(out);
      copied = true;
      setTimeout(() => (copied = false), 1600);
    } catch {
      error = "Couldn't copy. Select the password and copy it by hand.";
    }
  }
  onMount(() => {
    void regenerate();
    closeBtn?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onclose();
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  });
</script>

<button class="scrim" tabindex="-1" aria-label="Close generator" onclick={onclose}></button>
<div class="gen" role="dialog" aria-modal="true" aria-label="Password generator">
  <div class="gen-head">
    <h2 class="dlg-title">Generator</h2>
    <button class="icon-btn" bind:this={closeBtn} aria-label="Close generator" onclick={onclose}><Icon name="close" /></button>
  </div>
  <div class="seg" role="group" aria-label="Type">
    <button type="button" aria-pressed={mode === "password"} onclick={() => ((mode = "password"), regenerate())}>Password</button>
    <button type="button" aria-pressed={mode === "passphrase"} onclick={() => ((mode = "passphrase"), regenerate())}>Passphrase</button>
  </div>
  <p class="secret" aria-live="polite" aria-label="Generated {mode}">{#each segs as s}<span class={s.k}>{s.t}</span>{/each}</p>
  {#if strength}<p class="muted" style="margin:-6px 0 10px">{strength.label}</p>{/if}
  {#if mode === "password"}
    <label class="muted" for="g-len">Length {length}</label>
    <input id="g-len" class="range" type="range" min="8" max="64" bind:value={length} onchange={regenerate} />
    <div class="toggles">
      <label class="check"><input type="checkbox" bind:checked={digits} onchange={regenerate} />Numbers</label>
      <label class="check"><input type="checkbox" bind:checked={symbols} onchange={regenerate} />Symbols</label>
    </div>
  {:else}
    <label class="muted" for="g-words">Words {words}</label>
    <input id="g-words" class="range" type="range" min="3" max="10" bind:value={words} onchange={regenerate} />
  {/if}
  {#if error}<p class="notice" role="alert" style="margin:0 0 8px">{error}</p>{/if}
  <div class="gen-actions">
    <button class="secondary" onclick={regenerate}><Icon name="refresh" />New</button>
    <button class="primary" onclick={copy}><Icon name={copied ? "check" : "copy"} />{copied ? "Copied" : "Copy"}</button>
  </div>
</div>
