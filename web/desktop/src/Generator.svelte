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
  /** The words of a passphrase (they are shown joined by "-"). Kept apart because a word can hold a "-". */
  let parts = $state<string[]>([]);
  let strength = $state<Strength | null>(null);
  let copied = $state(false);
  let error = $state("");
  let closeBtn = $state<HTMLButtonElement>();
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  // The generator's own limits (core): a request below them is refused, so ask for at least this
  // much and keep the part that is needed.
  const MIN_CHUNK = 8;
  const MIN_WORDS = 3;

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

  /** A brand new value (the New button, the type or a character-set switch). */
  async function regenerate() {
    copied = false;
    error = "";
    try {
      if (mode === "password") out = await generatePassword({ length, symbols, digits });
      else {
        parts = (await generatePassphrase({ words, separator: " " })).split(" ");
        out = parts.join("-");
      }
      strength = await estimateStrength(out);
    } catch (e) {
      error = friendly(e);
    }
  }

  /** Does `pw` still have what the switches ask for? (Shrinking can cut the only digit or symbol.) */
  const meetsSwitches = (pw: string) =>
    /\p{Ll}/u.test(pw) && /\p{Lu}/u.test(pw) && (!digits || /\d/.test(pw)) && (!symbols || /[^\p{L}\p{N}]/u.test(pw));

  /**
   * The length slider moved to an integer length that differs from the one shown: make the current
   * value that long (round 8, #24). Shrinking cuts the end, growing adds new random characters at the
   * end, so dragging the slider changes the password a little at a time instead of replacing it on
   * every tick. Only when a shrink would drop the last digit or symbol is a new one made.
   */
  async function fit() {
    error = "";
    try {
      if (mode === "password") {
        const have = [...out];
        if (!out || have.length === length) return;
        let next: string;
        if (have.length > length) {
          next = have.slice(0, length).join("");
          if (!meetsSwitches(next)) next = await generatePassword({ length, symbols, digits });
        } else {
          const need = length - have.length;
          const extra = await generatePassword({ length: Math.max(need, MIN_CHUNK), symbols, digits });
          next = out + [...extra].slice(0, need).join("");
        }
        out = next;
      } else {
        if (!out || parts.length === words) return;
        if (parts.length > words) parts = parts.slice(0, words);
        else {
          const need = words - parts.length;
          const extra = (await generatePassphrase({ words: Math.max(need, MIN_WORDS), separator: " " })).split(" ");
          parts = [...parts, ...extra.slice(0, need)];
        }
        out = parts.join("-");
      }
      copied = false;
      strength = await estimateStrength(out);
    } catch (e) {
      error = friendly(e);
    }
  }

  // The slider can move faster than the generator answers: one fit at a time, then once more for
  // wherever the slider stopped.
  let fitting = false;
  let again = false;
  async function settle() {
    if (fitting) {
      again = true;
      return;
    }
    fitting = true;
    try {
      do {
        again = false;
        await fit();
      } while (again);
    } finally {
      fitting = false;
    }
  }

  async function copy() {
    // A generated password usually becomes a real one: same protected clipboard as the vault.
    try {
      await copySecret(out);
      copied = true;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copied = false), 1600);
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
    return () => {
      clearTimeout(copiedTimer);
      window.removeEventListener("keydown", onKey, true);
    };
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
  <!-- The strength and any error share one line that is always there, so nothing below moves. -->
  <p class="gen-status" class:err={!!error} role={error ? "alert" : undefined}>{error || strength?.label || " "}</p>
  {#if mode === "password"}
    <label class="muted gen-label" for="g-len">Length <span class="num">{length}</span></label>
    <input id="g-len" class="range" type="range" min="8" max="64" step="1" bind:value={length} oninput={settle} />
    <div class="toggles">
      <label class="check"><input type="checkbox" bind:checked={digits} onchange={regenerate} />Numbers</label>
      <label class="check"><input type="checkbox" bind:checked={symbols} onchange={regenerate} />Symbols</label>
    </div>
  {:else}
    <label class="muted gen-label" for="g-words">Words <span class="num">{words}</span></label>
    <input id="g-words" class="range" type="range" min="3" max="10" step="1" bind:value={words} oninput={settle} />
    <div class="toggles"></div>
  {/if}
  <div class="gen-actions">
    <button class="secondary" onclick={regenerate}><Icon name="refresh" />New</button>
    <button class="primary" onclick={copy}><Icon name={copied ? "check" : "copy"} />{copied ? "Copied" : "Copy"}</button>
  </div>
</div>
