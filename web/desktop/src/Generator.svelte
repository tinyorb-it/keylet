<script lang="ts">
  import { onMount } from "svelte";
  import { copySecret, estimateStrength, generatePassphrase, generatePassword, generatorRecord, type Strength as StrengthInfo } from "./api.ts";
  import { friendly } from "./store.ts";
  import { COPY_FLASH_MS } from "./motion.ts";
  import GeneratorHistory from "./GeneratorHistory.svelte";
  import Icon from "./Icon.svelte";
  import Morph from "./Morph.svelte";
  import Strength from "./Strength.svelte";

  let { onclose }: { onclose: () => void } = $props();

  type Mode = "password" | "passphrase" | "pin";
  const MODES: { id: Mode; label: string }[] = [
    { id: "password", label: "Password" }, { id: "passphrase", label: "Passphrase" }, { id: "pin", label: "PIN" },
  ];
  let mode = $state<Mode>("password");
  let length = $state(20);
  let pinLength = $state(6);
  let words = $state(5);
  // The kinds of character (toggle chips), as on the Mac: A–Z, a–z, 0–9, symbols, skip look-alikes.
  let upper = $state(true);
  let lower = $state(true);
  let digits = $state(true);
  let symbols = $state(true);
  let avoidAmbiguous = $state(false);
  let capitalize = $state(false);
  let includeNumber = $state(false);
  let out = $state("");
  /** The words of a passphrase (they are shown joined by "-"). Kept apart because a word can hold a "-". */
  let parts = $state<string[]>([]);
  let strength = $state<StrengthInfo | null>(null);
  let copied = $state(false);
  let error = $state("");
  let closeBtn = $state<HTMLButtonElement>();
  let history = $state<ReturnType<typeof GeneratorHistory>>();
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;

  // The generator's own limits (core): a request below them is refused, so ask for at least this
  // much and keep the part that is needed.
  const MIN_CHUNK = 8;
  const MIN_WORDS = 3;

  const kinds = $derived([upper, lower, digits, symbols].filter(Boolean).length);
  const pwOpts = (n: number) => ({ length: n, upper, lower, digits, symbols, avoidAmbiguous });
  const pinOpts = (n: number) => ({ length: Math.max(n, MIN_CHUNK), upper: false, lower: false, digits: true, symbols: false });
  const wordOpts = (n: number, number: boolean) => ({ words: Math.max(n, MIN_WORDS), separator: " ", capitalize, includeNumber: number });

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

  /** A brand new value (the refresh button, the type or a character-set chip). */
  async function regenerate() {
    copied = false;
    error = "";
    try {
      if (mode === "password") out = await generatePassword(pwOpts(length));
      else if (mode === "pin") out = [...(await generatePassword(pinOpts(pinLength)))].slice(0, pinLength).join("");
      else {
        parts = (await generatePassphrase(wordOpts(words, includeNumber))).split(" ");
        out = parts.join("-");
      }
      strength = await estimateStrength(out);
    } catch (e) {
      error = friendly(e);
    }
  }

  /** Does `pw` still have what the chips ask for? (Shrinking can cut the only digit or symbol.) */
  const meetsChips = (pw: string) =>
    (!lower || /\p{Ll}/u.test(pw)) && (!upper || /\p{Lu}/u.test(pw)) && (!digits || /\d/.test(pw)) && (!symbols || /[^\p{L}\p{N}]/u.test(pw));

  /**
   * The length slider moved to an integer length that differs from the one shown: make the current
   * value that long (round 8, #24). Shrinking cuts the end, growing adds new random characters at the
   * end, so dragging the slider changes the password a little at a time instead of replacing it on
   * every tick. Only when a shrink would drop the last digit or symbol is a new one made.
   */
  async function fit() {
    error = "";
    try {
      if (mode === "password" || mode === "pin") {
        const want = mode === "pin" ? pinLength : length;
        const have = [...out];
        if (!out || have.length === want) return;
        let next: string;
        if (have.length > want) {
          next = have.slice(0, want).join("");
          if (mode === "password" && !meetsChips(next)) next = await generatePassword(pwOpts(want));
        } else {
          const need = want - have.length;
          const extra = await generatePassword(mode === "pin" ? pinOpts(need) : pwOpts(Math.max(need, MIN_CHUNK)));
          next = out + [...extra].slice(0, need).join("");
        }
        out = next;
      } else {
        if (!out || parts.length === words) return;
        if (parts.length > words) {
          parts = parts.slice(0, words);
          // The number may have been on a word that was cut: make a fresh one then.
          if (includeNumber && !/\d/.test(parts.join(""))) parts = (await generatePassphrase(wordOpts(words, true))).split(" ");
        } else {
          const need = words - parts.length;
          const extra = (await generatePassphrase(wordOpts(need, false))).split(" ");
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

  /** A chip flips a kind of character; the last kind stays on, because a password needs one. */
  function flip(k: "upper" | "lower" | "digits" | "symbols") {
    const on = { upper, lower, digits, symbols }[k];
    if (on && kinds === 1) return;
    if (k === "upper") upper = !upper;
    else if (k === "lower") lower = !lower;
    else if (k === "digits") digits = !digits;
    else symbols = !symbols;
    void regenerate();
  }
  function pick(m: Mode) {
    if (m === mode) return;
    mode = m;
    void regenerate();
  }
  function onModeKey(e: KeyboardEvent) {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = MODES[(MODES.findIndex((m) => m.id === mode) + d + MODES.length) % MODES.length]!;
    pick(n.id);
    queueMicrotask(() => document.getElementById(`gm-${n.id}`)?.focus());
  }

  async function copy() {
    // A generated password usually becomes a real one: same protected clipboard as the vault.
    try {
      await copySecret(out);
      copied = true;
      clearTimeout(copiedTimer);
      copiedTimer = setTimeout(() => (copied = false), COPY_FLASH_MS);
    } catch {
      error = "Couldn't copy. Select the password and copy it by hand.";
      return;
    }
    // Copying is "using" the value, so it is remembered here; a slider tick or a new roll never is.
    // A PIN is not a password to keep: only passwords and passphrases are.
    if (mode !== "pin") {
      try {
        await generatorRecord(out, mode === "passphrase" ? "passphrase" : "password");
        await history?.reload();
      } catch {
        /* the history is a convenience: a failure to remember never gets in the way of the copy */
      }
    }
  }
  onMount(() => {
    void regenerate();
    closeBtn?.focus();
    const onKey = (e: KeyboardEvent) => {
      // "Clear history" asks first: Esc then answers that question, not the sheet.
      if (e.key === "Escape" && !document.querySelector(".gh-confirm")) {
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

{#snippet chip(label: string, hint: string, on: boolean, locked: boolean, toggle: () => void)}
  <button type="button" class="chip-t" class:on aria-pressed={on} aria-disabled={locked || undefined} title={locked ? "Keep at least one kind of character" : hint} onclick={toggle}>
    <span class="ct-check"><Icon name="check" size={13} /></span>{label}
  </button>
{/snippet}

<button class="scrim" tabindex="-1" aria-label="Close generator" onclick={onclose}></button>
<div class="gen" role="dialog" aria-modal="true" aria-label="Password generator">
  <div class="gen-head">
    <h2 class="dlg-title">Generator</h2>
    <button class="icon-btn" bind:this={closeBtn} aria-label="Close generator" onclick={onclose}><Icon name="close" /></button>
  </div>
  <div class="seg gen-seg" role="radiogroup" aria-label="Type" tabindex="-1" onkeydown={onModeKey}>
    {#each MODES as m (m.id)}
      <button id="gm-{m.id}" type="button" role="radio" aria-checked={mode === m.id} tabindex={mode === m.id ? 0 : -1} onclick={() => pick(m.id)}>{m.label}</button>
    {/each}
  </div>
  <div class="secret-card">
    <p class="secret" aria-live="polite" aria-label="Generated {mode === 'pin' ? 'PIN' : mode}">{#each segs as s}<span class={s.k}>{s.t}</span>{/each}</p>
    <button class="icon-btn" type="button" aria-label="Generate another" title="Generate another" onclick={regenerate}><Icon name="refresh" /></button>
  </div>
  <!-- The strength and any error share one line that is always there, so nothing below moves. -->
  <div class="gen-status" class:err={!!error}>
    {#if error}<p role="alert">{error}</p>{:else}<Strength {strength} />{/if}
  </div>
  <div class="gen-len">
    <label class="muted gen-label" for="g-len">{mode === "passphrase" ? "Words" : mode === "pin" ? "Digits" : "Length"}</label>
    <span class="num" aria-hidden="true">{mode === "passphrase" ? words : mode === "pin" ? pinLength : length}</span>
  </div>
  {#if mode === "password"}
    <input id="g-len" class="range" type="range" min="8" max="64" step="1" bind:value={length} oninput={settle} />
  {:else if mode === "pin"}
    <input id="g-len" class="range" type="range" min="4" max="12" step="1" bind:value={pinLength} oninput={settle} />
  {:else}
    <input id="g-len" class="range" type="range" min="3" max="10" step="1" bind:value={words} oninput={settle} />
  {/if}
  <!-- The chips hold their place in every type, so switching type does not move the buttons below. -->
  <div class="chips" role="group" aria-label={mode === "password" ? "Kinds of character" : mode === "passphrase" ? "Passphrase options" : "PIN"}>
    {#if mode === "password"}
      {@render chip("A–Z", "Capital letters", upper, upper && kinds === 1, () => flip("upper"))}
      {@render chip("a–z", "Small letters", lower, lower && kinds === 1, () => flip("lower"))}
      {@render chip("0–9", "Digits", digits, digits && kinds === 1, () => flip("digits"))}
      {@render chip("!@#", "Symbols", symbols, symbols && kinds === 1, () => flip("symbols"))}
      {@render chip("Skip look-alikes", "Leave out characters that look alike, such as 0 and O", avoidAmbiguous, false, () => { avoidAmbiguous = !avoidAmbiguous; void regenerate(); })}
    {:else if mode === "passphrase"}
      {@render chip("Capitalize", "Start each word with a capital letter", capitalize, false, () => { capitalize = !capitalize; void regenerate(); })}
      {@render chip("Add a number", "Put a number in one of the words", includeNumber, false, () => { includeNumber = !includeNumber; void regenerate(); })}
    {:else}
      <p class="muted chips-note">Digits only. Use a PIN only where a site asks for one: a long password is far harder to guess.</p>
    {/if}
  </div>
  <div class="gen-actions">
    <button class="primary wide-btn" onclick={copy}>
      <Morph a="copy" b="check" on={copied} />
      <span class="swap" class:on={copied}><span class="sw-a" aria-hidden={copied}>Copy</span><span class="sw-b" aria-hidden={!copied}>Copied</span></span>
    </button>
    <span class="sr-only" role="status" aria-live="polite">{copied ? "Copied" : ""}</span>
  </div>
  <GeneratorHistory bind:this={history} />
</div>
