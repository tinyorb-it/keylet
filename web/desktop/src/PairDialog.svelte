<script lang="ts">
  import { onMount } from "svelte";
  import { ApiError, onPairProgress, pairCancel, pairConfirm, pairJoin, pairStart, type PairProgress } from "./api.ts";
  import { friendly } from "./store.ts";
  import Modal from "./Modal.svelte";

  /** `sponsor` shows a 6-word code (Devices › Add a device); `joiner` types one (first run). */
  let { role, onclose, ondone }: { role: "sponsor" | "joiner"; onclose: () => void; ondone: () => void } = $props();

  let code = $state("");
  let typed = $state("");
  let progress = $state<PairProgress | null>(null);
  let pw = $state("");
  let busy = $state(false);
  let error = $state("");
  let started = $state(false);
  let finished = false;

  const sponsor = $derived(role === "sponsor");
  const phase = $derived(progress?.phase ?? "waiting");

  async function begin() {
    busy = true;
    error = "";
    try {
      if (sponsor) code = await pairStart();
      else await pairJoin(typed);
      started = true;
    } catch (e) {
      error = friendly(e);
    }
    busy = false;
  }
  async function answer(accept: boolean) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await pairConfirm(accept, pw);
      pw = "";
      if (!accept) onclose();
    } catch (e) {
      // A wrong password leaves the pairing open for another try.
      error = e instanceof ApiError && e.code === "wrong_password" ? "That isn't the master password. Try again." : friendly(e);
    }
    busy = false;
  }
  async function close() {
    pw = "";
    if (!finished) await pairCancel().catch(() => {});
    onclose();
  }

  onMount(() => {
    if (sponsor) void begin();
    const off = onPairProgress((p) => {
      if (p.role !== role) return;
      progress = p;
      if (p.phase === "done" && !finished) {
        finished = true;
        ondone();
      }
    });
    return () => {
      void off.then((f) => f());
      if (!finished) void pairCancel().catch(() => {});
    };
  });
</script>

<Modal title={sponsor ? "Add a device" : "Join from another device"} onclose={close}>
  <div class="mform">
    {#if phase === "failed"}
      <p class="notice" role="alert">{progress?.error ?? "Pairing didn't work."}</p>
      <div class="confirm-actions">
        <button class="secondary" onclick={close}>Close</button>
        {#if sponsor}<button class="primary" onclick={() => { progress = null; started = false; void begin(); }}>Try again</button>{/if}
      </div>
    {:else if phase === "done"}
      <p>{sponsor ? "The new device was added." : "This device joined your vault."}</p>
      <div class="confirm-actions"><button class="primary" onclick={close}>Done</button></div>
    {:else if phase === "confirm" && progress?.sas}
      <p class="muted">Do the other device and this one show the same four pictures?{progress.peer ? ` It says it is a ${progress.peer} device.` : ""} If they differ, say they don't match: someone else may be trying to join.</p>
      <p class="sas" style="font-size:34px;letter-spacing:0.2em" aria-label="Pictures: {progress.sas.join(' ')}">{progress.sas.join(" ")}</p>
      <label for="pair-pw">{sponsor ? "Your master password, to add the device" : "The master password of your vault"}</label>
      <input id="pair-pw" class="field-in" type="password" autocomplete="current-password" bind:value={pw} />
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" disabled={busy} onclick={() => answer(false)}>They don't match</button>
        <button class="primary" disabled={busy || !pw} onclick={() => answer(true)}>They match</button>
      </div>
    {:else if sponsor}
      <p class="muted">On the new device, choose “I have Keylet on another device” and type these six words. Both devices must be on the same network.</p>
      <p class="kit" aria-label="Pairing code">{code || "…"}</p>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <p class="muted" role="status">{started ? "Waiting for the new device…" : ""}</p>
      <div class="confirm-actions"><button class="secondary" onclick={close}>Cancel</button></div>
    {:else if !started}
      <p class="muted">On your other device, open Devices › Add a device. Type the six words it shows. Both devices must be on the same network.</p>
      <form class="mform" onsubmit={(e) => (e.preventDefault(), typed.trim() && !busy && begin())}>
        <label for="pair-code">Six words</label>
        <input id="pair-code" class="field-in" type="text" bind:value={typed} autocomplete="off" autocapitalize="none" spellcheck="false" />
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" type="button" onclick={close}>Cancel</button>
          <button class="primary" type="submit" disabled={busy || !typed.trim()}>Connect</button>
        </div>
      </form>
    {:else}
      <p class="muted" role="status">Looking for your other device…</p>
      <div class="confirm-actions"><button class="secondary" onclick={close}>Cancel</button></div>
    {/if}
  </div>
</Modal>
