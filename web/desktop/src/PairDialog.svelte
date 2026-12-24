<script lang="ts">
  import { onMount } from "svelte";
  import { ApiError, onPairProgress, pairCancel, pairConfirm, pairJoin, pairQr, pairStart, type PairProgress, type PairQr } from "./api.ts";
  import { MARK, QUIET, KEY_PATH, eyes, keyTransform, modulesPath, validQr } from "./pairqr.ts";
  import { friendly } from "./store.ts";
  import Modal from "./Modal.svelte";

  /** `sponsor` shows a QR and a 6-word code (Devices › Add a device); `joiner` types one (first run). */
  let { role, onclose, ondone }: { role: "sponsor" | "joiner"; onclose: () => void; ondone: () => void } = $props();

  let code = $state("");
  let typed = $state("");
  let progress = $state<PairProgress | null>(null);
  let pw = $state("");
  let busy = $state(false);
  let error = $state("");
  let started = $state(false);
  let finished = false;
  let qr = $state<PairQr | null>(null);
  /** Counts QR requests, so an answer that comes late (after the pairing moved on) is dropped. */
  let qrAsk = 0;
  /** This try is over: a `waiting` event still on its way must not bring its screen back. */
  let over = false;
  let closed = false;

  const sponsor = $derived(role === "sponsor");
  const phase = $derived(progress?.phase ?? "waiting");

  function dropQr() {
    qrAsk++;
    qr = null;
  }
  async function refreshQr() {
    const ask = ++qrAsk;
    const next = await pairQr().catch(() => null);
    if (ask === qrAsk) qr = validQr(next) ? next : null;
  }
  async function begin() {
    busy = true;
    error = "";
    over = false;
    dropQr();
    try {
      if (sponsor) code = await pairStart();
      else await pairJoin(typed);
      // Closed while this was starting: the cancel may have come too early to reach it.
      if (closed) return void pairCancel().catch(() => {});
      started = true;
      if (sponsor && !over) await refreshQr();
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
    over = true;
    dropQr();
    if (!finished) await pairCancel().catch(() => {});
    onclose();
  }

  onMount(() => {
    const off = onPairProgress((p) => {
      if (p.role !== role || (over && p.phase === "waiting")) return;
      progress = p;
      over = p.phase === "done" || p.phase === "failed";
      // Each new QR comes with a `waiting` event; before `begin` is through, it asks itself.
      if (p.phase !== "waiting") dropQr();
      else if (sponsor && started) void refreshQr();
      if (p.phase === "done" && !finished) {
        finished = true;
        ondone();
      }
    });
    // Listen first, so no event of this pairing is missed.
    if (sponsor) void off.catch(() => {}).then(() => { if (!closed) void begin(); });
    return () => {
      closed = over = true;
      dropQr();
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
      {#if qr}
        {@const n = qr.size}
        <p class="muted">On a new iPhone, open Keylet, choose “I already use Keylet on another device” and scan this code.</p>
        <svg class="pair-qr" viewBox="{-QUIET} {-QUIET} {n + 2 * QUIET} {n + 2 * QUIET}" role="img" aria-label="Pairing QR code. Scan it with Keylet on your new device.">
          <path class="qr-ink" d={modulesPath(qr)} />
          {#each eyes(n) as [x, y] (`${x} ${y}`)}
            <rect class="qr-eye" x={x + 0.5} y={y + 0.5} width="6" height="6" rx="1.9" />
            <rect class="qr-ink" x={x + 2} y={y + 2} width="3" height="3" rx="0.95" />
          {/each}
          <rect class="qr-tile" x={(n - MARK) / 2} y={(n - MARK) / 2} width={MARK} height={MARK} rx={MARK * 0.24} />
          <path class="qr-key" fill-rule="evenodd" d={KEY_PATH} transform={keyTransform(n)} />
        </svg>
        <p class="muted">Can't scan? Choose “I have Keylet on another device” there and type these six words instead.</p>
      {:else}
        <p class="muted">On the new device, choose “I have Keylet on another device” and type these six words.</p>
      {/if}
      <p class="kit" aria-label="Pairing code">{code || "…"}</p>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <p class="muted">Keep both devices on the same network. A code works once.</p>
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
