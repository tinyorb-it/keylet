<script lang="ts">
  // "Upgrade vault protection" / "Reset vault keys" (ADR 0013 3e), the same steps as the Apple apps' sheet: the preview's
  // device list to confirm (with "Needs an update" rows that block it), then the master password and Start, then done
  // (with "Make a new Recovery Kit" when the upgraded vault has none yet). A list that changed meanwhile reloads with the
  // core's sentence.
  import { onMount } from "svelte";
  import { ApiError, resetPreview, resetStart, upgradePreview, upgradeStart } from "./api.ts";
  import { friendly } from "./store.ts";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import { blockedText, NOTE_TEXT, previewRows, TEXT, type ProtectionRow } from "./protection.ts";
  import { protection, refreshProtection } from "./protectionState.ts";

  let { mode, onclose, onkit }: { mode: "upgrade" | "reset"; onclose: () => void; onkit: () => void } = $props();

  type Stage = "loading" | "review" | "working" | "done" | "failed";
  let stage = $state<Stage>("loading");
  let rows = $state<ProtectionRow[]>([]);
  let invitees: string[] = [];
  let blocked = $state<string | null>(null);
  /** A one-off note above the list ("The device list changed…"). */
  let notice = $state("");
  let error = $state("");
  let pw = $state("");

  const title = $derived(mode === "upgrade" ? TEXT.upgradeTitle : TEXT.resetTitle);
  const canStart = $derived(stage === "review" && !blocked && !!pw);
  const offersKit = $derived($protection?.status.needsNewRecoveryKit === true);

  async function load() {
    if (stage !== "review") stage = "loading";
    try {
      await refreshProtection();
      const p = mode === "upgrade" ? await upgradePreview() : await resetPreview();
      invitees = p.invitees;
      rows = previewRows(p, $protection?.thisDevice ?? null, $protection?.names ?? new Map());
      blocked = p.blocked ? blockedText(p.blocked) : null;
      stage = "review";
    } catch (e) {
      error = friendly(e);
      stage = "failed";
    }
  }

  async function start(e: Event) {
    e.preventDefault();
    if (!canStart) return;
    stage = "working";
    notice = "";
    error = "";
    try {
      await (mode === "upgrade" ? upgradeStart(pw, invitees) : resetStart(pw, invitees));
      pw = "";
      await refreshProtection();
      stage = "done";
    } catch (err) {
      stage = "review";
      if (err instanceof ApiError && err.code === "bad_request") {
        // The list changed (or another refusal the core words for people): show it and read the list again.
        notice = err.message;
        await load();
      } else {
        error = friendly(err);
      }
    }
  }

  onMount(() => {
    void load();
    return () => (pw = "");
  });
</script>

<Modal {title} {onclose} admin>
  <div class="mform pq-flow" data-stage={stage}>
    {#if stage === "loading"}
      <p class="muted" role="status">Checking your devices…</p>
    {:else if stage === "working"}
      <p class="muted" role="status">{mode === "upgrade" ? "Upgrading…" : "Resetting…"}</p>
    {:else if stage === "failed"}
      <p class="notice" role="alert">{error}</p>
      <div class="confirm-actions"><button class="secondary" onclick={onclose}>Close</button></div>
    {:else if stage === "done"}
      <p class="pq-done" role="status"><Icon name="shield-check" size={16} />{mode === "upgrade" ? TEXT.upgradedDone : TEXT.resetDone}</p>
      {#if offersKit}
        <p class="muted">{TEXT.newKitDetail}</p>
        <div class="confirm-actions">
          <button class="secondary" onclick={onclose}>Later</button>
          <button class="primary" onclick={onkit}>{TEXT.newKitTitle}</button>
        </div>
      {:else}
        <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
      {/if}
    {:else}
      <p class="muted">{mode === "upgrade" ? TEXT.upgradeDetail : TEXT.resetDetail}</p>
      {#if notice}<p class="pq-note" role="status">{notice}</p>{/if}
      <ul class="pq-rows" aria-label="Devices">
        {#each rows as r (r.id)}
          <li class="pq-row" class:blocks={r.blocks}>
            <Icon name={r.blocks ? "alert" : r.note === "thisDevice" ? "check" : "clock"} size={14} />
            <span class="pq-name trunc">{r.name}</span>
            <span class="pq-tag">{NOTE_TEXT[r.note]}</span>
          </li>
        {/each}
      </ul>
      {#if blocked}
        <p class="pq-note" role="alert">{blocked}</p>
        <div class="confirm-actions"><button class="secondary" onclick={onclose}>Close</button></div>
      {:else}
        <form class="mform" onsubmit={start}>
          <label for="pq-pw">Master password</label>
          <input id="pq-pw" class="field-in" type="password" autocomplete="current-password" bind:value={pw} />
          {#if error}<p class="notice" role="alert">{error}</p>{/if}
          <div class="confirm-actions">
            <button class="secondary" type="button" onclick={onclose}>Cancel</button>
            <button class="primary" type="submit" disabled={!canStart}>{mode === "upgrade" ? "Upgrade" : "Reset Keys"}</button>
          </div>
        </form>
      {/if}
    {/if}
  </div>
</Modal>

<style>
  .pq-rows { list-style: none; margin: 0; padding: 0; border-radius: var(--keylet-radius-chip); background: var(--keylet-fill); box-shadow: inset 0 0 0 1px var(--keylet-hairline); }
  .pq-row { display: flex; align-items: center; gap: 8px; padding: 8px 12px; color: var(--keylet-ink-2); }
  .pq-row + .pq-row { border-top: 1px solid var(--keylet-hairline); }
  .pq-row.blocks { color: var(--keylet-warn); }
  .pq-name { flex: 1; min-width: 0; color: var(--keylet-ink); }
  .pq-tag { flex: none; text-align: right; }
  .pq-note { color: var(--keylet-warn); }
  .pq-done { display: flex; gap: 8px; align-items: flex-start; color: var(--keylet-ok); }
</style>
