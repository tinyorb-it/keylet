<script lang="ts">
  import { friendly } from "./store.ts";
  import Modal from "./Modal.svelte";

  /** Asks for the master password, then runs `run(password)`. A thrown error is shown and the dialog stays open. */
  let { title, body, action, onclose, run }: {
    title: string; body: string; action: string; onclose: () => void; run: (password: string) => Promise<boolean | void>;
  } = $props();
  let pw = $state("");
  let busy = $state(false);
  let error = $state("");

  async function submit(e: Event) {
    e.preventDefault();
    if (!pw || busy) return;
    busy = true;
    error = "";
    try {
      const keep = await run(pw);
      pw = "";
      if (keep === false) busy = false;
      else onclose();
    } catch (err) {
      error = friendly(err);
      busy = false;
    }
  }
</script>

<Modal {title} {onclose}>
  <form class="mform" onsubmit={submit}>
    <p class="muted">{body}</p>
    <label for="re-pw">Master password</label>
    <input id="re-pw" class="field-in" type="password" autocomplete="current-password" bind:value={pw} />
    {#if error}<p class="notice" role="alert">{error}</p>{/if}
    <div class="confirm-actions">
      <button class="secondary" type="button" onclick={onclose}>Cancel</button>
      <button class="primary" type="submit" disabled={!pw || busy}>{action}</button>
    </div>
  </form>
</Modal>
