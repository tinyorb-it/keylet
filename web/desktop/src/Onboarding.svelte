<script lang="ts">
  import { copySecret, createVault, estimateStrength, type RecoveryKit, type Strength } from "./api.ts";
  import { friendly, onboarding, refreshStatus } from "./store.ts";
  import Icon from "./Icon.svelte";
  import PairDialog from "./PairDialog.svelte";
  import KitPrint from "./KitPrint.svelte";

  let step = $state<"welcome" | "password" | "kit" | "join">("welcome");
  let pw = $state("");
  let pw2 = $state("");
  let strength = $state<Strength | null>(null);
  let kit = $state<RecoveryKit | null>(null);
  let saved = $state(false);
  let copied = $state(false);
  let busy = $state(false);
  let error = $state("");
  let seq = 0;

  const mismatch = $derived(pw2.length > 0 && pw !== pw2);
  const canCreate = $derived(pw.length >= 8 && pw === pw2 && !busy);

  $effect(() => {
    const p = pw;
    const mine = ++seq;
    if (!p) {
      strength = null;
      return;
    }
    void estimateStrength(p).then((s) => {
      if (mine === seq) strength = s;
    }).catch(() => {});
  });

  async function create() {
    busy = true;
    error = "";
    onboarding.set(true); // before the call: `vault-unlocked` may arrive before it returns
    try {
      kit = await createVault(pw);
      pw = "";
      pw2 = "";
      step = "kit";
    } catch (e) {
      error = friendly(e);
      onboarding.set(false);
    } finally {
      busy = false;
    }
  }
  async function copyKit() {
    if (!kit) return;
    try {
      await copySecret(kit.key);
      copied = true;
      setTimeout(() => (copied = false), 1600);
    } catch {
      error = "Couldn't copy. Select the key and copy it by hand.";
    }
  }
  async function finish() {
    kit = null; // drop the key from memory; the vault is already unlocked
    onboarding.set(false);
    await refreshStatus();
  }
</script>

{#if step === "welcome"}
  <section class="center">
    <div class="hero-icon"><Icon name="key" /></div>
    <h1>Welcome to Keylet</h1>
    <p class="muted">Your logins stay on this computer, locked with one password only you know.</p>
    <button class="primary" onclick={() => (step = "password")}>Create my vault</button>
    <button class="link sub-link" onclick={() => (step = "join")}>I have Keylet on another device</button>
  </section>
{:else if step === "join"}
  <section class="center">
    <div class="hero-icon"><Icon name="refresh" /></div>
    <h1>Join from another device</h1>
    <p class="muted">Your other device shows six words in Devices › Add a device. Type them here, on the same network.</p>
    <button class="secondary" onclick={() => (step = "welcome")}>Back</button>
  </section>
  <PairDialog role="joiner" onclose={() => (step = "welcome")} ondone={() => void refreshStatus()} />
{:else if step === "password"}
  <section class="center">
    <h1>Choose a master password</h1>
    <p class="muted">Keylet can't reset it. Pick something long that you will remember.</p>
    <form class="form" onsubmit={(e) => (e.preventDefault(), canCreate && create())}>
      <label for="pw">Master password</label>
      <input id="pw" class="field-in" type="password" bind:value={pw} autocomplete="new-password" />
      <div class="meter" role="img" aria-label={strength ? `Strength: ${strength.label}` : "Strength"}>
        <span style="width:{strength ? (strength.score + 1) * 20 : 0}%"></span>
      </div>
      <p class="muted" aria-live="polite">{strength ? strength.label : pw ? "" : "At least 8 characters"}</p>
      <label for="pw2">Type it again</label>
      <input id="pw2" class="field-in" type="password" bind:value={pw2} autocomplete="new-password" aria-invalid={mismatch} />
      {#if mismatch}<p class="notice" role="alert">The two passwords don't match.</p>{/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <button class="primary" type="submit" disabled={!canCreate}>{busy ? "Creating…" : "Create vault"}</button>
      <button class="ghost" type="button" onclick={() => (step = "welcome")}>Back</button>
    </form>
  </section>
{:else if kit}
  <section class="center">
    <div class="hero-icon"><Icon name="shield" /></div>
    <h1>Save your Recovery Kit</h1>
    <p class="muted">If you forget your password, this key is the only way back in. We show it once. Write it down or print it, and keep it somewhere safe.</p>
    <div class="form">
      <p class="kit" aria-label="Recovery Key">{kit.key}</p>
      <button class="secondary" type="button" onclick={copyKit}><Icon name={copied ? "check" : "copy"} />{copied ? "Copied" : "Copy key"}</button>
      <KitPrint keyText={kit.key} vaultId={kit.vaultId} />
      <label class="check" style="text-transform:none;letter-spacing:0;font-size:13px;color:var(--keylet-ink)">
        <input type="checkbox" bind:checked={saved} />I saved my Recovery Key somewhere safe.
      </label>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <button class="primary" disabled={!saved} onclick={finish}>Open my vault</button>
    </div>
  </section>
{/if}
