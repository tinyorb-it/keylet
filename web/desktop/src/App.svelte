<script lang="ts">
  import { onMount } from "svelte";
  import {
    extPairRespond, onAgentPrompt, onAgentPromptEnd, onLockAllRequest, onPairRequest, onPasskeyChoose, onPasskeyConfirm, onTrayHint, onVaultLocked, onVaultRemoved, onVaultUnlocked, passkeyChooseRespond, passkeyConfirmRespond,
    pendingPrompts, trayHintDone, windowMaterial, type AgentPrompt as AgentPromptData, type PairRequest, type PasskeyChoose, type PasskeyConfirm,
  } from "./api.ts";
  import Icon from "./Icon.svelte";
  import { addAgentPrompt, agentPrompts, endAgentPrompt, lockAllAsk, pairRequest, passkeyChoose, passkeyConfirm, refreshStatus, status } from "./store.ts";
  import AgentPrompt from "./AgentPrompt.svelte";
  import Main from "./Main.svelte";
  import Pocket from "./Pocket.svelte";

  let route = $state(location.hash === "#/pocket" ? "pocket" : "main");
  /** First time the main window is closed: tell the person Keylet keeps running in the tray. */
  let trayHint = $state(false);
  async function trayHintOk() {
    trayHint = false;
    await trayHintDone().catch(() => {});
  }

  async function answer(accept: boolean) {
    const r = $pairRequest;
    pairRequest.set(null);
    if (r) await extPairRespond(r.id, accept).catch(() => {});
  }

  async function answerPasskey(accept: boolean) {
    const r = $passkeyConfirm;
    passkeyConfirm.set(null);
    if (r) await passkeyConfirmRespond(r.id, accept).catch(() => {});
  }

  async function choosePasskey(credentialId: string | null) {
    const r = $passkeyChoose;
    passkeyChoose.set(null);
    if (r) await passkeyChooseRespond(r.id, credentialId).catch(() => {});
  }

  /** Windows 11 lends the sidebar its Mica backdrop. High contrast and "reduce transparency" keep it solid. */
  async function setupMaterial() {
    if (route !== "main") return;
    const solid = [matchMedia("(forced-colors: active)"), matchMedia("(prefers-reduced-transparency: reduce)")];
    const on = await windowMaterial().catch(() => false);
    const apply = () => document.documentElement.classList.toggle("material", on && !solid.some((m) => m.matches));
    apply();
    for (const m of solid) m.addEventListener("change", apply);
  }

  onMount(() => {
    void setupMaterial();
    const onHash = () => (route = location.hash === "#/pocket" ? "pocket" : "main");
    window.addEventListener("hashchange", onHash);
    void refreshStatus();
    const offs = [
      onVaultLocked(() => { lockAllAsk.set(false); agentPrompts.set([]); void refreshStatus(); }),
      onVaultUnlocked(() => void refreshStatus()),
      onVaultRemoved(() => void refreshStatus()),
      // The tray's "Lock all devices…": the main window asks the question (the Pocket has no such dialog).
      onLockAllRequest(() => { if (route === "main") lockAllAsk.set(true); }),
      onPairRequest((r) => pairRequest.set(r)),
      onPasskeyConfirm((r) => passkeyConfirm.set(r)),
      onPasskeyChoose((r) => passkeyChoose.set(r)),
      onAgentPrompt((p) => addAgentPrompt(p)),
      onAgentPromptEnd((id) => endAgentPrompt(id)),
      onTrayHint(() => { if (route === "main") trayHint = true; }),
    ];
    // This window may have been created for a prompt sent before it loaded: replay what's open.
    void Promise.all(offs)
      .then(() => pendingPrompts())
      .then((list) => {
        for (const { event, payload } of list) {
          if (event === "pair-request") pairRequest.set(payload as PairRequest);
          else if (event === "passkey-confirm") passkeyConfirm.set(payload as PasskeyConfirm);
          else if (event === "passkey-choose") passkeyChoose.set(payload as PasskeyChoose);
          else if (event === "agent-prompt") addAgentPrompt(payload as AgentPromptData);
          else if (event === "lock-all-request" && route === "main") lockAllAsk.set(true);
        }
      })
      .catch(() => {});
    return () => {
      window.removeEventListener("hashchange", onHash);
      for (const o of offs) void o.then((f) => f());
    };
  });
</script>

{#if route === "pocket"}
  <Pocket />
{:else}
  <Main />
{/if}

{#if $pairRequest && route === "main"}
  <div class="dialog-wrap">
    <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="pair-t" aria-describedby="pair-d">
      <h1 id="pair-t" class="dlg-title">Connect “{$pairRequest.name}”?</h1>
      <p id="pair-d" class="muted">Check that this code matches the one in the browser. Only connect a browser you opened yourself.</p>
      <p class="sas" aria-label="Code {$pairRequest.sas.split('').join(' ')}">{$pairRequest.sas}</p>
      <div class="confirm-actions">
        <button class="secondary" onclick={() => answer(false)}>Don't connect</button>
        <button class="primary" onclick={() => answer(true)}>Connect</button>
      </div>
    </div>
  </div>
{/if}

{#if route === "main"}
  <!-- One prompt at a time, the oldest first; keyed so a new one starts with fresh choices. -->
  {#each $agentPrompts.slice(0, 1) as p (p.id)}
    <AgentPrompt prompt={p} />
  {/each}
{/if}

{#if $passkeyConfirm && route === "pocket"}
  <div class="dialog-wrap">
    <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="pk-t" aria-describedby="pk-d">
      <h1 id="pk-t" class="dlg-title">Use your passkey?</h1>
      <p id="pk-d" class="muted">Sign in to {$passkeyConfirm.rpId}{$passkeyConfirm.userName ? ` as ${$passkeyConfirm.userName}` : ""}. Only continue if you just asked for this.</p>
      <div class="confirm-actions">
        <button class="secondary" onclick={() => answerPasskey(false)}>Cancel</button>
        <button class="primary" onclick={() => answerPasskey(true)}>Continue</button>
      </div>
    </div>
  </div>
{/if}

{#if $passkeyChoose && route === "pocket"}
  <div class="dialog-wrap">
    <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="pkc-t">
      <h1 id="pkc-t" class="dlg-title">Choose a passkey for {$passkeyChoose.rpId}</h1>
      {#each $passkeyChoose.options as o (o.credentialId)}
        <button class="secondary" onclick={() => choosePasskey(o.credentialId)}>{o.userName || "Passkey"}</button>
      {/each}
      <div class="confirm-actions">
        <button class="secondary" onclick={() => choosePasskey(null)}>Cancel</button>
      </div>
    </div>
  </div>
{/if}

<svelte:window onkeydown={(e) => { if (trayHint && e.key === "Escape") { e.preventDefault(); void trayHintOk(); } }} />

{#if trayHint && route === "main"}
  <div class="dialog-wrap">
    <div class="dialog" role="alertdialog" aria-modal="true" aria-labelledby="th-t" aria-describedby="th-d">
      <div class="hero-icon"><Icon name="shield" /></div>
      <h1 id="th-t" class="dlg-title">Keylet is still running</h1>
      <p id="th-d" class="muted">Closing the window keeps Keylet in the tray, next to the clock, so the browser extension and the Pocket keep working. To quit it, right-click the tray icon and choose Quit Keylet.</p>
      <div class="confirm-actions">
        <!-- svelte-ignore a11y_autofocus -->
        <button class="primary" autofocus onclick={trayHintOk}>Got it</button>
      </div>
    </div>
  </div>
{/if}

{#if !$status}<span class="sr" aria-live="polite">Loading</span>{/if}
