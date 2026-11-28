<script lang="ts">
  import { onMount } from "svelte";
  import {
    extPairRespond, onPairRequest, onPasskeyChoose, onPasskeyConfirm, onVaultLocked, onVaultUnlocked, passkeyChooseRespond, passkeyConfirmRespond,
    pendingPrompts, type PairRequest, type PasskeyChoose, type PasskeyConfirm,
  } from "./api.ts";
  import { pairRequest, passkeyChoose, passkeyConfirm, refreshStatus, status } from "./store.ts";
  import Main from "./Main.svelte";
  import Pocket from "./Pocket.svelte";

  let route = $state(location.hash === "#/pocket" ? "pocket" : "main");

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

  onMount(() => {
    const onHash = () => (route = location.hash === "#/pocket" ? "pocket" : "main");
    window.addEventListener("hashchange", onHash);
    void refreshStatus();
    const offs = [
      onVaultLocked(() => void refreshStatus()),
      onVaultUnlocked(() => void refreshStatus()),
      onPairRequest((r) => pairRequest.set(r)),
      onPasskeyConfirm((r) => passkeyConfirm.set(r)),
      onPasskeyChoose((r) => passkeyChoose.set(r)),
    ];
    // This window may have been created for a prompt sent before it loaded: replay what's open.
    void Promise.all(offs)
      .then(() => pendingPrompts())
      .then((list) => {
        for (const { event, payload } of list) {
          if (event === "pair-request") pairRequest.set(payload as PairRequest);
          else if (event === "passkey-confirm") passkeyConfirm.set(payload as PasskeyConfirm);
          else if (event === "passkey-choose") passkeyChoose.set(payload as PasskeyChoose);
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

{#if !$status}<span class="sr" aria-live="polite">Loading</span>{/if}
