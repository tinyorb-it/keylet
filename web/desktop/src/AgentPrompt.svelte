<script lang="ts">
  // One Agent Bridge question for the owner (ADR 0009 sections 4 and 7): a grant, the "see all my logins" consent,
  // or strict mode's check of one fill. What Keylet knows (the label chosen at Connect, the login, the exact website,
  // the scope) comes first; what the agent wrote (its reason, its own name) is shown below it as quoted, one-line,
  // untrusted text. 60 s without an answer is a denial (the app denies it; the countdown only shows it) and Enter
  // does nothing: an approval is always a deliberate click. An Allow is confirmed with Windows Hello, or the master
  // password when Hello isn't there or was declined.
  import { onMount, untrack } from "svelte";
  import { ApiError, agentPromptRespond, type AgentPrompt, type AgentScopeId } from "./api.ts";
  import { endAgentPrompt, friendly } from "./store.ts";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";

  let { prompt }: { prompt: AgentPrompt } = $props();

  // The window shows one prompt per `{#key}`, so the first values are the only ones this component ever needs.
  const first = untrack(() => prompt);
  let origin = $state(first.kind === "access" ? (first.origins[0] ?? "") : first.kind === "presence" ? first.origin : "");
  /** One use is the default: every wider scope is a choice. */
  let scope = $state<AgentScopeId>("one_use");
  let totp = $state(first.kind === "access" && first.wantsTotp && first.hasTotp);
  let needsPassword = $state(false);
  let password = $state("");
  let busy = $state(false);
  let error = $state("");
  let secondsLeft = $state(60);
  let box = $state<HTMLDivElement>();

  const FOCUSABLE = 'button:not(:disabled), input:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])';
  const uid = `ag${Math.random().toString(36).slice(2, 8)}`;

  const title = $derived(
    prompt.kind === "access" ? `${prompt.agentLabel} wants to sign in` : prompt.kind === "consent" ? `${prompt.agentLabel} wants to see your logins` : "Confirm this fill",
  );
  const notice = $derived(prompt.kind === "access" ? (prompt.notices[origin] ?? "") : "");
  const SCOPES = [
    { value: "one_use", label: "One use" },
    { value: "fifteen_minutes", label: "15 minutes" },
    { value: "session", label: "Until Keylet locks" },
  ] as const;

  async function deny() {
    if (busy) return;
    password = "";
    // A prompt that has already ended is fine: either way it is gone.
    await agentPromptRespond(prompt.id, false).catch(() => {});
    endAgentPrompt(prompt.id);
  }

  async function allow() {
    if (busy || (needsPassword && !password)) return;
    busy = true;
    error = "";
    try {
      await agentPromptRespond(prompt.id, true, {
        ...(prompt.kind === "access" ? { origin, scope, totp } : {}),
        ...(needsPassword ? { password } : {}),
      });
      password = "";
      endAgentPrompt(prompt.id);
    } catch (e) {
      if (e instanceof ApiError && e.code === "password_required") {
        // Windows Hello isn't available or was declined: the master password confirms instead.
        needsPassword = true;
        error = "";
        queueMicrotask(() => box?.querySelector<HTMLElement>("input[type=password]")?.focus());
      } else if (e instanceof ApiError && e.code === "not_found") {
        // It ended while the person was deciding (timed out, the agent left, Keylet locked).
        endAgentPrompt(prompt.id);
      } else {
        error = e instanceof ApiError && e.code === "wrong_password" ? "That's not your master password." : friendly(e);
        password = "";
      }
    }
    busy = false;
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.stopPropagation();
      void deny();
    } else if (e.key === "Tab" && box) {
      const f = [...box.querySelectorAll<HTMLElement>(FOCUSABLE)];
      const first = f[0];
      const last = f[f.length - 1];
      if (!first || !last) return;
      if (e.shiftKey && document.activeElement === first) (e.preventDefault(), last.focus());
      else if (!e.shiftKey && document.activeElement === last) (e.preventDefault(), first.focus());
    }
  }

  onMount(() => {
    const tick = () => {
      secondsLeft = Math.max(0, Math.ceil((prompt.deadlineMs - Date.now()) / 1000));
      // The app denies it at the deadline and says so with `agent-prompt-end`; this only covers a missed event.
      if (secondsLeft === 0) setTimeout(() => endAgentPrompt(prompt.id), 1500);
    };
    tick();
    const t = setInterval(tick, 250);
    // Focus the dialog itself, never a button: nothing may be one stray keypress from an approval.
    box?.focus();
    return () => {
      clearInterval(t);
      password = "";
    };
  });
</script>

<div class="dialog-wrap">
  <div class="dialog agent-prompt" role="alertdialog" aria-modal="true" aria-labelledby="{uid}-t" aria-describedby="{uid}-d" tabindex="-1" bind:this={box} onkeydown={onKey}>
    <div class="ag-head">
      <span class="ag-icon" aria-hidden="true"><Icon name="keyview" size={22} /></span>
      <h1 id="{uid}-t" class="dlg-title">{title}</h1>
    </div>

    <div class="ag-body" id="{uid}-d">
      {#if prompt.kind === "access"}
        <dl class="ag-fields">
          <dt>Login</dt>
          <dd>{prompt.itemTitle}{prompt.username ? ` · ${prompt.username}` : ""}</dd>
          <dt>Website</dt>
          <dd>
            {#if prompt.origins.length > 1}
              <select class="field-in" aria-label="Website" bind:value={origin} disabled={busy}>
                {#each prompt.origins as o (o)}<option value={o}>{o}</option>{/each}
              </select>
            {:else}{origin}{/if}
          </dd>
        </dl>
        <div class="ag-scope">
          <Segmented label="Allow" options={SCOPES} value={scope} disabled={busy} onchoose={(v) => (scope = v as AgentScopeId)} />
        </div>
        {#if prompt.hasTotp}
          <label class="ag-check"><input type="checkbox" bind:checked={totp} disabled={busy} /> Also fill the one-time code</label>
        {/if}
        <div class="ag-quote">
          <span class="ag-q-label">Reason, as the agent wrote it</span>
          <q class="ag-q">{prompt.purpose}</q>
        </div>
        {#if prompt.clientName}
          <div class="ag-quote">
            <span class="ag-q-label">The agent calls itself</span>
            <q class="ag-q">{prompt.clientName}</q>
          </div>
        {/if}
        {#if notice}<p class="ag-notice">{notice}</p>{/if}
      {:else if prompt.kind === "consent"}
        <p class="ag-plain">It will see the title and website of every login, never a password or a full username.</p>
        {#if prompt.clientName}
          <div class="ag-quote">
            <span class="ag-q-label">The agent calls itself</span>
            <q class="ag-q">{prompt.clientName}</q>
          </div>
        {/if}
      {:else}
        <dl class="ag-fields">
          <dt>Login</dt>
          <dd>{prompt.itemTitle}</dd>
          <dt>Website</dt>
          <dd>{prompt.origin}</dd>
        </dl>
        <p class="ag-plain muted">{prompt.strictPromise}</p>
      {/if}

      {#if needsPassword}
        <div class="ag-pw">
          <label for="{uid}-pw">Master password</label>
          <!-- Enter here sends the password you typed; no button is bound to Enter. -->
          <input id="{uid}-pw" class="field-in" type="password" autocomplete="current-password" bind:value={password} disabled={busy}
            onkeydown={(e) => { if (e.key === "Enter") { e.preventDefault(); void allow(); } }} />
        </div>
      {/if}
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
    </div>

    <div class="ag-foot">
      <span class="ag-count muted" aria-live="off">Closes in {secondsLeft} s</span>
      <div class="ag-actions">
        <button type="button" class="secondary" disabled={busy} onclick={deny}>Deny</button>
        <button type="button" class="primary" disabled={busy || (needsPassword && !password)} onclick={allow}>{needsPassword ? "Allow with password" : "Allow…"}</button>
      </div>
    </div>
  </div>
</div>
