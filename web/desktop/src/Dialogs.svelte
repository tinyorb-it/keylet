<script module lang="ts">
  export type Kind = "change" | "kit" | "chain-kit" | "import" | "export" | "confirm-empty" | "lock-all" | "earlier" | "unknown";
</script>

<script lang="ts">
  import { open, save } from "@tauri-apps/plugin-dialog";
  import {
    ApiError, chainKitBegin, chainKitCancel, chainKitCommit, changePassword, copySecret, answerUnknownInvitees, removeUnknownInvitee, openInviteEarlier, estimateStrength, exportVault, importBegin, importCommit, lockAllDevices, recoveryBegin, recoveryCancel, recoveryCommit,
    type ExportReport, type ImportPreview, type ImportResult, type RecoveryKit, type Strength,
  } from "./api.ts";
  import { friendly } from "./store.ts";
  import { earlierDismissed, passwordChangeSuggested, protection, refreshProtection } from "./protectionState.ts";
  import { TEXT, unknownAddedBy, unknownName } from "./protection.ts";
  import { LOCK_ALL_BODY } from "./devices.ts";
  import Icon from "./Icon.svelte";
  import KitPrint from "./KitPrint.svelte";
  import Modal from "./Modal.svelte";
  import Reauth from "./Reauth.svelte";

  let { kind, onclose, onchanged, onempty, trashHasItems }: {
    kind: Kind; onclose: () => void; onchanged: () => void; onempty: (password?: string) => Promise<void>;
    /** Items in the Trash need the master password to be deleted for good (ADR 0010 R2); collections do not. */
    trashHasItems: boolean;
  } = $props();

  // ---- lock all devices (ADR 0008 section 2): no password; "Lock this device too" is on unless turned off.
  let includeSelf = $state(true);
  let lockMessage = $state("");
  async function doLockAll(e: Event) {
    e.preventDefault();
    if (busy) return;
    busy = true;
    error = "";
    try {
      const r = await lockAllDevices(includeSelf);
      lockMessage = r.message;
      // This device locks when the round that carries the request ends: the window changes by itself.
      busy = false;
    } catch (err) {
      error = friendly(err);
      busy = false;
    }
  }

  // ---- change master password
  let cur = $state("");
  let nw = $state("");
  let nw2 = $state("");
  let strength = $state<Strength | null>(null);
  let busy = $state(false);
  let error = $state("");
  let done = $state(false);
  let seq = 0;
  const canChange = $derived(!!cur && nw.length >= 8 && nw === nw2 && !busy);

  $effect(() => {
    const p = nw;
    const mine = ++seq;
    if (!p) return void (strength = null);
    void estimateStrength(p).then((s) => { if (mine === seq) strength = s; }).catch(() => {});
  });
  async function doChange(e: Event) {
    e.preventDefault();
    if (!canChange) return;
    busy = true;
    error = "";
    try {
      await changePassword(cur, nw);
      cur = nw = nw2 = "";
      done = true;
      passwordChangeSuggested.set(false);
      onchanged();
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }

  // ---- 3g (O1): an upgrade invite sealed under the master password used before. Neither password is kept here.
  let prev = $state("");
  const canEarlier = $derived(!!cur && !!prev && !busy);
  async function doEarlier(e: Event) {
    e.preventDefault();
    if (!canEarlier) return;
    busy = true;
    error = "";
    try {
      await openInviteEarlier(cur, prev);
      cur = prev = "";
      done = true;
      earlierDismissed.set(true);
      void refreshProtection();
      onchanged();
    } catch (err) {
      error = err instanceof ApiError && err.code === "wrong_password" ? TEXT.earlierWrong : friendly(err);
    }
    busy = false;
  }
  function putOffEarlier() {
    cur = prev = "";
    earlierDismissed.set(true);
    onclose();
  }

  // ---- F6: "Unknown device in this upgrade". No password. F6b: or "Remove this device" (master password).
  let unknownDone = $state<"joined" | "refused" | "removed" | null>(null);
  const unknown = $derived($protection?.status.unknownInvitees?.devices ?? []);
  const canRemoveUnknown = $derived($protection?.status.unknownInvitees?.canRemove ?? false);
  let removingUnknown = $state<string | null>(null);
  let upw = $state("");
  async function answerUnknown(join: boolean) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await answerUnknownInvitees(join);
      unknownDone = join ? "joined" : "refused";
      void refreshProtection();
      onchanged();
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }
  function askRemoveUnknown(id: string) {
    removingUnknown = id;
    upw = "";
    error = "";
  }
  function cancelRemoveUnknown() {
    removingUnknown = null;
    upw = "";
    error = "";
  }
  async function doRemoveUnknown(e: Event) {
    e.preventDefault();
    if (busy || !removingUnknown || !upw) return;
    busy = true;
    error = "";
    try {
      await removeUnknownInvitee(removingUnknown, upw);
      upw = "";
      removingUnknown = null;
      unknownDone = "removed";
      passwordChangeSuggested.set(true);
      void refreshProtection();
      onchanged();
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }

  // ---- recovery kit
  let kit = $state<RecoveryKit | null>(null);
  let kitCopied = $state(false);
  /** Set once the new key was written to the vault: only then does the old kit stop working. */
  let kitSaved = $state(false);
  /** The upgraded vault's own kit (ADR 0013 V6) rather than a replacement for the current one. */
  const chain = $derived(kind === "chain-kit");
  async function showKit(pw: string): Promise<boolean> {
    // A new key, held in memory by the core; the old kit still works until "I've saved it".
    kit = chain ? await chainKitBegin(pw) : await recoveryBegin(pw);
    return false;
  }
  async function commitKit() {
    if (busy) return;
    busy = true;
    error = "";
    try {
      if (chain) {
        await chainKitCommit();
        void refreshProtection();
      } else {
        await recoveryCommit();
      }
      kitSaved = true;
      kit = null;
      onchanged();
      onclose();
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }
  async function copyKit() {
    if (!kit) return;
    try {
      await copySecret(kit.key);
      kitCopied = true;
    } catch {
      error = "Couldn't copy. Select the key and copy it by hand.";
    }
  }
  /** Closing without "I've saved it" throws the new key away: the old kit is untouched. */
  function closeKit() {
    const pending = kit && !kitSaved;
    kit = null;
    if (pending) void (chain ? chainKitCancel() : recoveryCancel()).catch(() => {});
    onclose();
  }

  // ---- import
  let preview = $state<ImportPreview | null>(null);
  let result = $state<ImportResult | null>(null);
  let importPath = $state<string | null>(null);
  let importPw = $state("");
  let needPw = $state(false);
  async function pickImport() {
    error = "";
    try {
      const path = await open({ multiple: false, directory: false, title: "Import" });
      if (typeof path !== "string") return;
      importPath = path;
      importPw = "";
      needPw = false;
      await readImport();
    } catch (err) {
      error = friendly(err);
    }
  }
  /** Reads the chosen file; an encrypted one asks for its own password (not the master password). */
  async function readImport() {
    if (!importPath) return;
    busy = true;
    error = "";
    try {
      preview = await importBegin(importPath, needPw ? importPw : undefined);
      needPw = false;
      importPw = "";
    } catch (err) {
      if (err instanceof ApiError && (err.code === "archive_password_required" || err.code === "archive_wrong_password")) {
        needPw = true;
        // The first ask is not a mistake: only a wrong password shows the message.
        error = err.code === "archive_wrong_password" ? friendly(err) : "";
      } else {
        error = friendly(err);
      }
    }
    busy = false;
  }
  function submitImportPw(e: Event) {
    e.preventDefault();
    if (importPw && !busy) void readImport();
  }
  const nothingToImport = (p: ImportPreview) => p.counts.logins + p.counts.notes + p.counts.cards + p.counts.identities + p.counts.sshKeys + p.counts.collections === 0;
  async function commitImport() {
    if (!preview) return;
    busy = true;
    error = "";
    try {
      result = await importCommit(preview.importId);
      onchanged();
    } catch (err) {
      error = friendly(err);
    }
    busy = false;
  }

  // ---- export
  let exportPath = $state<string | null>(null);
  let exported = $state<ExportReport | null>(null);
  /** A .keylet file is encrypted; a CSV or JSON file holds everything in plain text. */
  const plainExport = $derived(!exportPath?.toLowerCase().endsWith(".keylet"));
  async function pickExport() {
    error = "";
    try {
      const p = await save({
        title: "Export",
        defaultPath: "keylet-export.csv",
        filters: [
          { name: "CSV: logins and secure notes", extensions: ["csv"] },
          { name: "Bitwarden JSON: every kind of item and collections", extensions: ["json"] },
          { name: "Keylet encrypted file: everything", extensions: ["keylet"] },
        ],
      });
      if (p) exportPath = p;
      else onclose();
    } catch (err) {
      error = friendly(err);
    }
  }
  async function doExport(pw: string): Promise<boolean> {
    if (!exportPath) return false;
    exported = await exportVault(exportPath, pw);
    return false;
  }
  $effect(() => {
    if (kind === "export" && exportPath === null && exported === null) void pickExport();
  });

  async function doEmpty() {
    busy = true;
    try {
      await onempty();
      onclose();
    } catch (err) {
      error = friendly(err);
      busy = false;
    }
  }
</script>

{#if kind === "lock-all"}
  <Modal title="Lock all your devices?" {onclose}>
    {#if lockMessage}
      <div class="mform">
        <p role="status">{lockMessage}</p>
        <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
      </div>
    {:else}
      <form class="mform" onsubmit={doLockAll}>
        <p class="muted">{LOCK_ALL_BODY}</p>
        <label class="check"><input type="checkbox" bind:checked={includeSelf} />Lock this device too</label>
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" type="button" onclick={onclose}>Cancel</button>
          <button class="primary" type="submit" disabled={busy}>Lock all devices</button>
        </div>
      </form>
    {/if}
  </Modal>
{:else if kind === "change"}
  <Modal title="Change master password" {onclose} admin>
    {#if done}
      <p>Your master password is changed. Other unlock methods on this computer were turned off, so turn them on again in Settings.</p>
      <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
    {:else}
      <form class="mform" onsubmit={doChange}>
        <label for="cp-cur">Current password</label>
        <input id="cp-cur" class="field-in" type="password" autocomplete="current-password" bind:value={cur} />
        <label for="cp-new">New password</label>
        <input id="cp-new" class="field-in" type="password" autocomplete="new-password" bind:value={nw} />
        {#if strength}<div class="meter" role="img" aria-label="Strength: {strength.label}"><span style="width:{(strength.score + 1) * 20}%"></span></div><p class="muted">{strength.label}. At least 8 characters.</p>{/if}
        <label for="cp-new2">Repeat new password</label>
        <input id="cp-new2" class="field-in" type="password" autocomplete="new-password" bind:value={nw2} />
        {#if nw2 && nw !== nw2}<p class="notice" role="alert">The passwords don't match.</p>{/if}
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" type="button" onclick={onclose}>Cancel</button>
          <button class="primary" type="submit" disabled={!canChange}>Change password</button>
        </div>
      </form>
    {/if}
  </Modal>
{:else if kind === "earlier"}
  <Modal title={TEXT.earlierTitle} {onclose} admin>
    {#if done}
      <p>{TEXT.earlierDone}</p>
      <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
    {:else}
      <form class="mform" onsubmit={doEarlier}>
        <p class="muted">{TEXT.earlierDetail}</p>
        <label for="ep-cur">{TEXT.earlierCurrentField}</label>
        <input id="ep-cur" class="field-in" type="password" autocomplete="current-password" bind:value={cur} />
        <label for="ep-prev">{TEXT.earlierPreviousField}</label>
        <input id="ep-prev" class="field-in" type="password" autocomplete="off" bind:value={prev} />
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" type="button" onclick={putOffEarlier}>{TEXT.notNow}</button>
          <button class="primary" type="submit" disabled={!canEarlier}>{TEXT.earlierSubmit}</button>
        </div>
      </form>
    {/if}
  </Modal>
{:else if kind === "unknown"}
  <Modal title={TEXT.unknownTitle} {onclose} admin>
    {#if unknownDone !== null}
      <p>{unknownDone === "joined" ? TEXT.unknownJoined : unknownDone === "refused" ? TEXT.unknownRefused : TEXT.unknownRemoved}</p>
      <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
    {:else if removingUnknown !== null}
      <form class="mform" onsubmit={doRemoveUnknown}>
        {#each unknown.filter((d) => d.deviceId === removingUnknown) as d (d.deviceId)}<strong>{unknownName(d)}</strong>{/each}
        <p class="muted">{TEXT.unknownRemoveDetail}</p>
        <label for="ur-pw">{TEXT.unknownRemoveField}</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="ur-pw" class="field-in" type="password" autocomplete="current-password" autofocus bind:value={upw} />
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" type="button" disabled={busy} onclick={cancelRemoveUnknown}>{TEXT.unknownRemoveCancel}</button>
          <button class="primary danger-fill" type="submit" disabled={busy || !upw}>{TEXT.unknownRemoveSubmit}</button>
        </div>
      </form>
    {:else}
      <p class="muted">{TEXT.unknownDetail}</p>
      <ul class="unknown-list" aria-label="Unknown devices" style="list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px;">
        {#each unknown as d (d.deviceId)}
          <li style="display: flex; flex-direction: column; gap: 2px;"><strong>{unknownName(d)}</strong><span class="muted">{unknownAddedBy(d)}</span>
            {#if canRemoveUnknown}<button class="secondary danger" type="button" style="align-self: flex-start; margin-top: 4px;" disabled={busy} onclick={() => askRemoveUnknown(d.deviceId)}>{TEXT.unknownRemove}</button>{/if}</li>
        {/each}
      </ul>
      <p class="muted">{TEXT.unknownSameAnswer}</p>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" type="button" disabled={busy} onclick={() => answerUnknown(false)}>{TEXT.unknownDontJoin}</button>
        <button class="primary" type="button" disabled={busy} onclick={() => answerUnknown(true)}>{TEXT.unknownContinue}</button>
      </div>
    {/if}
  </Modal>
{:else if kind === "kit" || kind === "chain-kit"}
  {#if !kit}
    {#if chain}
      <Reauth title={TEXT.newKitTitle} body="{TEXT.newKitDetail} Enter your master password to make it." action="Make new kit" {onclose} run={showKit} />
    {:else}
      <Reauth title="Make a new Recovery Kit" body="Enter your master password to make a new Recovery Key. Your current kit keeps working until you've saved the new one." action="Make new kit" {onclose} run={showKit} />
    {/if}
  {:else}
    <Modal title="New Recovery Kit" onclose={closeKit}>
      <div class="mform">
        {#if chain}
          <p class="muted">Save this key somewhere safe and offline, then press “I've saved it”. It opens your upgraded vault if you forget your master password. This key is not stored anywhere else, so it can't be shown again.</p>
        {:else}
          <p class="muted">Save this key somewhere safe and offline, then press “I've saved it”. Until you do, your old Recovery Kit still works. After that, it stops working. This key is not stored anywhere else, so it can't be shown again.</p>
        {/if}
        <p class="kit" aria-label="Recovery Key">{kit.key}</p>
        <KitPrint keyText={kit.key} vaultId={kit.vaultId} />
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" onclick={copyKit}><Icon name={kitCopied ? "check" : "copy"} />{kitCopied ? "Copied" : "Copy"}</button>
          <button class="secondary" onclick={closeKit} disabled={busy}>Cancel</button>
          <button class="primary" onclick={commitKit} disabled={busy}>I've saved it</button>
        </div>
      </div>
    </Modal>
  {/if}
{:else if kind === "import"}
  <Modal title="Import" {onclose}>
    <div class="mform">
      {#if result}
        <p>{result.summary}</p>
        {#each result.notes as n}<p class="muted">{n}</p>{/each}
        <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
      {:else if preview}
        <p>Found <strong>{preview.summary}</strong> in a {preview.source} file{preview.duplicates ? `, ${preview.duplicates} already in Keylet` : ""}.</p>
        {#each preview.warnings as w}<p class="muted">{w}</p>{/each}
        <p class="muted">Delete the file after importing. It holds your secrets as plain text.</p>
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" onclick={onclose}>Cancel</button>
          <button class="primary" onclick={commitImport} disabled={busy || nothingToImport(preview)}>Import</button>
        </div>
      {:else if needPw}
        <form class="mform" onsubmit={submitImportPw}>
          <p class="muted">This file is encrypted. Enter the password it was exported with. This is not your Keylet master password.</p>
          <label for="imp-pw">File password</label>
          <input id="imp-pw" class="field-in" type="password" autocomplete="off" bind:value={importPw} />
          {#if error}<p class="notice" role="alert">{error}</p>{/if}
          <div class="confirm-actions">
            <button class="secondary" type="button" onclick={onclose}>Cancel</button>
            <button class="primary" type="submit" disabled={!importPw || busy}>Open file</button>
          </div>
        </form>
      {:else}
        <p class="muted">Choose a file exported from another password manager, such as a CSV from your browser, 1Password or Bitwarden, or a file Keylet exported.</p>
        {#if error}<p class="notice" role="alert">{error}</p>{/if}
        <div class="confirm-actions">
          <button class="secondary" onclick={onclose}>Cancel</button>
          <button class="primary" onclick={pickImport} disabled={busy}>Choose file…</button>
        </div>
      {/if}
    </div>
  </Modal>
{:else if kind === "export"}
  {#if exported !== null}
    <Modal title="Export" {onclose}>
      <div class="mform">
        <p>{exported.summary}</p>
        {#if exported.leftOut}<p class="muted">{exported.leftOut}</p>{/if}
        {#if plainExport}<p class="notice">That file holds your secrets as plain text. Keep it safe and delete it when you're done.</p>{/if}
        <div class="confirm-actions"><button class="primary" onclick={onclose}>Done</button></div>
      </div>
    </Modal>
  {:else if exportPath}
    <Reauth title="Export" body={plainExport ? "The file will hold your passwords and other secrets as plain text. Enter your master password to continue." : "The file is encrypted with your master password. Enter it to continue."} action="Export" {onclose} run={doExport} />
  {:else if error}
    <Modal title="Export" {onclose}><p class="notice" role="alert">{error}</p></Modal>
  {/if}
{:else if kind === "confirm-empty" && trashHasItems}
  <Reauth title="Empty Trash" body="Everything in the Trash is deleted for good, on every device: items with their history, and collections. This can't be undone. Enter your master password to confirm." action="Empty Trash" {onclose} run={(pw) => onempty(pw)} />
{:else if kind === "confirm-empty"}
  <Modal title="Empty Trash" {onclose}>
    <div class="mform">
      <p>Everything in the Trash is deleted for good: items and collections. This can't be undone.</p>
      {#if error}<p class="notice" role="alert">{error}</p>{/if}
      <div class="confirm-actions">
        <button class="secondary" onclick={onclose}>Cancel</button>
        <button class="primary danger-fill" onclick={doEmpty} disabled={busy}>Empty Trash</button>
      </div>
    </div>
  </Modal>
{/if}
