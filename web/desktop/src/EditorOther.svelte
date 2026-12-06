<script lang="ts">
  // The editor of a secure note, a card, an identity and an SSH key (the login has its own, Editor.svelte).
  // A secret the item already holds stays "Unchanged" unless it is typed over or removed; nothing secret is
  // sent to the page by opening an editor.
  import { onMount } from "svelte";
  import { ApiError, addOther, sshKeyGenerate, sshKeyImport, updateOther, type ItemDetail, type ItemKind, type OtherDraft } from "./api.ts";
  import { BRANDS, kindInfo, luhnValid } from "./kinds.ts";
  import { friendly } from "./store.ts";
  import SecretInput from "./SecretInput.svelte";

  let { kind, item, onsaved, oncancel }: {
    kind: Exclude<ItemKind, "login">; item: ItemDetail | null; onsaved: (d: ItemDetail) => void; oncancel: () => void;
  } = $props();

  // Captured once: the editor is remounted for every new target.
  // svelte-ignore state_referenced_locally
  const start = item;
  const info = $derived(kindInfo(kind));
  const card = start?.card;
  const idn = start?.identity;
  const ssh = start?.ssh;

  let title = $state(start?.title ?? "");
  let notes = $state(start?.notes ?? "");
  let busy = $state(false);
  let error = $state("");
  let titleEl = $state<HTMLInputElement>();

  // card
  let holder = $state(card?.holder ?? "");
  let brand = $state(card?.brand ?? "");
  let number = $state("");
  let numberTouched = $state(false);
  let month = $state<string>(card?.expiryMonth ? String(card.expiryMonth) : "");
  let year = $state<string>(card?.expiryYear ? String(card.expiryYear) : "");
  let code = $state("");
  let codeTouched = $state(false);
  const badNumber = $derived(numberTouched && number.replace(/[\s-]/g, "").length >= 12 && !luhnValid(number));

  // identity
  let f = $state({
    nameTitle: idn?.nameTitle ?? "", firstName: idn?.firstName ?? "", middleName: idn?.middleName ?? "", lastName: idn?.lastName ?? "",
    company: idn?.company ?? "", email: idn?.email ?? "", phone: idn?.phone ?? "", username: idn?.username ?? "",
    address1: idn?.address1 ?? "", address2: idn?.address2 ?? "", address3: idn?.address3 ?? "",
    city: idn?.city ?? "", region: idn?.region ?? "", postalCode: idn?.postalCode ?? "", country: idn?.country ?? "",
  });
  let nationalId = $state("");
  let nationalIdTouched = $state(false);
  let passport = $state("");
  let passportTouched = $state(false);
  let license = $state("");
  let licenseTouched = $state(false);

  // ssh
  let sshComment = $state(ssh?.comment ?? "");
  let how = $state<"generate" | "import">("generate");
  let privateKey = $state("");
  let passphrase = $state("");
  let needPassphrase = $state(false);

  const canSave = $derived(title.trim().length > 0 && !busy && (start || kind !== "sshKey" || how === "generate" || privateKey.trim().length > 0));

  onMount(() => titleEl?.focus());

  function draft(): OtherDraft {
    const t = title.trim();
    if (kind === "note") return { kind: "note", title: t, body: notes };
    if (kind === "card") {
      const d: OtherDraft = {
        kind: "card", title: t, holder: holder.trim(), brand, notes,
        expiryMonth: month ? Number(month) : null, expiryYear: year.trim() ? Number(year) : null,
      };
      if (numberTouched) d.number = number.replace(/[\s-]/g, "");
      if (codeTouched) d.code = code.trim();
      return d;
    }
    if (kind === "identity") {
      const d: OtherDraft = { kind: "identity", title: t, notes };
      for (const [k, v] of Object.entries(f)) (d as Record<string, unknown>)[k] = v.trim();
      if (nationalIdTouched) d.nationalId = nationalId.trim();
      if (passportTouched) d.passport = passport.trim();
      if (licenseTouched) d.license = license.trim();
      return d;
    }
    return { kind: "sshKey", title: t, notes, comment: sshComment.trim() };
  }
  async function save(e: Event) {
    e.preventDefault();
    if (!canSave) return;
    busy = true;
    error = "";
    try {
      let saved: ItemDetail;
      if (!start && kind === "sshKey") {
        if (how === "generate") saved = await sshKeyGenerate(title.trim(), sshComment.trim() || undefined);
        else saved = await sshKeyImport(title.trim(), privateKey, passphrase || undefined, sshComment.trim() || undefined);
      } else {
        saved = start ? await updateOther(start.id, draft()) : await addOther(draft());
      }
      // Nothing secret stays in the page once saved.
      number = code = nationalId = passport = license = privateKey = passphrase = "";
      onsaved(saved);
    } catch (err) {
      if (err instanceof ApiError && err.code === "ssh_passphrase_required") {
        needPassphrase = true;
        error = "";
      } else {
        error = friendly(err);
        if (err instanceof ApiError && err.code === "ssh_wrong_passphrase") needPassphrase = true;
      }
      busy = false;
    }
  }
  async function pickFile(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    try {
      privateKey = await file.text();
      if (!title.trim()) title = file.name.replace(/\.[^.]+$/, "");
      needPassphrase = false;
    } catch {
      error = "Couldn't read that file.";
    }
    input.value = "";
  }
  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape" && !document.querySelector("[role=dialog]")) oncancel();
  }
  const YEARS_AHEAD = 20;
  const thisYear = new Date().getFullYear();
</script>

<svelte:window onkeydown={onKey} />

<form class="detail editor" aria-label="{start ? 'Edit' : 'New'} {info.label.toLowerCase()}" onsubmit={save}>
  <header class="d-head">
    <h2 class="dlg-title grow">{start ? "Edit" : "New"} {info.label.toLowerCase()}</h2>
    <button class="secondary" type="button" onclick={oncancel}>Cancel</button>
    <button class="primary" type="submit" disabled={!canSave}>{!start && kind === "sshKey" ? (how === "generate" ? "Generate" : "Import") : "Save"}</button>
  </header>
  {#if error}<p class="notice" role="alert">{error}</p>{/if}
  <div class="e-grid">
    <label for="e-title">Title</label>
    <input id="e-title" class="field-in" type="text" bind:this={titleEl} bind:value={title} autocomplete="off" />

    {#if kind === "note"}
      <label for="e-body">Text</label>
      <textarea id="e-body" class="field-in area note-area" rows="12" bind:value={notes} spellcheck="true"></textarea>
    {:else if kind === "card"}
      <label for="e-holder">Cardholder</label>
      <input id="e-holder" class="field-in" type="text" bind:value={holder} autocomplete="off" />

      <SecretInput id="e-number" label="Number" bind:value={number} bind:touched={numberTouched} has={!!card?.hasNumber} itemId={start?.id ?? null} field="cardnumber" inputmode="numeric" onerror={(m) => (error = m)} />

      <label for="e-brand">Brand</label>
      <div class="e-pw">
        <select id="e-brand" class="field-in" bind:value={brand}>
          <option value="">Detect from the number</option>
          {#each BRANDS as b (b)}<option value={b}>{b}</option>{/each}
        </select>
        {#if badNumber}<p class="muted e-warn">This number doesn't look like a valid card number. You can still save it.</p>{/if}
      </div>

      <label for="e-month">Expires</label>
      <div class="e-pw-row e-expiry">
        <select id="e-month" class="field-in" bind:value={month} aria-label="Expiry month">
          <option value="">Month</option>
          {#each Array.from({ length: 12 }, (_, i) => i + 1) as m (m)}<option value={String(m)}>{String(m).padStart(2, "0")}</option>{/each}
        </select>
        <input id="e-year" class="field-in" type="text" inputmode="numeric" maxlength="4" placeholder={String(thisYear + 3)} bind:value={year} aria-label="Expiry year" autocomplete="off" list="e-years" />
        <datalist id="e-years">{#each Array.from({ length: YEARS_AHEAD }, (_, i) => thisYear + i) as y (y)}<option value={String(y)}></option>{/each}</datalist>
      </div>

      <SecretInput id="e-code" label="Security code" bind:value={code} bind:touched={codeTouched} has={!!card?.hasCode} itemId={start?.id ?? null} field="cardcode" inputmode="numeric" onerror={(m) => (error = m)} />

      <label for="e-notes">Notes</label>
      <textarea id="e-notes" class="field-in area" rows="3" bind:value={notes}></textarea>
    {:else if kind === "identity"}
      <label for="e-nt">Name</label>
      <div class="e-names">
        <input id="e-nt" class="field-in" type="text" bind:value={f.nameTitle} placeholder="Mr, Ms…" aria-label="Name title" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.firstName} placeholder="First" aria-label="First name" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.middleName} placeholder="Middle" aria-label="Middle name" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.lastName} placeholder="Last" aria-label="Last name" autocomplete="off" />
      </div>
      <label for="e-company">Company</label>
      <input id="e-company" class="field-in" type="text" bind:value={f.company} autocomplete="off" />
      <label for="e-email">Email</label>
      <input id="e-email" class="field-in" type="text" inputmode="email" bind:value={f.email} autocomplete="off" autocapitalize="off" spellcheck="false" />
      <label for="e-phone">Phone</label>
      <input id="e-phone" class="field-in" type="text" inputmode="tel" bind:value={f.phone} autocomplete="off" />
      <label for="e-username">Username</label>
      <input id="e-username" class="field-in" type="text" bind:value={f.username} autocomplete="off" autocapitalize="off" spellcheck="false" />
      <label for="e-a1">Address</label>
      <div class="e-names e-address">
        <input id="e-a1" class="field-in wide" type="text" bind:value={f.address1} aria-label="Address line 1" autocomplete="off" />
        <input class="field-in wide" type="text" bind:value={f.address2} aria-label="Address line 2" autocomplete="off" />
        <input class="field-in wide" type="text" bind:value={f.address3} aria-label="Address line 3" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.city} placeholder="City" aria-label="City" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.region} placeholder="State or region" aria-label="State or region" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.postalCode} placeholder="Postal code" aria-label="Postal code" autocomplete="off" />
        <input class="field-in" type="text" bind:value={f.country} placeholder="Country" aria-label="Country" autocomplete="off" />
      </div>
      <SecretInput id="e-nid" label="National ID" bind:value={nationalId} bind:touched={nationalIdTouched} has={!!idn?.hasNationalId} itemId={start?.id ?? null} field="nationalid" onerror={(m) => (error = m)} />
      <SecretInput id="e-passport" label="Passport" bind:value={passport} bind:touched={passportTouched} has={!!idn?.hasPassport} itemId={start?.id ?? null} field="passport" onerror={(m) => (error = m)} />
      <SecretInput id="e-license" label="Licence" bind:value={license} bind:touched={licenseTouched} has={!!idn?.hasLicense} itemId={start?.id ?? null} field="license" onerror={(m) => (error = m)} />
      <label for="e-notes">Notes</label>
      <textarea id="e-notes" class="field-in area" rows="3" bind:value={notes}></textarea>
    {:else if start}
      <!-- An SSH key's key never changes: import a new one instead. -->
      <label for="e-comment">Comment</label>
      <input id="e-comment" class="field-in" type="text" bind:value={sshComment} autocomplete="off" spellcheck="false" />
      <label for="e-notes">Notes</label>
      <textarea id="e-notes" class="field-in area" rows="4" bind:value={notes}></textarea>
    {:else}
      <p class="legend" id="e-how-l">Key</p>
      <div class="seg e-how" role="radiogroup" aria-labelledby="e-how-l">
        <button type="button" role="radio" aria-checked={how === "generate"} class:on={how === "generate"} onclick={() => (how = "generate")}>Generate a new key</button>
        <button type="button" role="radio" aria-checked={how === "import"} class:on={how === "import"} onclick={() => (how = "import")}>Import a key</button>
      </div>
      <label for="e-comment">Comment</label>
      <input id="e-comment" class="field-in" type="text" bind:value={sshComment} autocomplete="off" spellcheck="false" placeholder="you@laptop" />
      {#if how === "generate"}
        <p class="muted e-span">Keylet makes an ed25519 key. The private key stays in your vault: copy it when you need it, after you confirm it's you.</p>
      {:else}
        <label for="e-key">Private key</label>
        <div class="e-pw">
          <textarea id="e-key" class="field-in area mono-area" rows="6" bind:value={privateKey} spellcheck="false" autocomplete="off" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
          <div class="e-pw-meta"><label class="link file-pick">Choose a file…<input type="file" class="sr-only" onchange={pickFile} /></label></div>
        </div>
        {#if needPassphrase}
          <label for="e-pass">Passphrase</label>
          <div class="e-pw">
            <input id="e-pass" class="field-in" type="password" bind:value={passphrase} autocomplete="off" />
            <p class="muted">This key is protected. Enter its passphrase to import it.</p>
          </div>
        {/if}
      {/if}
    {/if}
  </div>
</form>
