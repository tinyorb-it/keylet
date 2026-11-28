<script lang="ts">
  // A printable Recovery Kit. The sheet is hidden on screen; when printing, only it is shown
  // (see `.kit-print` in app.css). Windows' print dialog also offers "Microsoft Print to PDF".
  import Icon from "./Icon.svelte";

  let { keyText, vaultId = "" }: { keyText: string; vaultId?: string } = $props();
  const date = new Date().toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
</script>

<button class="secondary" type="button" onclick={() => window.print()}><Icon name="shield" />Print or save as PDF</button>

<div class="kit-print" aria-hidden="true">
  <h1>Keylet Recovery Kit</h1>
  <p class="kp-date">Made on {date}{vaultId ? ` · Vault ${vaultId.slice(0, 8)}` : ""}</p>
  <p>If you forget your master password, this Recovery Key is the only way back into your Keylet vault. Nobody else can reset it for you.</p>
  <p class="kp-key">{keyText}</p>
  <ul>
    <li>Keep this page somewhere safe and offline, like with your passport.</li>
    <li>Anyone who has this key and your vault can open it. Don't photograph it or store it in email or the cloud.</li>
    <li>To use it: open Keylet, choose “Forgot password?”, type this key and a new master password.</li>
    <li>Making a new Recovery Kit in Settings › Vault stops this one from working.</li>
  </ul>
</div>
