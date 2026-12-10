# Windows sparse package (passkey plugin)

Windows only lets an app register as a passkey plugin if it has package identity. The sparse
package in `AppxManifest.xml` gives the unpackaged `keylet.exe` that identity (`uap10:AllowExternalContent`).
The plugin CLSID `1c72f149-f100-43dc-bda1-456571a0f97a` must match `PLUGIN_CLSID` in
`core/keylet-platform/src/win_passkey/mod.rs`. The manifest's passkey extension markup is
marked UNVERIFIED in the file; check it on Windows 11 build 26100 or later.

## Try it with a self-signed certificate (developer mode)
Run in PowerShell. Developer mode must be on (Settings > System > For developers).

```powershell
# 1. Self-signed cert whose subject matches Identity/@Publisher in the manifest.
$cert = New-SelfSignedCertificate -Type Custom -Subject "CN=Keylet Dev" -KeyUsage DigitalSignature `
  -FriendlyName "Keylet dev" -CertStoreLocation Cert:\CurrentUser\My `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
# Trust it (needs an elevated shell once).
Export-Certificate -Cert $cert -FilePath keylet-dev.cer
Import-Certificate -FilePath keylet-dev.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople

# 2. Build the sparse package next to keylet.exe (the install folder is the external location).
#    Put Assets\*.png (StoreLogo, Square44x44Logo, Square150x150Logo) beside the manifest first.
makeappx pack /d . /p keylet-sparse.msix /nv
signtool sign /fd SHA256 /a /f keylet-dev.pfx keylet-sparse.msix   # or /sha1 <thumbprint>

# 3. Register it, pointing at the folder that holds keylet.exe.
Add-AppxPackage -Path .\keylet-sparse.msix -ExternalLocation "C:\path\to\keylet-install-folder"
```

Then start Keylet and turn on the Windows passkey option. The app calls
`win_passkey::register::add_authenticator`, and Keylet appears under
Settings > Accounts > Passkeys > Advanced options.

Remove it with `Get-AppxPackage app.keylet.Keylet | Remove-AppxPackage`.

A shipped build needs a real code-signing certificate (ADR 0007 §7).
