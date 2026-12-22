; Tauri NSIS hooks (tauri.conf.json > bundle > windows > nsis > installerHooks).
; The sparse package gives keylet.exe package identity for the Windows passkey plugin (ADR 0007 section 7).
; It is only registered when a signed keylet-sparse.msix was bundled (see tauri.sparse.conf.json).
; Without one, installation skips this step silently.

!macro NSIS_HOOK_POSTINSTALL
  ${If} ${FileExists} "$INSTDIR\keylet-sparse.msix"
    nsExec::Exec 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { Add-AppxPackage -Path ''$INSTDIR\keylet-sparse.msix'' -ExternalLocation ''$INSTDIR'' -ErrorAction Stop } catch { }; exit 0"'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Always try to remove it, and ignore failure (it may never have been registered).
  nsExec::Exec 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { Get-AppxPackage app.keylet.Keylet | Remove-AppxPackage -ErrorAction Stop } catch { }; exit 0"'
  Pop $0
  ; The browser connection the app registers at every start (keylet-platform nmhost.rs). The vault,
  ; its keys and the settings stay: uninstalling never deletes the user's data.
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\app.keylet.nm"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\app.keylet.nm"
  DeleteRegKey HKCU "Software\Chromium\NativeMessagingHosts\app.keylet.nm"
  DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.keylet.nm"
  Delete "$LOCALAPPDATA\Keylet\app.keylet.nm.json"
!macroend
