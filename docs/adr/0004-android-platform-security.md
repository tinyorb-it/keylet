# ADR 0004 — Android platform security

**Status:** Accepted (2026-11-18). **Scope:** the Android app (PLAN 6.1 to 6.2). It refines CRYPTO §5.2 (biometric wrap) and §5.4 (device keys at rest) for Android. Opus decision.

## 1. Biometric unlock wraps the Local Unlock Key (LUK), not VK ‖ epoch
**Decision.** A Keystore AES-256-GCM key wraps this device's LUK (CRYPTO §5.1). Biometric unlock then unwraps `wrap_pw` with it, which is the password path without Argon2.
- **Key** `keylet.bio.v1`: `PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, GCM, no padding, randomized IVs.
  - `setUserAuthenticationRequired(true)` with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`. Each use needs a Class 3 biometric, with no device-PIN fallback.
  - `setInvalidatedByBiometricEnrollment(true)` and `setUnlockedDeviceRequired(true)`.
  - StrongBox when `FEATURE_STRONGBOX_KEYSTORE` is present, falling back to the TEE on `StrongBoxUnavailableException`.
  - The key is used only through `BiometricPrompt.CryptoObject(cipher)`.
- **Blob** `noBackupFilesDir/vault/bio-v1.bin` = `0x01 ‖ iv[12] ‖ GCM(LUK)[48]`, with AAD `"keylet/v1/android-bio" ‖ vault_id`.
- **Core API** (keylet-ffi): `KeyletVault.unlockSecret()` (unlocked only) and `KeyletVault.unlockWithSecret(secret, deviceKeys)`. A stale secret gives `WrongPassword`. A vault that still needs migration gives `PasswordRequired`, because migration needs MKey.
- **Turning it on:** Settings → the master password is re-checked (`verifyPassword`) → a prompt to encrypt → the blob is written. The LUK `ByteArray` is zero-filled right after use, on both wrap and unwrap.
- **Falls back to the password once,** and deletes the key and blob, when:
  - `KeyPermanentlyInvalidatedException` (a new fingerprint was enrolled)
  - the key is missing, or GCM fails
  - the core returns `WrongPassword` (the master password changed here or on another device, so the LUK changed)
  - the core returns `PasswordRequired`
  After the password unlock, the app offers to turn biometric unlock back on (one prompt).
- **The master password is still asked:**
  - at least every 14 days (timestamp of the last password unlock), so it isn't forgotten
  - for Change Password, Recovery Kit rotation and turning biometrics on (biometric unlock does not open the 120 s recent-auth window)
  - after a biometric lockout
- **Why LUK and not VK ‖ epoch:**
  1. An unlocked core needs LUK to re-wrap `wrap_pw` when an epoch switch arrives by sync (ADR 0003, epoch switch). An unlock from VK alone would leave the core unable to do that.
  2. LUK survives VK rotation, so the app never has to re-wrap after a device removal.
  3. LUK cannot produce MKey, so it cannot produce AWK either: adding or removing devices still needs the master password (THREAT_MODEL §5.2).
  4. Nothing password-shaped is stored, so a Keystore compromise does not reveal a password the user may have reused elsewhere.
  - **Cost:** a password change (on any device) makes the wrap stale, so the user types the password once. CRYPTO §5.3's "the biometric wrap stays valid" therefore does not hold on Android.
- **Residual:**
  - LUK crosses the FFI as bytes, and the master password crosses it as a `String` that cannot be zeroed, as on Apple.
  - Anyone holding the unlocked phone and the owner's finger can unlock. That is the same as any biometric.

## 2. Device keys at rest (CRYPTO §5.4)
- **Key** `keylet.dk.v1`: Keystore AES-256-GCM with no user authentication, because sync and pairing need it while the vault is locked. StrongBox when available.
- **Blob** `noBackupFilesDir/vault/device-keys-v1.bin` = `0x01 ‖ iv ‖ GCM(generate_device_keys())`, with AAD `"keylet/v1/android-dk"`.
- **Availability:** the blob lives in credential-encrypted storage, so it can only be read after first unlock. The Keystore key never leaves the device, which gives "after first unlock, this device only".
- **With no blob,** the app makes keys and saves them.
- **With a blob it can't open** (a transient Keystore error, or the key was lost), the blob is never overwritten. The session gets throwaway keys, the core opens the vault read-only, and the next unlock tries again.

## 3. No backups, no device transfer
`android:allowBackup="false"`, `android:fullBackupContent="false"`, and `dataExtractionRules` that exclude every domain for both `cloud-backup` and `device-transfer`. The vault, salts and `wrap_pw` live in `noBackupFilesDir`.
- **Why:** a backed-up vault file would put a password-derived wrap on Google's servers, and that wrap can be brute-forced offline. CRYPTO §1 rule 1 forbids that.
- **New devices:** they join by pairing (6.3) or the Recovery Kit.

## 4. Exported components
- The launcher activity is the only exported activity.
- The Credential Manager provider service (`BIND_CREDENTIAL_PROVIDER_SERVICE`) and the AutofillService (`BIND_AUTOFILL_SERVICE`) are exported but guarded by those system-only permissions.
- No exported content providers, no broadcast receivers and no deep links.
  - The library-added `ProfileInstallReceiver` is removed in the manifest.
  - `androidx.startup`'s `InitializationProvider` stays, because it is not exported and it starts ProcessLifecycle for auto-lock.
- Debug launch options (vault path, demo seed, allow screenshots) are read from intent extras **only when `BuildConfig.DEBUG`**.
- No `INTERNET` permission until sync lands (6.3).

## 5. Clipboard
- Copies are `ClipData` with `ClipDescription.EXTRA_IS_SENSITIVE = true` (the same key name is set below API 33). That hides the preview and keeps the copy out of keyboard clipboard history.
- **Auto-clear** after the chosen delay (30 s / 90 s / never, default 90 s, as on Apple), from an app-scoped coroutine.
  - When it fires, `clearPrimaryClip()` runs, unless the clip description is readable and shows a different timestamp (someone copied something else since).
  - If the description is unreadable (the app is in the background), it clears anyway.
- **Residual:** if the process dies, nothing clears it. Android 13+ then clears it after 1 hour.

## 6. Screen, recents and overlays
- `FLAG_SECURE` is set on the single activity's window for its whole life: lock, onboarding and the Recovery Kit included. It also covers screen recording and casting.
- Also set: `setRecentsScreenshotEnabled(false)` (API 33+), `setHideOverlayWindows(true)` (API 31+, with the `HIDE_OVERLAY_WINDOWS` permission) and `filterTouchesWhenObscured`.
- **Debug only:** the `allowScreenshots` extra drops `FLAG_SECURE`, so the emulator can be screenshotted.
- Password fields use `PasswordVisualTransformation`, the `password()` semantics and `KeyboardType.Password`.

## 7. Locking and back-off
- **Auto-lock** (1 / 5 / 15 / 60 min, default 15, as on Apple):
  - on `ON_STOP`, the vault locks at once when the setting is ≤ 1 min. Otherwise a timer locks it after the setting.
  - on `ON_START`, elapsed time is re-checked on the monotonic clock.
  - while in the foreground, it locks when idle, as on Apple.
- **Unlock back-off** matches Apple: 4 free attempts, then `min(900 s, 5 s · 2^(n−5))`, and core `TooManyAttempts` only extends it. Unlike Apple, the failure count and lock-out end are persisted (`SharedPreferences`, excluded from backup), so killing the app doesn't reset them.

## 8. Credential Manager provider and AutofillService (PLAN 6.2, passwords)
- **Web origins come only from verified browsers.**
  - Credential Manager: `CallingAppInfo.getOrigin(allowlist)` is checked against a bundled snapshot of Google's privileged-browser list (package plus signing-cert SHA-256).
  - Autofill: a `webDomain` in the `AssistStructure` counts only when the requesting package is on the same list and its signing certificate matches. Otherwise any app could set `webDomain` on its own views and phish web logins.
  - An unverified caller is treated as a native app.
  - The snapshot (`app/src/main/res/raw/privileged_browsers.json`, from `gstatic.com/gpm-passkeys-privileged-apps/apps.json`, 2026-11-19) keeps only `"build":"release"` signatures. `userdebug` builds use the public AOSP test key.
  - It also leaves out builds whose signing keys may be public or shared:
    - debug builds
    - `.local`, `.corp` and reference builds
    - AOSP `com.android.browser`
- **Native apps match only an exact `androidapp://<package>` URL on the login.** There are no package-to-domain heuristics.
  - The core's `matches_for_host` is only a prefilter, because it strips schemes, so a package named `accounts.google.com` would hit `https://accounts.google.com`.
  - Every candidate is re-checked on the Kotlin side with the core's host rule (exact host, or the same host ignoring a leading `www.`):
    - web origins against `http(s)` URLs only
    - apps against `androidapp://` URLs only
  - Residual: an impostor app installed under the package name of a real app that isn't installed. Pinning the signing certificate is future work.
- **Locked vault:** only an "Unlock Keylet" entry is returned (Credential Manager `AuthenticationAction`, Autofill authentication `IntentSender`), and no titles or usernames leak.
  - Unlocking happens in a non-exported, `FLAG_SECURE` activity on the same `AppModel`. Biometrics are allowed.
- **Unlocked vault:**
  - Entries show title and username only.
  - A password reaches the system only in the response for the entry the user picked (Credential Manager), or inside datasets the system holds until the user picks one (Autofill).
- **Keylet's own screens** set `importantForAutofill = noExcludeDescendants` on the window. No autofill service (Google's included) sees or offers to save the master password or vault fields.
- **Deferred:**
  - autofill save prompts
  - passkeys, which wait for PLAN 1.4 (`keylet-passkey` plus a passkey item type in the shared vault schema) so Apple and Android share one format
