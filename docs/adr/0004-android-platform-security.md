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
- **Post-quantum seeds** (ADR 0013 C10): one blob per seed and vault, `noBackupFilesDir/vault/pq-<slot>-<vault id>.bin` = `0x01 ‖ iv ‖ GCM(seed[32])`, sealed by the same Keystore key, AAD `"keylet/v1/android-pq/<slot>/<vault id>"`, so a blob moved to another slot or vault doesn't open. A full slot is never overwritten; a blob that doesn't open is an error, never "empty". Every open hands this store to the core before unlock or recovery, and wiping the vault deletes both seeds. The store counts as a real keystore: the wrapping key is made in and never leaves Android Keystore (StrongBox or TEE; on a device with neither, the Keystore process).

## 3. No backups, no device transfer
`android:allowBackup="false"`, `android:fullBackupContent="false"`, and `dataExtractionRules` that exclude every domain for both `cloud-backup` and `device-transfer`. The vault, salts and `wrap_pw` live in `noBackupFilesDir`.
- **Why:** a backed-up vault file would put a password-derived wrap on Google's servers, and that wrap can be brute-forced offline. CRYPTO §1 rule 1 forbids that.
- **New devices:** they join by pairing (§9) or the Recovery Kit.

## 4. Exported components
- The launcher activity is the only exported activity.
- The Credential Manager provider service (`BIND_CREDENTIAL_PROVIDER_SERVICE`) and the AutofillService (`BIND_AUTOFILL_SERVICE`) are exported but guarded by those system-only permissions.
- No exported content providers, no broadcast receivers and no deep links.
  - The library-added `ProfileInstallReceiver` is removed in the manifest.
  - `androidx.startup`'s `InitializationProvider` stays, because it is not exported and it starts ProcessLifecycle for auto-lock.
- Debug launch options (vault path, demo seed, allow screenshots) are read from intent extras **only when `BuildConfig.DEBUG`**.
- `INTERNET` came with pairing (§9), and is used only for local pairing. The app makes no other connection until sync lands (roadmap 2.1).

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

## 9. Pairing (roadmap 1.6; protocol in CRYPTO §8 and ADR 0003 §9)
The core does the protocol. The app only shows and scans the code, shows the pictures, and passes the password. Both roles work on Android.

**Join (this phone has no vault)**
- Joining is offered only when there is no vault. The existence check, orphan deletion, key save and core join happen under one hold of the repository mutex, after the password check.
- **Before pairing starts**, a seal/open round trip checks the Keystore; if it fails, pairing doesn't start. The pending post-quantum seeds are sealed by the Keystore key into `pq-<slot>-pending.bin` (AAD with `pending` as the vault id). Once the vault id is known they are re-sealed under it, read back and compared, before the join. Pending blobs are deleted on cancel and at start. The pending device keys stay in memory.
- **Every blob** is written to a temporary file, synced, renamed, the directory synced, then read back.
- **Unfinished joins:** a synced `joining` marker is written before the blobs, and removed (directory synced) after the core returns and before the vault is shown. If it can't be removed, the join fails. At start, a marker means an unfinished join: the vault files (`-wal`, `-shm` and `-journal` too), then the blobs, then the marker are deleted. An atomic join in the core would be better, and is the long-term fix.
- **Cleanup never costs a live vault its keys:** it deletes the vault files first, and the blobs only once those are confirmed absent. "Absent" means the directory was listed and the file isn't in it; an I/O error is not absence. If absence can't be confirmed, nothing is deleted. Creating a vault follows the same rule.
- The master password is checked against the welcome before anything is written. A wrong one asks again without pairing again, with no back-off: whoever holds the welcome could guess offline anyway (CRYPTO §8.6).
- The pending keys and welcome are dropped on success, cancel, lock or background. Our own byte arrays are zero-filled; strings and FFI copies are only released. The session is always cancelled and destroyed.
- If a lock or `ON_STOP` arrived during the write, the join ends locked, whatever the auto-lock setting.
- A failed join after the other device added this one says to remove the leftover entry there.

**Add a device (this phone has the vault)** (security review 2026-12-26: may be built with the rules below)
- Offered in Settings → Devices, only while the vault is unlocked and this phone can make changes. The core checks both again.
- Needs both people's "they match" and the master password, asked together under the four pictures. A wrong password counts in the same back-off as unlock (§7), once each; the lockout is checked before the core is called, and a wrong password doesn't use up the code. A fingerprint or a recent password never replaces it.
- The pictures, the joiner's record and the sending all belong to the one session whose pictures are on screen. Only that screen can be submitted, with exactly four pictures and a record. A new session starts with an empty password field.
- Uses only the stored device-key blob. If it doesn't open, pairing doesn't start; throwaway keys are never used here. Our copy of the blob is zero-filled after the call.
- **Order:** inside one hold of the repository mutex, right before the core call, the app checks that this attempt is still the current one (no cancel, lock or background since) and that the session still waits for confirmation. Otherwise nothing is saved. The core then checks the password, saves the new device, and only then returns the welcome and export. The app checks again, and sends. Our welcome and export arrays are zero-filled afterwards, on every path.
- **Not cancellable:** saving and removing run to their end in the process-wide scope, so leaving the screen can't lose the result or skip the back-off.
- **Sending** runs outside the repository mutex, so a lock never waits for the network. The app cancels it after 2 minutes in total (the core's own limit is per write).
- Locking, by any route, and `ON_STOP` cancel the pairing: the session is cancelled first, before the lock waits for the repository mutex. A session that arrives after a cancel is closed at once. **Cancel** calls the session directly, never behind that mutex. A cancel while the vault is being sent can come too late; the app never claims that nothing was sent then. The app also cancels when the pictures have waited 5 minutes.
- **Unfinished:** the new device's id is found by comparing the list before and after inside the same mutex hold, also when the core call fails (the core saves the device before it makes the export). The id is marked before sending and unmarked only when sending returned without an error and the core says the session is done. If the comparison finds nothing after an error, the app says "A device may have been added. Check Devices." The mark is only an id, lives in memory and survives a lock. After process death the entry itself is still listed and removable.
- **What an unfinished device may have:** the vault. The text says so, and says to remove the device if it isn't recognized, then change the master password and the most important passwords. Removal cannot take back the admin key; only a new vault does.
- **Devices list:** name, platform and state of each device, from the core. An upgraded vault keeps its devices in the chain, and the old list misses the ones added later: the app uses the chain's list when it isn't empty, and compares both for new ids. No "up to date" is shown.
- **Removing** another active device needs the master password, under the same back-off, after saying that what is already on it stays there. "Lost or stolen" is a separate choice. After an error the list is read again: the core removes the device before it renews the vault key, and both before it saves, so a device can be off the list although the removal wasn't saved or the key wasn't renewed. The app then says that it didn't finish and how to check (an unsaved removal is undone by a lock), and marks the device in Devices until a removal succeeds or the app restarts. If the list can't be read either, it assumes the removal broke off. If the vault locked meanwhile, that mark is all that is said, after the unlock. Until 2.1 the removal is known only to this phone, and the app says to remove it on the other devices too.
- **Screen and idle lock:** the screen stays on while the code or pictures are shown. While the core waits for the other device, the idle lock waits too, for at most 5 minutes from the start on a monotonic clock. This differs from ADR 0003 on purpose: a 1-minute auto-lock can become 5 minutes, only on this screen and only after a tap; another code needs another tap. After process death the screen isn't reopened with a new code; the app goes back to Devices. When the pictures appear the idle clock starts afresh and then runs normally. The lock on leaving the app isn't changed.
- **Advert:** `NsdManager` announces the service only while the code waits, and the `MulticastLock` is held just as long. A registration that arrives after the stop is taken back. If announcing fails, pairing goes on; the other device can still find this phone by broadcast. We put no device name in the advert; whether Android's own mDNS host name gives one away is not checked on a real phone.
- **QR and words:** the QR is drawn from the core's text with ZXing, black on white in both themes, and replaced when the core changes it. When the core has none (used or expired), the old one is taken off the screen. Both leave the app's state as soon as the core stops waiting. The words can't be selected or copied. TalkBack reads the words, but the QR only as "QR code".
- **Left over:** Java strings (words, QR text, password), the QR bitmap and the FFI's own buffers can only be released, not wiped. States that hold secrets print as redacted, and none are logged.

**Both**
- **Background:** `ON_STOP` cancels the pairing, so a port isn't left open behind another app for long (`ON_STOP` can come late, and doesn't come while another Keylet activity is in front). Permission dialogs only pause the activity and don't cancel. Once the join is being written to disk it runs to its end.
- **One attempt per code** and both-sided picture confirmation are the core's. The app accepts only a list of exactly four pictures, and treats anything else as a failure.
- **State** lives in the process-wide model, so recreating the activity doesn't end a pairing. After process death, pairing starts again.
- **QR text and the six words** are live secrets, the QR for up to 120 s and the words for up to 5 minutes: never logged, saved (`rememberSaveable`) or put on the clipboard. The words field turns off keyboard learning. `FLAG_SECURE` covers the screens that show them, except with the debug screenshot option.
- **Camera:** asked for when the person taps "Scan the Code", never at start. Frames are decoded in memory by ZXing (no Play services, no network), and never stored. The camera is bound only while the scanner is on screen and stops at the first Keylet code. Any other QR code is refused with a sentence; its text is neither shown nor opened. Without the permission, the six words still work.
- **No deep link** for `KEYLET1:`; a code is only read by the scanner or typed.

**Permissions added**
- `INTERNET`: TCP and UDP sockets.
- `ACCESS_LOCAL_NETWORK`: needed at run time from API 37. Asked just before pairing. Refused: pairing stops with a sentence that names the setting.
- `CHANGE_WIFI_MULTICAST_STATE`: a `MulticastLock` held only while pairing, for Bonjour and broadcast replies.
- `CAMERA`, with `uses-feature` `required="false"`.

**Discovery:** `NsdManager`, service `_keylet-pair._udp`, instance name "Keylet", no TXT record (no device or user name leaves the phone). What it finds are only addresses to try; the code authenticates the peer. The core doesn't filter these, so the app passes at most 16 IPv4 addresses, and only private or link-local ones.

**Debug builds only:** the extra `pairHosts` passes fixed addresses to the joiner, because an emulator sits behind NAT. They go through the same address filter. It is read by the same parser that ignores every extra in release builds.

**Until sync lands on Android (roadmap 2.1)** a joined phone keeps the copy it got. The app says so at the end of the join: "Changes don't sync to this phone yet."

**Accepted residuals**
- The core listens on all interfaces while pairing, VPN and mobile data included. The code (CPace, one attempt) is what keeps strangers out.
- On a phone with neither StrongBox nor TEE, the wrapping key is held by the software Keystore.
