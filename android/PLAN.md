# Android working plan (branch `android`)

**Goal:** the Android app at parity with the Apple app (PLAN 1.6 Kotlin half, 6.1, 6.2), tested on the "Keylet Tests" emulator. Security calls are in `docs/adr/0004-android-platform-security.md`.

**Environment (every command):**
```
export JAVA_HOME=/opt/homebrew/opt/openjdk@17
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools   # read-only: never install into it
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.1.12297006
```
- SDK: platform android-37.0, build-tools 36/37, emulator 37.2, system image `system-images;android-35;google_apis;arm64-v8a`.
- Gradle 9.4.1 and AGP 9.2.1 are cached in `~/.gradle`.
- AVD id `Keylet_Tests`, display name "Keylet Tests". Never touch the AVD `mono`.

## Round 1: Kotlin core (PLAN 1.6)
- [x] **1a Core: biometric secret API** (ADR 0004 §1). In `keylet-vault`, `UnlockedVault::unlock_secret()` returns the LUK. `LockedVault::unlock_with_luk()` unwraps `wrap_pw` with it and fails with `PasswordRequired` when a migration needs MKey. FFI `unlock_secret` / `unlock_with_secret`, with Rust tests. Then run the Rust checks and the Apple chain.
- [x] **1b `android/scripts/build-core.sh`** builds two things, then generates the Kotlin bindings (package `app.keylet.core.ffi`) into `keylet-core`:
  - arm64-v8a `.so` with cargo-ndk, 16 KB pages
  - host `libkeylet_ffi.dylib`
- [x] **1c Gradle project** with modules `keylet-core`, `core-ui` and `app`, using the wrapper. The JVM test creates a vault, unlocks it and reads an item.
- [x] **1d** The AVD "Keylet Tests", plus a `keylet-core` instrumented test of the same flow on it.

## Round 2: app shell (PLAN 6.1) ✅
Compose with Material 3, themed from `KeyletTokens.kt` (tonal, no glass). Screens: onboarding with the Recovery Kit, unlock (back-off plus core throttle), list and search, detail, add/edit login, Codes (TOTP polled only while visible), generator, settings (auto-lock, clipboard clear, Change Password, Recovery Kit rotation, sync server field), lock. Plus sensitive clipboard with auto-clear, `FLAG_SECURE`, background auto-lock and the manifest per ADR 0004.

## Round 3: biometric unlock (ADR 0004 §1), tested with emulator fingerprints ✅

## Round 4: tests ✅
Compose UI tests for the main flows. ATF checks on the main screens. A font-scale 2.0 pass set through the test configuration, never through emulator settings.

## Round 5: PLAN 6.2 (passwords; passkeys wait on PLAN 1.4)
- [x] **5a** AutofillService with locked/unlocked/pick-to-link, the anti-phishing matcher, BrowserVerifier and the release-only allowlist (ADR 0004 §8). JVM-tested (157) and security-reviewed; the High and Mediums are fixed.
- [ ] **5a on device:** enable Keylet autofill, then devclient fill. Rerun the instrumented suite (29). Unlock the emulator first, PIN 1357.
- [ ] **5b** Credential Manager password provider (`CredentialProviderService`, API 34+), on the same matcher and target rules: `getOrigin(allowlist)` for browsers, `androidapp://` for apps.
- [ ] **Passkeys:** first PLAN 1.4 (core `keylet-passkey` plus a passkey item type shared with Apple), then the provider's `BeginGetPublicKeyCredentialOption`.
