# android

Kotlin + Jetpack Compose apps. Modules: `keylet-core` (UniFFI bindings to the Rust core), `core-ui` (design tokens, Compose deps), `app` (`app.keylet.android`), `devclient` (`app.keylet.devclient`). `credential-provider/` and `autofill/` come later (Phase 6). Package prefix `app.keylet`.

Environment (every command):
```
export JAVA_HOME=/opt/homebrew/opt/openjdk@17
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools   # read-only
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.1.12297006
```
Needs a `local.properties` with `sdk.dir=$ANDROID_HOME` (gitignored).

Build the core first (arm64-v8a `.so`, host `.dylib` for JVM tests, Kotlin bindings; all gitignored):
```
android/scripts/build-core.sh [--debug]
```
Then, from `android/`:
```
./gradlew :keylet-core:testDebugUnitTest :app:assembleDebug
```

`devclient` is a **test fixture only**: a plain-Views login form ("Keylet Dev Login": username, password, Sign in) for driving Keylet's autofill by hand or from a script. It is never shipped, holds no secrets and never echoes the password. Build it with `./gradlew :devclient:assembleDebug`.

## Joining a vault
A phone with no vault can take over the vault of another device: **Join your vault** on the first screen, then scan the code (or type the six words) shown under Add a device on the other device, compare the four pictures, and enter the master password used there. Both devices need to be on the same network. Changes don't sync to this phone yet (roadmap 2.1). See ADR 0004 section 9.

On an emulator, which sits behind NAT, debug builds take the other device's address from the `pairHosts` extra (comma separated, private or link-local IPv4 only; the emulator reaches its host at `10.0.2.2`):
```
adb shell am start -n app.keylet.android/app.keylet.MainActivity --es pairHosts 10.0.2.2
```
The extra is only read when the app process starts, so force-stop a running app first.
