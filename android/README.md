# android

Kotlin + Jetpack Compose apps. Modules: `tuck-core` (UniFFI bindings to the Rust core), `core-ui` (design tokens, Compose deps), `app` (`app.tuck.android`), `devclient` (`app.tuck.devclient`). `credential-provider/` and `autofill/` come later (Phase 6). Package prefix `app.tuck`.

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
./gradlew :tuck-core:testDebugUnitTest :app:assembleDebug
```

`devclient` is a **test fixture only**: a plain-Views login form ("Keylet Dev Login": username, password, Sign in) for driving Keylet's autofill by hand or from a script. It is never shipped, holds no secrets and never echoes the password. Build it with `./gradlew :devclient:assembleDebug`.
