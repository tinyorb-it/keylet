#!/usr/bin/env bash
# Builds the Rust core for Android and generates what :keylet-core needs:
#   android/keylet-core/src/main/jniLibs/arm64-v8a/libkeylet_ffi.so            (device library, 16 KB pages)
#   android/keylet-core/src/test/resources/darwin-aarch64/libkeylet_ffi.dylib  (host library for JVM tests)
#   android/keylet-core/src/generated/kotlin/                                 (UniFFI Kotlin bindings)
# All outputs are build artefacts (gitignored). Safe to re-run.
#
# Usage: android/scripts/build-core.sh [--debug]
#   --debug   build the Rust core with the dev profile (faster build, slow Argon2, big libs)
#
# Needs: rustup target aarch64-linux-android, cargo-ndk, and the NDK (ANDROID_NDK_HOME, else the
# newest $ANDROID_HOME/ndk/*). Slice: arm64-v8a only, API 30. The host library is macOS arm64.
set -euo pipefail

PROFILE=release
CARGO_FLAGS=(--release)
for arg in "$@"; do
  case "$arg" in
    --debug) PROFILE=debug; CARGO_FLAGS=() ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "error: unknown argument '$arg' (try --debug)" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CORE="$ROOT/core"
KEYLET_CORE="$ROOT/android/keylet-core"
WORK="$ROOT/android/.build-core"   # scratch (gitignored)
TARGET=aarch64-linux-android
PLATFORM=30

if ! rustup target list --installed | grep -qx "$TARGET"; then
  echo "error: Rust target '$TARGET' is not installed. Run:" >&2
  echo "  rustup target add $TARGET" >&2
  exit 1
fi

if ! cargo ndk --version >/dev/null 2>&1; then
  echo "error: cargo-ndk is not installed. Run:" >&2
  echo "  cargo install cargo-ndk" >&2
  exit 1
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -n "${ANDROID_HOME:-}" ]; then
  ANDROID_NDK_HOME="$(ls -d "$ANDROID_HOME"/ndk/*/ 2>/dev/null | sort -V | tail -n 1 || true)"
  ANDROID_NDK_HOME="${ANDROID_NDK_HOME%/}"
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "error: Android NDK not found. Set ANDROID_NDK_HOME, or ANDROID_HOME with an ndk/<version> inside." >&2
  exit 1
fi
export ANDROID_NDK_HOME
echo "==> NDK: $ANDROID_NDK_HOME"

cd "$CORE"

# The crate type is lib+staticlib; ask for a cdylib on the command line instead of editing Cargo.toml.
echo "==> cargo ndk ($PROFILE) keylet-ffi for $TARGET (16 KB pages)"
CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" \
  cargo ndk -t arm64-v8a --platform "$PLATFORM" rustc ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p keylet-ffi --crate-type cdylib

echo "==> cargo rustc ($PROFILE) keylet-ffi for the host"
cargo rustc ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p keylet-ffi --crate-type cdylib

SO="target/$TARGET/$PROFILE/libkeylet_ffi.so"
DYLIB="target/$PROFILE/libkeylet_ffi.dylib"

echo "==> generating Kotlin bindings"
rm -rf "$WORK"
mkdir -p "$WORK/gen"
cargo run -q ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p uniffi-bindgen -- generate \
  --library "$DYLIB" --language kotlin \
  --config "$KEYLET_CORE/uniffi.toml" --no-format --out-dir "$WORK/gen"

# The `message` → `detail` rename for KeyletError variant fields lives in keylet-core/uniffi.toml.

echo "==> installing"
OUT_SO_DIR="$KEYLET_CORE/src/main/jniLibs/arm64-v8a"
OUT_DYLIB_DIR="$KEYLET_CORE/src/test/resources/darwin-aarch64"
OUT_KT_DIR="$KEYLET_CORE/src/generated/kotlin"
rm -rf "$OUT_KT_DIR"
mkdir -p "$OUT_SO_DIR" "$OUT_DYLIB_DIR" "$OUT_KT_DIR"
cp "$SO" "$OUT_SO_DIR/libkeylet_ffi.so"
cp "$DYLIB" "$OUT_DYLIB_DIR/libkeylet_ffi.dylib"
cp -R "$WORK/gen/." "$OUT_KT_DIR/"
rm -rf "$WORK"

echo
echo "Done ($PROFILE)."
du -h "$OUT_SO_DIR/libkeylet_ffi.so" "$OUT_DYLIB_DIR/libkeylet_ffi.dylib" | sed 's/^/  /'
echo "  bindings:"
find "$OUT_KT_DIR" -name '*.kt' -exec du -h {} + | sed 's/^/    /'
