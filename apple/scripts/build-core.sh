#!/usr/bin/env bash
# Builds the Rust core for Apple platforms and assembles what TuckKit needs:
#   apple/TuckKit/Frameworks/TuckCoreFFI.xcframework   (static libs + C header + modulemap)
#   apple/TuckKit/Sources/TuckCore/tuck_ffi.swift      (UniFFI-generated Swift bindings)
# Both outputs are build artefacts (gitignored). Safe to re-run.
#
# Usage: apple/scripts/build-core.sh [--debug]
#   --debug   build the Rust core with the dev profile (faster build, slow Argon2, big libs)
#
# Slices: macOS arm64, iOS arm64, iOS-simulator arm64.
# x86_64 slices (Intel Mac, Intel simulator) are deliberately skipped for now.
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
KIT="$ROOT/apple/TuckKit"
OUT_FRAMEWORK="$KIT/Frameworks/TuckCoreFFI.xcframework"
OUT_SWIFT_DIR="$KIT/Sources/TuckCore"
WORK="$ROOT/apple/.build-core"   # scratch (gitignored via apple/.build-core/)
LIB=libtuck_ffi.a
TARGETS=(aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim)

installed="$(rustup target list --installed)"
for t in "${TARGETS[@]}"; do
  if ! grep -qx "$t" <<<"$installed"; then
    echo "error: Rust target '$t' is not installed. Run:" >&2
    echo "  rustup target add ${TARGETS[*]}" >&2
    exit 1
  fi
done

# Keep the deployment targets in step with TuckKit/Package.swift.
export MACOSX_DEPLOYMENT_TARGET=26.0
export IPHONEOS_DEPLOYMENT_TARGET=26.0

cd "$CORE"
for t in "${TARGETS[@]}"; do
  echo "==> cargo build ($PROFILE) tuck-ffi for $t"
  cargo build ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p tuck-ffi --target "$t"
done

echo "==> generating Swift bindings"
rm -rf "$WORK"
mkdir -p "$WORK/gen"
cargo run -q ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} -p uniffi-bindgen -- generate \
  --library "target/aarch64-apple-darwin/$PROFILE/$LIB" \
  --language swift --out-dir "$WORK/gen"

# Headers directory: UniFFI's header plus its modulemap, which must be named module.modulemap.
mkdir -p "$WORK/headers"
cp "$WORK/gen/tuck_ffiFFI.h" "$WORK/headers/"
cp "$WORK/gen/tuck_ffiFFI.modulemap" "$WORK/headers/module.modulemap"

echo "==> assembling $OUT_FRAMEWORK"
rm -rf "$OUT_FRAMEWORK"
mkdir -p "$(dirname "$OUT_FRAMEWORK")"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-darwin/$PROFILE/$LIB"  -headers "$WORK/headers" \
  -library "target/aarch64-apple-ios/$PROFILE/$LIB"     -headers "$WORK/headers" \
  -library "target/aarch64-apple-ios-sim/$PROFILE/$LIB" -headers "$WORK/headers" \
  -output "$OUT_FRAMEWORK"

echo "==> installing Swift bindings"
mkdir -p "$OUT_SWIFT_DIR"
cp "$WORK/gen/tuck_ffi.swift" "$OUT_SWIFT_DIR/tuck_ffi.swift"
rm -rf "$WORK"

echo
echo "Done ($PROFILE)."
echo "  xcframework: $OUT_FRAMEWORK"
du -sh "$OUT_FRAMEWORK"/*/"$LIB" | sed 's/^/    /'
echo "  bindings:    $OUT_SWIFT_DIR/tuck_ffi.swift"
