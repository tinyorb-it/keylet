#!/usr/bin/env bash
# Builds a Release Keylet.app for this Mac from a committed ref and installs it in /Applications,
# for the owner to use day to day. Usage: apple/scripts/install-mac-app.sh [ref]   (default: HEAD)
#
# - Builds in a separate, persistent checkout (a detached git worktree under
#   ~/Library/Caches/TuckBuild), so the main checkout, its xcframework and any session working
#   there are never touched. Rebuilds are incremental (the worktree keeps its own core/target).
# - Release configuration: no DEBUG launch flags (--vault-path, --seed-demo, ...).
# - Ad-hoc signed ("sign to run locally"): runs only on this Mac. No Apple team ID yet.
# - The vault lives in the app's sandbox container, shared with Debug builds (same bundle id):
#   ~/Library/Containers/app.tuck.Tuck/Data/Library/Application Support/Tuck/
# - "About Keylet" shows the build number = commit count of the ref; `git rev-list` maps it back.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF="${1:-HEAD}"
BUILD="$HOME/Library/Caches/TuckBuild"
SRC="$BUILD/src"
DD="$BUILD/DerivedData"
DEST="/Applications/Keylet.app"
OLD_DEST="/Applications/Tuck.app"  # the pre-rename copy of the same bundle id

COMMIT="$(git -C "$ROOT" rev-parse --verify "$REF^{commit}")"
SHORT="${COMMIT:0:7}"
COUNT="$(git -C "$ROOT" rev-list --count "$COMMIT")"

if pgrep -xq Keylet || pgrep -xq Tuck; then
  echo "Keylet is running. Quit it (Keylet > Quit) and run this again." >&2
  exit 1
fi

mkdir -p "$BUILD"
if [ -d "$SRC/.git" ] || [ -f "$SRC/.git" ]; then
  git -C "$SRC" reset -q --hard
  git -C "$SRC" checkout -q --force --detach "$COMMIT"
else
  git -C "$ROOT" worktree prune
  git -C "$ROOT" worktree add -q --detach "$SRC" "$COMMIT"
fi
echo "Building Keylet $SHORT (build $COUNT) in $SRC"

"$SRC/apple/scripts/build-core.sh"

cd "$SRC/apple"
xcodegen generate --quiet
# Stamp the generated Info.plist of the build copy (never the repo) so About Keylet names the commit.
PLIST="$SRC/apple/Tuck/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString 0.1.0" "$PLIST"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $COUNT" "$PLIST"
/usr/libexec/PlistBuddy -c "Add :TuckCommit string $SHORT" "$PLIST" 2>/dev/null \
  || /usr/libexec/PlistBuddy -c "Set :TuckCommit $SHORT" "$PLIST"
LOG="$BUILD/xcodebuild.log"
# No injected get-task-allow: a debugger must not be able to attach to the vault process.
if ! xcodebuild -project Tuck.xcodeproj -scheme Tuck -configuration Release \
    -destination 'platform=macOS' -derivedDataPath "$DD" \
    CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO build >"$LOG" 2>&1; then
  grep -E "error:" "$LOG" | head -20 >&2
  echo "Build failed; full log: $LOG" >&2
  exit 1
fi
APP="$DD/Build/Products/Release/Keylet.app"

# Sanity checks before installing.
codesign --verify --strict "$APP"
ENT="$(codesign -d --entitlements - --xml "$APP" 2>/dev/null)"
grep -q "com.apple.security.app-sandbox" <<<"$ENT" || { echo "Not sandboxed; refusing to install." >&2; exit 1; }
if grep -qE "temporary-exception|get-task-allow" <<<"$ENT"; then echo "Debug entitlements in a Release build; refusing." >&2; exit 1; fi
# Swift keeps literals of 15 bytes or fewer inline in code, so look for a longer DEBUG-only flag.
if strings "$APP/Contents/MacOS/Keylet" | grep -q -- "--seed-demo-devices"; then
  echo "DEBUG launch flags found in the binary; refusing to install." >&2
  exit 1
fi

rm -rf "$DEST"
ditto "$APP" "$DEST"
echo "Installed $DEST — Keylet 0.1.0 ($COUNT), commit $SHORT."
# The old Tuck.app is the same bundle id under its old name; two copies would fight over launch services.
if [ -d "$OLD_DEST" ]; then
  rm -rf "$OLD_DEST"
  echo "Removed the old $OLD_DEST."
fi
# Let the browser extension find the relay inside the installed app.
"$SRC/apple/scripts/install-native-host.sh" "$DEST"
