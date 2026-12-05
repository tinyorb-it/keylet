#!/usr/bin/env bash
# Writes the native-messaging host manifest (app.keylet.nm.json) for the Keylet browser extension into
# every Chromium-family browser whose data folder exists on this Mac (ADR 0006).
# Usage: apple/scripts/install-native-host.sh [path to Keylet.app]   (default: /Applications/Keylet.app)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP="${1:-/Applications/Keylet.app}"
ID="$(tr -d '[:space:]' < "$ROOT/web/extension/extension-id.txt")"
[ -n "$ID" ] || { echo "web/extension/extension-id.txt is empty." >&2; exit 1; }

SUPPORT="$HOME/Library/Application Support"
BROWSERS=(
  "Yab/Chromium"
  "Google/Chrome"
  "Google/Chrome Beta"
  "Chromium"
  "Microsoft Edge"
  "BraveSoftware/Brave-Browser"
  "Arc/User Data"
)

MANIFEST="$(cat <<JSON
{
  "name": "app.keylet.nm",
  "description": "Keylet",
  "path": "$APP/Contents/Helpers/keylet-nm",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$ID/"]
}
JSON
)"

wrote=0
for b in "${BROWSERS[@]}"; do
  [ -d "$SUPPORT/$b" ] || continue
  dir="$SUPPORT/$b/NativeMessagingHosts"
  mkdir -p "$dir"
  printf '%s\n' "$MANIFEST" > "$dir/app.keylet.nm.json"
  chmod 644 "$dir/app.keylet.nm.json"
  echo "Wrote $dir/app.keylet.nm.json"
  wrote=$((wrote + 1))
done
[ "$wrote" -gt 0 ] || echo "No supported browser folders found; nothing written."
