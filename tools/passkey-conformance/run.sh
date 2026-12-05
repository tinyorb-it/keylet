#!/usr/bin/env bash
# Builds the Keylet conformance example and runs it through both relying-party libraries.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp "${TMPDIR:-/tmp}/keylet-conformance.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

(cd "$here/../../core" && cargo run -q -p keylet-passkey --example conformance) >"$tmp"

cd "$here"
npm ci --silent --no-audit --no-fund
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
.venv/bin/pip install -q --disable-pip-version-check -r requirements.txt

node verify.mjs "$tmp"
.venv/bin/python verify.py "$tmp"
