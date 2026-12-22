#!/usr/bin/env bash
# Usage: run.sh [seconds=3600] [targets...]  (default: all four, in parallel)
set -euo pipefail
cd "$(dirname "$0")"

SECS="${1:-3600}"
[ $# -gt 0 ] && shift
if [ $# -gt 0 ]; then TARGETS=("$@"); else TARGETS=(detect import import_with_password import_keylet); fi

FIX=../keylet-import/tests/fixtures
mkdir -p logs

# {0: 1, 1: 0, 2: [{0: 0, 16: "t", 17: "u", 18: "p", 19: ["http://a.io"]}]}
KEYLET_SEED='\xa3\x00\x01\x01\x00\x02\x81\xa5\x00\x00\x10\x61t\x11\x61u\x12\x61p\x13\x81\x6bhttp://a.io'

for t in "${TARGETS[@]}"; do
  d="corpus/$t"
  mkdir -p "$d" "artifacts/$t"
  case "$t" in
    detect|import)
      for f in "$FIX"/*; do cp -n "$f" "$d/$(basename "$f")" || true; done ;;
    import_with_password|import_keylet)
      for f in "$FIX"/*; do
        n="raw_$(basename "$f")"
        [ -e "$d/$n" ] || { printf '\x00'; cat "$f"; } > "$d/$n"
      done
      [ -e "$d/sealed_bitwarden.json" ] || { printf '\x01'; cat "$FIX/bitwarden.json"; } > "$d/sealed_bitwarden.json"
      if [ "$t" = import_keylet ] && [ ! -e "$d/sealed_cbor_root" ]; then
        { printf '\x01'; printf "$KEYLET_SEED"; } > "$d/sealed_cbor_root"
      fi ;;
    *) echo "unknown target: $t" >&2; exit 2 ;;
  esac
done

cargo +nightly fuzz build

pids=()
for t in "${TARGETS[@]}"; do
  nice -n 10 cargo +nightly fuzz run "$t" "corpus/$t" -- \
    -max_total_time="$SECS" -max_len=16384 -print_final_stats=1 > "logs/$t.log" 2>&1 &
  pids+=($!)
done

fail=0
i=0
for t in "${TARGETS[@]}"; do
  status=0
  wait "${pids[$i]}" || status=$?
  i=$((i + 1))
  execs=$(grep -o 'stat::number_of_executed_units: *[0-9]*' "logs/$t.log" | tail -1 | grep -o '[0-9]*$' || true)
  art=none
  if [ -n "$(ls -A "artifacts/$t" 2>/dev/null)" ]; then art=PRESENT; fail=1; fi
  [ "$status" -eq 0 ] || fail=1
  echo "$t: exit=$status execs=${execs:-?} artifacts=$art"
done
exit "$fail"
