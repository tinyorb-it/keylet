#!/bin/sh
# Fetches the reference FrodoKEM-976-SHAKE KAT file (salted FrodoKEM, not eFrodoKEM) into $1.
# Then: FRODO_KAT=$1/PQCkemKAT_31296_shake.rsp cargo test
set -eu
dir=${1:?usage: fetch-kat.sh <dir>}
mkdir -p "$dir"
rev=b5ec41b58b5bb6385fbe98d14f78e896b596f074
curl -sSfL -o "$dir/PQCkemKAT_31296_shake.rsp" \
  "https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/$rev/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp"
echo "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0  $dir/PQCkemKAT_31296_shake.rsp" | shasum -a 256 -c
