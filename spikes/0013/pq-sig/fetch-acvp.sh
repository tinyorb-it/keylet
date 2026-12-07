#!/bin/sh
# Downloads the NIST ACVP FIPS 204/205 vector files (about 80 MB) into $1.
set -eu
dir=${1:?usage: fetch-acvp.sh <dir>}
mkdir -p "$dir"
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
for f in ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204 \
         SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205; do
  curl -sfL -o "$dir/$f.json" "$base/$f/internalProjection.json"
done
