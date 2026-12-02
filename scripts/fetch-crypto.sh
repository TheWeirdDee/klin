#!/usr/bin/env bash
# Fetches the pinned C crypto sources into third_party/ (not committed). Used by host tests, WASM and firmware.
#   mldsa-native  pq-code-package/mldsa-native   Apache-2.0 OR ISC OR MIT
#   sha256.c      B-Con/crypto-algorithms        public domain (host and WASM builds; firmware uses mbedTLS)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party
fetch() { # name url rev
  local name=$1 url=$2 rev=$3
  if [ -d "third_party/$name/.git" ] && [ "$(git -C third_party/$name rev-parse HEAD 2>/dev/null)" = "$rev" ]; then return; fi
  rm -rf "third_party/$name"
  mkdir -p "third_party/$name"
  git -C "third_party/$name" init --quiet
  git -C "third_party/$name" remote add origin "$url"
  git -C "third_party/$name" fetch --quiet --depth 1 origin "$rev"
  git -C "third_party/$name" checkout --quiet FETCH_HEAD
}
fetch mldsa-native https://github.com/pq-code-package/mldsa-native 9c64c0f20528aa0393b374c0ed4e992aadf52219
fetch crypto-algorithms https://github.com/B-Con/crypto-algorithms cfbde48414baacf51fc7c74f275190881f037d32
# B-Con sha256.c shifts a promoted unsigned char into the sign bit of an int (undefined behaviour, found by UBSan).
# One-line fix: widen to uint32_t first. Recorded in NOTICE.
sed -i 's/(data\[j\] << 24)/((WORD)data[j] << 24)/' third_party/crypto-algorithms/sha256.c
echo "mldsa-native $(git -C third_party/mldsa-native rev-parse --short HEAD), crypto-algorithms $(git -C third_party/crypto-algorithms rev-parse --short HEAD)"
