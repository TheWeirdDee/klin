#!/usr/bin/env bash
# Builds wasm/out/kiln_core.{js,wasm} from the shared C sources with a pinned Emscripten image.
# Usage: ./wasm/build.sh [output-dir]   (default wasm/out; the console build copies from there)
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/fetch-crypto.sh >/dev/null
OUT="${1:-wasm/out}"
IMAGE="emscripten/emsdk:3.1.74"
mkdir -p "$OUT"
# Inside the pinned emsdk image (deploy/Dockerfile wasm stage) emcc is on PATH; elsewhere run it through that image.
if [ "${KILN_EMCC_DIRECT:-0}" = 1 ]; then EMCC=(emcc); else EMCC=(docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/src -w /src "$IMAGE" emcc); fi
"${EMCC[@]}" \
  -Oz -std=c99 -DKILN_VERIFY_ONLY=1 \
  -Ifirmware/components/kiln_core/include -Ifirmware/components/kiln_crypto/include -Ifirmware/components/kiln_crypto \
  -Ithird_party/mldsa-native/mldsa -Ithird_party/crypto-algorithms \
  wasm/kiln_wasm.c firmware/components/kiln_core/statements.c firmware/components/kiln_core/core.c \
  firmware/components/kiln_crypto/kiln_crypto.c third_party/crypto-algorithms/sha256.c \
  -sMODULARIZE=1 -sEXPORT_ES6=1 -sENVIRONMENT=web,worker,node -sEXPORT_NAME=createKilnCore \
  -sSTACK_SIZE=1048576 -sINITIAL_MEMORY=4194304 -sALLOW_MEMORY_GROWTH=1 -sFILESYSTEM=0 \
  -sEXPORTED_RUNTIME_METHODS=HEAPU8,UTF8ToString,stringToUTF8,lengthBytesUTF8 \
  -o "$OUT/kiln_core.js"
ls -l "$OUT"
