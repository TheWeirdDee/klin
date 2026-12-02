#!/usr/bin/env bash
# Runs a command inside the pinned ESP-IDF image with the repository mounted. Usage: scripts/idf.sh "<shell command>"
# The image tag is pinned; record the digest in docs/ARCHITECTURE.md when it changes.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE="${KILN_IDF_IMAGE:-espressif/idf:v6.0.3}"
exec docker run --rm ${KILN_IDF_EXTRA:-} -u "$(id -u):$(id -g)" -e HOME=/tmp -e KILN_FW_VERSION="${KILN_FW_VERSION:-}" -v "$PWD":/work -w /work "$IMAGE" bash -lc "$1"
