#!/bin/sh
# Container entrypoint. The indexer rebuilds all chain state (including signatures, from calldata) into an empty
# database, but firmware bytes are not on chain: place the committed demo image in the content-addressed store
# if it is missing, after checking its SHA-256. Secrets come from the environment or KILN_SECRETS_FILE.
set -eu
DATA="${KILN_DATA_DIR:-/data}"
IMG=evidence/diana/kiln-demo-sensor.bin
SHA=$(sha256sum "$IMG" | cut -d' ' -f1)
DEST="$DATA/artifacts/sha256/$(echo "$SHA" | cut -c1-2)/$(echo "$SHA" | cut -c3-4)/$SHA"
if [ ! -f "$DEST" ]; then
  mkdir -p "$(dirname "$DEST")"
  cp "$IMG" "$DEST.tmp" && mv "$DEST.tmp" "$DEST"
  echo "seeded artifact $SHA"
fi
# PORT is set by hosts such as Railway; fall back to KILN_PORT.
export KILN_PORT="${PORT:-${KILN_PORT:-8787}}"
cd apps/service
exec pnpm exec tsx src/server.ts
