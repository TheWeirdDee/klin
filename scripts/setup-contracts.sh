#!/usr/bin/env bash
# Installs the pinned forge-std into contracts/lib (not committed). forge-std v1.17.0.
set -euo pipefail
cd "$(dirname "$0")/../contracts"
REV=f3dae6e6ee381f25eb6a246f7da9b85c91a68219
if [ ! -f lib/forge-std/src/Test.sol ]; then
  mkdir -p lib && rm -rf lib/forge-std
  git clone --quiet https://github.com/foundry-rs/forge-std lib/forge-std
  git -C lib/forge-std checkout --quiet "$REV"
fi
echo "forge-std $(git -C lib/forge-std rev-parse --short HEAD)"
