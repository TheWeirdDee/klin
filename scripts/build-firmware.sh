#!/usr/bin/env bash
# Builds the Kiln device firmware (kiln-demo-sensor) for the emulated ESP32-C3 inside the pinned ESP-IDF image.
# Required: KILN_FLEET (16 hex), KILN_REGISTRY (0x..), KILN_GENESIS_SHA256 (64 hex), KILN_SERVICE_URL
# Optional: KILN_FW_VERSION (default 1.0.0), KILN_INITIAL_COUNTER (0), KILN_CHAIN_ID, KILN_BUILD_DIR (firmware/build),
#           KILN_TEST_FAIL_SELFTEST=1 (TEST BUILD ONLY: self-test always fails), KILN_BUILD_UNIX_TIME (default: now)
set -euo pipefail
cd "$(dirname "$0")/.."
: "${KILN_FLEET:?}" "${KILN_REGISTRY:?}" "${KILN_GENESIS_SHA256:?}" "${KILN_SERVICE_URL:?}"
BUILD="${KILN_BUILD_DIR:-build}"
export KILN_FW_VERSION="${KILN_FW_VERSION:-1.0.0}"
cat > firmware/sdkconfig.fleet <<CFG
CONFIG_APP_PROJECT_VER_FROM_CONFIG=y
CONFIG_APP_PROJECT_VER="${KILN_FW_VERSION}"
CONFIG_KILN_FLEET_ID="${KILN_FLEET}"
CONFIG_KILN_REGISTRY="${KILN_REGISTRY}"
CONFIG_KILN_CHAIN_ID="${KILN_CHAIN_ID:-qorechain-diana}"
CONFIG_KILN_GENESIS_SET_SHA256="${KILN_GENESIS_SHA256}"
CONFIG_KILN_SERVICE_URL="${KILN_SERVICE_URL}"
CONFIG_KILN_INITIAL_COUNTER=${KILN_INITIAL_COUNTER:-0}
CONFIG_KILN_CHECKIN_SEC=${KILN_CHECKIN_SEC:-15}
CONFIG_KILN_TIME_SNTP=n
CONFIG_KILN_TIME_BUILD=y
CONFIG_KILN_BUILD_UNIX_TIME=${KILN_BUILD_UNIX_TIME:-$(date +%s)}
CFG
if [ "${KILN_TEST_FAIL_SELFTEST:-0}" = "1" ]; then echo "CONFIG_KILN_TEST_FAIL_SELFTEST=y" >> firmware/sdkconfig.fleet; fi
./scripts/fetch-crypto.sh >/dev/null
./scripts/idf.sh "cd firmware && rm -f sdkconfig && idf.py -B ${BUILD} -DSDKCONFIG_DEFAULTS='sdkconfig.defaults;sdkconfig.defaults.qemu;sdkconfig.fleet' set-target esp32c3 && idf.py -B ${BUILD} build && idf.py -B ${BUILD} size"
