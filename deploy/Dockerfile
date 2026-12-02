# Kiln service + built console in one image (one HTTPS origin for console, API and session cookie).
# Build from the repository root:  docker build -f deploy/Dockerfile .

# 1. WebAssembly device core, built with the same pinned Emscripten as wasm/build.sh.
FROM emscripten/emsdk:3.1.74 AS wasm
WORKDIR /src
COPY scripts/fetch-crypto.sh scripts/fetch-crypto.sh
COPY firmware/components firmware/components
COPY wasm wasm
RUN KILN_EMCC_DIRECT=1 bash wasm/build.sh wasm/out

# 2. Install, then build the console against the WASM output.
FROM node:22-bookworm-slim AS build
RUN corepack enable && apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
COPY --from=wasm /src/wasm/out wasm/out
RUN pnpm install --frozen-lockfile && pnpm --filter @kiln/console build

# 3. Runtime.
FROM node:22-bookworm-slim
RUN corepack enable
WORKDIR /app
COPY --from=build /app /app
ENV NODE_ENV=production KILN_HOST=0.0.0.0 KILN_PORT=8787 KILN_DATA_DIR=/data \
    KILN_CONSOLE_DIR=/app/apps/console/dist KILN_EVIDENCE_PATH=/app/evidence/evidence.json
EXPOSE 8787
CMD ["sh", "deploy/start.sh"]
