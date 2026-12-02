# Service + built console in one image. Not built or run in this repository's session: verify it before relying on it.
FROM node:22-bookworm-slim AS build
RUN corepack enable && apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN pnpm install --frozen-lockfile && pnpm --filter @kiln/console build

FROM node:22-bookworm-slim
RUN corepack enable
WORKDIR /app
COPY --from=build /app /app
ENV KILN_HOST=0.0.0.0 KILN_PORT=8787 KILN_DATA_DIR=/data KILN_SECRETS_FILE=/run/secrets/kiln.env KILN_EVIDENCE_PATH=/app/evidence/evidence.json
VOLUME /data
EXPOSE 8787
CMD ["pnpm", "--filter", "@kiln/service", "exec", "tsx", "src/server.ts"]
