# Runbook: deploying to QoreChain diana

Steps 1 to 5 were run on 2026-12-02 with generated testnet accounts (see `docs/EVIDENCE.md` rows 8 to 11 and `deployments/diana.json`). Reproduce with `apps/service/scripts/diana-accounts.ts`, `diana-deploy.ts` (`register`, `deploy`, `scope`) and `diana-live-loop.ts`. To deploy the registry from your own wallet instead, put its mnemonic in `.env` as `KILN_DEPLOYER_MNEMONIC`, delete `registry` from `deployments/diana.json`, and run `register` then `deploy`; the registry has no owner, so the deployer has no special power. Step 6 uses `deploy/` (Docker, Caddy), which has not been built or run.

1. **Fund a deployer.** Request testnet tokens from the QoreChain faucet for a fresh deployer address (the faucet needs an
   interactive sign-in). Never reuse a mainnet or personal key.
2. **Approve the deploy.** Deploying `KilnRegistry` is an outward-facing action; the repository owner approves it first.
3. **Deploy.** Build with `forge build`, deploy with the deployer key held in an environment variable (never committed),
   and record the address in `deployments/diana.json`.
4. **Check the precompiles live.** Before trusting anything, run one real `pqcVerify` and `pqcKeyStatus` call against diana and
   record the outputs in `docs/EVIDENCE.md`. The tests used doubles, so this check is the only proof.
5. **Run the loop.** Create a fleet, propose a release, collect approvals, publish a beacon, install on a device. Record every
   transaction hash as it is produced, not afterwards.
6. **Host.** Done on 2026-12-02 on Railway (https://kiln-production-408f54cd.up.railway.app):
   - One service built from `deploy/Dockerfile`. The service variable `RAILWAY_DOCKERFILE_PATH=deploy/Dockerfile` selects
     it; `railway.json` alone was not picked up.
   - A volume is mounted at `/data` for the SQLite database and the artifacts.
   - The service also serves the console (`KILN_CONSOLE_DIR`), so the console, API and session cookie share one HTTPS origin.
   - Only the relayer mnemonic and the beacon, epoch and session secrets are set as service variables. Maintainer and
     deployer keys are never put on the server.
   - On an empty volume the indexer rebuilds fleets, sets and approval signatures from the chain. It re-derives the beacon
     public key from the beacon seed. `deploy/start.sh` seeds the committed demo image into the artifact store.
   - Redeploy with `railway up --service kiln`. Uploads from Windows need LF line endings, which `.gitattributes` enforces.
   - `deploy/docker-compose.yml` and `Caddyfile` are an alternative for a VPS. They have not been run.

Service configuration is validated at startup (`apps/service/src/config.ts`); it refuses to start with missing or unsafe values.
