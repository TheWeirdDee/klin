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
6. **Host.** Run the service behind TLS (a Caddy and Docker Compose file are not yet written), set `KILN_*` variables from
   the root `.env.example`, and keep the beacon signer key on a separate host.

Service configuration is validated at startup (`apps/service/src/config.ts`); it refuses to start with missing or unsafe values.
