# Kiln

**No single key can push firmware to your fleet.**

Kiln is quorum-signed over-the-air updates for ESP32 fleets. A firmware release only reaches a device after _k of n_
maintainers have each signed it with a post-quantum ML-DSA-87 key held in their QoreChain wallet. The approvals are
recorded on QoreChain testnet (`qorechain-diana`), and the device checks the quorum itself, before it writes a single byte
to flash. A stolen server, a stolen build pipeline or one stolen maintainer key is not enough to ship malicious firmware.

**Live:** [https://kiln-production-408f54cd.up.railway.app](https://kiln-production-408f54cd.up.railway.app) · **Try it with no wallet:** [https://kiln-production-408f54cd.up.railway.app/try](https://kiln-production-408f54cd.up.railway.app/try) · **Evidence:** [https://kiln-production-408f54cd.up.railway.app/evidence](https://kiln-production-408f54cd.up.railway.app/evidence) ·
**Registry on diana:** `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e` · **Audit:** [`docs/AUDIT.md`](docs/AUDIT.md)

Category: Post-Quantum dApp, QoreChain Developer Fest. Licence: Apache-2.0. Network: **testnet only, never mainnet.**

## Status, stated plainly

| Part                                                                         | State                                                                                                                                                                                                    |
| ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Statement format, byte-exact vectors (TypeScript, C, Solidity agree)         | Done, `spec/`                                                                                                                                                                                            |
| `KilnRegistry` contract, 44 Foundry tests incl. fuzz and invariants          | Done, runs against **test doubles** of the QoreChain precompiles                                                                                                                                         |
| Service (relay, indexer, beacon signer, API, sign-in)                        | Done, 13 tests, runs against a local EVM                                                                                                                                                                 |
| Device core in portable C (+ WASM build), host tests and fuzzers             | Done, 133 host assertions                                                                                                                                                                                |
| ESP32-C3 firmware in Espressif QEMU, real UART log                           | Done, `evidence/qemu/`                                                                                                                                                                                   |
| Console (landing, `/try` virtual device, fleets, releases, verify, evidence) | Done, Playwright + axe pass                                                                                                                                                                              |
| Deployment to QoreChain diana, live loop                                     | Done: registry `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e`, real hashes in `docs/EVIDENCE.md` rows 8 to 13                                                                                              |
| **QCAI audit**                                                               | Stage 1 (75/100) and Stage 2 (72/100) done; every finding answered in `docs/AUDIT.md`                                                                                                                    |
| Real ESP32 hardware run                                                      | Not done. Only QEMU emulation, labelled as such                                                                                                                                                          |
| Public hosting                                                               | Done: [https://kiln-production-408f54cd.up.railway.app](https://kiln-production-408f54cd.up.railway.app) (Railway, one container; state rebuilt from the chain). All six `/try` scenarios verified on it |
| Video, submission form                                                       | Not done                                                                                                                                                                                                 |

Nothing in this repository claims a transaction hash, audit result or benchmark that was not produced. `docs/EVIDENCE.md`
lists exactly what has and has not been run, and where the proof lives.

## How it works

1. Maintainers form a **fleet** with a quorum (for example 2 of 3). The set, threshold and ML-DSA-87 key hashes are pinned
   in `KilnRegistry`.
2. A maintainer proposes a **release**: project, version, monotonic counter, target and the SHA-256 of the image. Each
   maintainer signs the exact text of the statement (`kiln/release/v1`) with ML-DSA-87. Their signatures are checked
   on chain by the QoreChain `pqcVerify` precompile and recorded.
3. A **beacon** (signed fleet status with the revoked list and a sequence number) tells devices what is current.
4. The **device** fetches the statement, the signatures and the image. In portable C it checks the beacon, the fleet-set
   chain back to its pinned genesis, anti-rollback, revocation and the quorum, then streams the image through SHA-256
   into the inactive slot. Only if everything matches does it switch slots; a failed self-test rolls back.

Every refusal has a stable code (`E_QUORUM`, `E_HASH`, `E_ROLLBACK`, `E_REVOKED`, `E_BEACON_REPLAY`, ...), listed in
`spec/STATEMENTS.md`.

## Try it

Fastest, in a browser, no wallet: the `/try` page runs the real device logic (compiled to WebAssembly) and lets you attempt
six installs: approved, one signature short, one byte changed, older release, revoked release, replayed fleet status.

```sh
pnpm install
./scripts/setup-contracts.sh          # Foundry deps
pnpm --filter @kiln/console build
pnpm --filter @kiln/service exec tsx test/demo-server.ts &   # seeded local fleet, needs Foundry's anvil
pnpm --filter @kiln/console exec vite preview --port 4173
```

Then open `http://127.0.0.1:4173/try`. That fleet runs on a **local EVM** with precompile test doubles. It demonstrates the
logic, not QoreChain.

## Tests

```sh
pnpm test                                        # TypeScript: 180 + 8 + 3 + 13 tests
cd contracts && forge test                       # 44 tests (unit, fuzz, invariant)
make -C firmware/components/kiln_core/test       # C host tests
firmware/components/kiln_core/test/run-fuzz.sh 60  # libFuzzer, needs clang
pnpm --filter @kiln/console e2e                  # browser: six verdicts, axe, no overflow at 390px
```

## Repository map

| Path           | What                                                    |
| -------------- | ------------------------------------------------------- |
| `spec/`        | Statement spec and cross-language test vectors          |
| `contracts/`   | `KilnRegistry`, `KilnStatements`, tests                 |
| `firmware/`    | ESP-IDF v6 agent and the portable `kiln_core`           |
| `wasm/`        | WebAssembly build of the device core                    |
| `packages/`    | `kiln-core-ts`, `kiln-chain`, `kiln` CLI                |
| `apps/service` | API, relay, indexer, beacon signer                      |
| `apps/console` | The web console                                         |
| `docs/`        | Architecture, threat model, evidence, runbook, AI usage |

## Documents

[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Evidence](docs/EVIDENCE.md) ·
[Audit status](docs/AUDIT.md) · [Runbook](docs/RUNBOOK.md) · [For judges](docs/JUDGES.md) ·
[AI usage](docs/AI_USAGE.md) · [Security policy](SECURITY.md)

## Licence

Apache-2.0, see `LICENSE` and `NOTICE`.
