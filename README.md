# Kiln

**No single key can push firmware to your fleet.**

Kiln makes every ESP32 in a fleet refuse a firmware update unless a quorum of its maintainers (2 of 3 in the demo) signed
that exact image with ML-DSA-87 keys registered on QoreChain. The device checks the quorum itself. Lost or leaked maintainer
keys are replaced without reflashing, as long as enough of the old quorum remains.

**Live:** https://kiln-production-408f54cd.up.railway.app · **Try it, no wallet needed:**
[/try](https://kiln-production-408f54cd.up.railway.app/try) · **Five-minute judge walkthrough:**
[docs/JUDGES.md](docs/JUDGES.md) · **Evidence:** [docs/EVIDENCE.md](docs/EVIDENCE.md) · **Registry on diana:**
`0x2f7a147e676c0b983e64bcde0a49d69b418eb81e`

Category: Post-Quantum dApp, QoreChain Developer Fest (Build Before Q-Day). Licence: Apache-2.0. Network: QoreChain testnet
`qorechain-diana` only. This is a **testnet build and an emulator-tested prototype**, not a production security product.

[![The /try page: a virtual ESP32-C3 refusing three tampered updates and installing the approved one](docs/img/try.png)](https://kiln-production-408f54cd.up.railway.app/try)

<sub>Real screenshot of the hosted `/try` page. Each verdict comes from Kiln's C verification core, compiled to
WebAssembly, checking live diana data or a tampered copy made in the browser.</sub>

## The problem

A firmware update is the most privileged thing that happens to an embedded device: it replaces the code. Today one signing
key usually authorises it. If that key leaks, anyone can sign firmware the whole fleet trusts. In 2023, MSI's image-signing
keys were published after a breach. If the release infrastructure is compromised, malware ships with a valid signature, as
happened with ASUS ShadowHammer. If the key is lost, the devices can't be updated again. Espressif's own esp-pqc notes say a
lost ML-DSA key prevents trusted updates.

Threshold signing and key rotation aren't new; TUF and Uptane use them, with classical keys and vendor-hosted metadata.
Kiln's contribution is the combination:

- **The device itself verifies a post-quantum quorum** before it writes the image.
- **Maintainer keys live on QoreChain** with proof of possession.
- **Every approval, revocation, pause and set change is checked on chain** by the `pqcVerify` precompile, leaving a public
  record.
- **Key replacement needs no reflash.**

**Who it's for:** firmware and release engineers who sign updates, fleet operators who need to revoke or pause a rollout, and
device makers working towards NSA CNSA 2.0, which puts firmware signing first in line for post-quantum signatures.

## What Kiln protects, and what it doesn't

| Kiln does                                                                                                       | Kiln does not                                                                                                             |
| --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Refuse any release without `k` valid ML-DSA-87 signatures from the current maintainer set (`E_QUORUM`)          | Judge what an image does: if the quorum approves a compromised build, devices install it                                  |
| Refuse an image whose SHA-256 differs from the approved one, and never boot it (`E_HASH`)                       | Avoid writing a tampered image: the hash is checked while streaming into the inactive slot, which is never activated      |
| Refuse older counters (`E_ROLLBACK`), revoked releases (`E_REVOKED`), replayed fleet status (`E_BEACON_REPLAY`) | Protect availability: a compromised service or beacon signer can delay updates or hide a revocation or pause from devices |
| Keep authority off EVM keys: the contract has no owner, and `msg.sender` is never an authority                  | Replace ESP32 secure boot or flash encryption, which are not enabled in the demo firmware                                 |
| Replace a lost or stolen key with a set update signed by the old and the new quorum                             | Recover if the old quorum itself is lost                                                                                  |

The full threat model, including the beacon signer's role, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## How it works

```mermaid
flowchart LR
  subgraph M["Maintainers (2 of 3)"]
    QX["QoreX wallet or kiln CLI<br/>ML-DSA-87 signArbitrary"]
  end
  subgraph S["Kiln service (untrusted for authenticity)"]
    API["API + relayer<br/>scoped EVM window"]
    IDX["Indexer<br/>(rebuilds from chain)"]
    BEA["Beacon signer<br/>(freshness only)"]
    ART[("Images by SHA-256")]
  end
  subgraph C["QoreChain diana"]
    REG["KilnRegistry<br/>no owner"]
    PQ["pqcVerify 0x…0a01<br/>pqcKeyStatus 0x…0a02"]
  end
  subgraph D["Device (trusts only its pinned genesis set)"]
    DEV["ESP32-C3 agent / WASM core<br/>quorum · hash · counter · revocation"]
  end
  QX -->|signed statement| API -->|relay| REG --> PQ
  IDX --> REG
  DEV -->|offer, signatures, beacon, image| API
  BEA --> DEV
```

1. **Build:** `idf.py build` produces the `.bin`. Kiln parses the ESP-IDF header and computes the SHA-256.
2. **Approve:** each maintainer signs the exact release statement (`kiln/release/v1`: chain, registry, fleet, set version,
   counter, image hash). A relayer submits the signature through a scoped EVM window. `KilnRegistry` rebuilds the statement
   itself and accepts it only if `pqcKeyStatus` reports a registered, possession-proven ML-DSA-87 key with the pinned hash,
   and `pqcVerify` accepts the signature.
3. **Verify on the device:** the device checks the beacon, the maintainer-set chain back to its pinned genesis, the counter,
   the revocation list and the quorum, all in portable C. Only then does it download, hash and switch slots.
4. **Install or refuse:** every refusal has a stable code (`spec/STATEMENTS.md`). A failed self-test rolls back to the
   previous slot.

## Where the post-quantum checks are

| What                                                     | Code                                                                                                                                                                                                                           |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pqcVerify` and `pqcKeyStatus` wrappers (fail closed)    | [`contracts/src/PqcPrecompiles.sol`](contracts/src/PqcPrecompiles.sol#L15)                                                                                                                                                     |
| Key checks and signature verification for every action   | [`_check` and `_verify`](contracts/src/KilnRegistry.sol#L516), [`_quorum`](contracts/src/KilnRegistry.sol#L531)                                                                                                                |
| Canonical statements (TypeScript, C and Solidity agree)  | [`spec/STATEMENTS.md`](spec/STATEMENTS.md), [`KilnStatements.sol`](contracts/src/KilnStatements.sol), [`statements.ts`](packages/kiln-core-ts/src/statements.ts), [`statements.c`](firmware/components/kiln_core/statements.c) |
| Device-side quorum check                                 | [`kiln_accept_release` in `core.c`](firmware/components/kiln_core/core.c#L186)                                                                                                                                                 |
| QoreX `signArbitrary` integration                        | [`apps/console/src/qorex.tsx`](apps/console/src/qorex.tsx)                                                                                                                                                                     |
| Scoped EVM window manager (`allowed_targets` = registry) | [`apps/service/src/window/manager.ts`](apps/service/src/window/manager.ts)                                                                                                                                                     |
| Contract tests: quorum, drift, rotation, replay          | [`contracts/test/`](contracts/test/), 44 Foundry tests                                                                                                                                                                         |

## QoreChain integration

| Feature                                     | Used for                                                                  | Proof                                                           |
| ------------------------------------------- | ------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `pqcVerify` precompile                      | Verifies every approval, revocation, pause, set change on chain           | Live check (EVIDENCE row 7); registry transactions (rows 11–12) |
| `pqcKeyStatus` precompile                   | Key must be registered, ML-DSA-87, possession-proven, hash-pinned         | Same transactions; `KeyDrift` tests                             |
| `MsgRegisterPQCKeyV2` (proof of possession) | Five accounts registered                                                  | EVIDENCE row 8                                                  |
| Scoped EVM window                           | Relayer can only call the registry; deploy used a separate, closed window | EVIDENCE rows 9–10                                              |
| `@qorechain/sdk`, `@qorechain/qoresign`     | Native signing, address handling, QoreSign v1 messages                    | `packages/kiln-chain`, `packages/kiln-cli`                      |

**Testnet addresses** (`deployments/diana.json`): registry `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e`, statements
library `0xa456778c00416c40471d75e7050fe6091af55546`, deployer `qor1v23tdjpqttpzva29dm9v22jws68hwfrav5q7sx`, relayer
`qor1ldpwrn5ljh2tp8ymgg8kfpme6mqd8a6jemxkqf`, demo maintainers `qor1z5w5hu682x52xgejck8dw536r3rqpv4d0elc4g`,
`qor1avv2a8mvj32cy3wvtdulrg4eakv2vvf8jphwga`, `qor1chqm6qfv7z8u20ca9677nstvwx89flchutknyk`. The explorer has no source
verification, so the exact source and compiler settings are in this repo (`contracts/foundry.toml`, `docs/audit/`).

## Status, stated plainly

| Part                                                                     | State                                                                                                             |
| ------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| Statement format with byte-exact vectors (TypeScript, C, Solidity agree) | Done                                                                                                              |
| `KilnRegistry` on diana; live fleet, approvals, release 2, revocation    | Done; every hash in [docs/EVIDENCE.md](docs/EVIDENCE.md) rows 7–13                                                |
| Hosted service + console                                                 | Done; state rebuilt from the chain; all six `/try` scenarios checked on the hosted site                           |
| Device core in C (+ WASM), host tests, fuzzers                           | Done                                                                                                              |
| ESP32-C3 firmware under Espressif QEMU                                   | Done against a **local** chain ([UART log](evidence/qemu/e2e-uart.log)); self-test rollback not yet run           |
| QCAI audit                                                               | Two automated scans (75/100, 72/100), findings mapped in [docs/AUDIT.md](docs/AUDIT.md). Not an independent audit |
| Real QoreX wallet signing                                                | **Not verified end to end.** Live approvals were signed with the `kiln` CLI (same key type and message format)    |
| Physical ESP32 hardware                                                  | **Not tested**                                                                                                    |
| Sealed (encrypted) releases, on-device identity provisioning, receipts   | **Not implemented**                                                                                               |
| Demo maintainers                                                         | All three demo keys are held by one person                                                                        |

## Run it locally

Prerequisites: Node 22, pnpm 10, Foundry (`forge`, `anvil`) v1.10.1, Docker (for the pinned Emscripten WASM build), and
clang (for the fuzzers). The ESP-IDF v6 and QEMU firmware build runs in the pinned `espressif/idf` image
(`scripts/build-firmware.sh`).

```sh
pnpm install
./scripts/setup-contracts.sh && (cd contracts && forge build)
pnpm wasm:build                                              # WASM device core (Docker)
pnpm --filter @kiln/console build
pnpm --filter @kiln/service exec tsx test/demo-server.ts &   # seeded local fleet on anvil (precompile test doubles)
pnpm --filter @kiln/console exec vite preview --port 4173    # then open http://127.0.0.1:4173/try
```

The local demo uses precompile **test doubles** on anvil. To run against diana, copy `.env.example` to `.env` and fill in
the funded testnet accounts. Every variable is described there, and the service refuses to start with missing or unsafe
values. Deployment and operations are covered in [docs/RUNBOOK.md](docs/RUNBOOK.md). The hosted build is
`deploy/Dockerfile` on Railway.

## Tests

```sh
pnpm test                                          # TypeScript: core 180 (incl. 12 WASM), chain 8, CLI 3, service 13
cd contracts && forge test                         # 44 Foundry tests: unit, fuzz, invariant
make -C firmware/components/kiln_core/test         # C host tests
firmware/components/kiln_core/test/run-fuzz.sh 60  # libFuzzer with ASan/UBSan (clang)
pnpm --filter @kiln/console e2e                    # Playwright: six verdicts, axe light+dark, 390px layout
node packages/kiln-core-ts/scripts/pqcverify-live.mjs   # read-only pqcVerify check against diana
```

CI (`.github/workflows/ci.yml`) runs all of these except the live check and the QEMU firmware build, plus a secret scan.

![A release page: two of three maintainers approved, each verified on QoreChain, with the exact statement they signed](docs/img/release.png)

## Repository map

| Path           | What                                                                   |
| -------------- | ---------------------------------------------------------------------- |
| `spec/`        | Statement spec and cross-language test vectors                         |
| `contracts/`   | `KilnRegistry`, `KilnStatements`, precompile wrappers, Foundry tests   |
| `firmware/`    | ESP-IDF v6 OTA agent and the portable C core `kiln_core`               |
| `wasm/`        | WebAssembly build of the device core                                   |
| `packages/`    | `kiln-core-ts`, `kiln-chain` (QoreChain clients), `kiln` CLI           |
| `apps/service` | API, relayer, scoped window manager, indexer, beacon signer            |
| `apps/console` | Web console, `/try`, `/verify`                                         |
| `deploy/`      | Dockerfile and start script for the hosted build                       |
| `deployments/` | diana addresses and deployment transactions                            |
| `evidence/`    | Raw evidence: QEMU UART log, live-loop record                          |
| `docs/`        | Judges, architecture, threat model, evidence, audit, runbook, AI usage |

## Roadmap

1. Verify the QoreX `signArbitrary` flow end to end with a real wallet.
2. Run the firmware on a physical ESP32-C3 against diana, including the failed self-test rollback.
3. Enable on-device identity provisioning and signed install receipts on chain.
4. Add sealed releases (ML-KEM-1024 + X25519 via QoreSeal epoch keys).
5. Bring the manifest in line with the IETF SUIT (RFC 9124) profile.

## Credits

Kiln is built on these open-source projects and QoreChain kits:

- **QoreChain:** `@qorechain/sdk`, `@qorechain/qoresign`, the `pqcVerify`/`pqcKeyStatus` precompiles and the diana testnet.
- **Cryptography:** [mldsa-native](https://github.com/pq-code-package/mldsa-native) (ML-DSA-87 in C, Apache-2.0/ISC/MIT),
  [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) and [@noble/hashes](https://github.com/paulmillr/noble-hashes),
  [B-Con crypto-algorithms](https://github.com/B-Con/crypto-algorithms) SHA-256 (public domain), and
  [@scure/bip39](https://github.com/paulmillr/scure-bip39).
- **Chain and contracts:** [Foundry and forge-std](https://github.com/foundry-rs/foundry), [viem](https://viem.sh), and
  [CosmJS](https://github.com/cosmos/cosmjs) (`@cosmjs/proto-signing`).
- **Device:** [ESP-IDF](https://github.com/espressif/esp-idf) and Espressif QEMU, and [Emscripten](https://emscripten.org).
- **Service:** [Fastify](https://fastify.dev) (with cookie, CORS, multipart and rate-limit), [Drizzle ORM](https://orm.drizzle.team),
  [better-sqlite3](https://github.com/WiseLibs/better-sqlite3), [pino](https://getpino.io), [zod](https://zod.dev) and
  [prom-client](https://github.com/siimon/prom-client).
- **Console:** [React](https://react.dev), [TanStack Router and Query](https://tanstack.com), [Radix UI Dialog](https://www.radix-ui.com),
  [Tailwind CSS](https://tailwindcss.com) and [Vite](https://vite.dev).
- **Tooling:** TypeScript, Vitest, Playwright with axe-core, ESLint, Prettier and tsx.

Third-party notices are in [NOTICE](NOTICE). How AI was used to build Kiln is in [docs/AI_USAGE.md](docs/AI_USAGE.md).

## Licence

Apache-2.0, see [LICENSE](LICENSE). Report security issues as described in [SECURITY.md](SECURITY.md).
