# Architecture

```
 maintainers (QoreX wallets, ML-DSA-87)            devices (ESP32, kiln_core in C)
        │  sign statement text                          ▲  beacon + release + sigs + image
        ▼                                               │
   console / kiln CLI ──► service ──► relay ──► KilnRegistry (QoreChain diana)
                            │  ▲                      │ pqcVerify, pqcKeyStatus
                            │  └── indexer ◄──────────┘ events + calldata
                            └── beacon signer (two-node agreement) ──► devices
```

## Trust boundaries

- **Authority lives in signatures, not in the service.** The service relays and indexes. It cannot create an approval: the
  registry verifies each ML-DSA-87 signature through the `pqcVerify` precompile and the device verifies the quorum again.
- **The device is the last check.** `kiln_core` (portable C) is the same code in firmware, host tests and the WebAssembly
  build used by `/try`. It refuses before writing flash.
- **The registry has no owner.** Membership changes need the old set's quorum and the new set's quorum.

## Components

| Component            | Notes                                                                                                                                                                                                                                                             |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `spec/STATEMENTS.md` | Canonical text of eight statements (`fleet-set`, `release`, `revoke`, `pause`, `device-enroll`, `device-remove`, `install`, `beacon`, all `/v1`). The signed message is `qorechain-msg-v1\|chain\|data`. Verified live that `pqcVerify` needs the prefixed bytes. |
| `contracts/`         | `KilnRegistry` (quorum, set rotation, key-drift detection with pinned key hashes, receipts) and the `KilnStatements` library. Precompile test doubles exist only under `contracts/test`.                                                                          |
| `firmware/`          | ESP-IDF v6.0.3, mbedTLS 4/PSA. `kiln_core` (statements, quorum, JSON, base64), `kiln_crypto` (mldsa-native, pinned commit), `kiln_store`, `kiln_net`, `kiln_ota` (A/B, streaming SHA-256, self-test, rollback).                                                   |
| `apps/service`       | Fastify + Drizzle/SQLite. Scoped EVM window manager, serial idempotent relay that persists signed transactions, indexer that recovers signatures from calldata, content-addressed artifacts, SSE, sign-in by SIWQ or QoreX `signArbitrary`.                       |
| `apps/console`       | React 19, TanStack Router/Query, light and dark themes, virtual device in a Web Worker.                                                                                                                                                                           |
| `packages/`          | `kiln-core-ts` (statements, image, device logic), `kiln-chain`, `kiln` CLI with an encrypted local keystore.                                                                                                                                                      |

## Device decision order

beacon signature and freshness → fleet-set chain to the pinned genesis → pause → release statement parse and domain →
anti-rollback counter → revocation → quorum of distinct pinned signers → image size and streaming hash → slot switch →
self-test → confirm or roll back. Time is fail-closed: without trustworthy time a beacon is not accepted.
