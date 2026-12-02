# Evidence

Only things that were actually run are listed. Anything not here has not been done.

| # | Claim | Evidence | Environment |
| --- | --- | --- | --- |
| 1 | Statement vectors agree across TypeScript, C and Solidity | `spec/vectors/`, `pnpm test`, `contracts/test/Vectors.t.sol`, C host tests | local |
| 2 | Registry quorum, rotation, revocation, key drift, receipts | `forge test` (47 tests incl. fuzz and invariants) | local, **precompile doubles** |
| 3 | Real firmware refuses 1 of 2, installs at 2 of 2, A/B switch, self-test, anti-rollback | `evidence/qemu/e2e-uart.log` (unedited UART) | Espressif QEMU 9.2.2, ESP32-C3, service on **local EVM with doubles** |
| 4 | Six refusal and install scenarios in a browser | `apps/console/e2e/console.spec.ts` | Chromium, real WASM device, seeded local fleet |
| 5 | Accessibility (axe, WCAG 2 A/AA) on ten pages, light and dark; no horizontal scroll at 390px | same suite | Chromium |
| 7 | `pqcVerify` (`0x…0a01`) is live on diana and behaves as `KilnRegistry` assumes: ABI `pqcVerify(bytes,bytes,bytes)`, 32-byte return, `1` for a valid pure ML-DSA-87 signature (empty context, 2592-byte key, 4627-byte signature) over `qorechain-msg-v1\|qorechain-diana\|…`, `0` when one message byte is flipped | `node packages/kiln-core-ts/scripts/pqcverify-live.mjs` (read-only `eth_call`), run 2026-12-02 18:29 UTC at blocks 11161247 / 11161248 | **live diana**, both public EVM nodes, chain ID 9800 |
| 6 | Parser fuzzing, no crash or round-trip failure | `run-fuzz.sh 20`: 725,317 runs on the statement parsers and 8,613,868 on the JSON tokenizer, 20 s each (longer runs not done) | local clang, ASan and UBSan |

## Not done

* Deployment to QoreChain diana and any live transaction hash. The deployer account was never funded and the owner's
  deploy approval was never received, so no address or hash appears anywhere in this repository.
* QCAI audit (stage 1 or 2), real hardware run, self-test-failure rollback run in QEMU, public hosting, video.
* The earlier time-pressure sections of the plan (sealed releases, on-device identity provisioning) are not implemented.
