# For judges: Kiln in five minutes

Everything below uses the hosted build. You don't need a wallet, test QOR or local setup.

**Live:** https://kiln-production-408f54cd.up.railway.app · **Network:** QoreChain testnet `qorechain-diana` (EVM chain ID 9800) · **Registry:** `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e`

| Time      | Do this                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 0:00–0:30 | **The problem.** One leaked firmware signing key lets anyone ship firmware a whole fleet trusts, and a lost key ends updates. Kiln replaces the single key with a quorum: 2 of 3 maintainers must sign each image with ML-DSA-87.                                                                                                                                                                                                                            |
| 0:30–1:00 | **Open [`/try`](https://kiln-production-408f54cd.up.railway.app/try).** It runs a virtual ESP32-C3: Kiln's C verification core compiled to WebAssembly, fed the live Pond Sensors fleet from diana.                                                                                                                                                                                                                                                          |
| 1:00–2:00 | **Try to break it.** Click _Install with only one maintainer's signature_ (refused, `E_QUORUM`), _a copy with one byte changed_ (`E_HASH`), _an older release_ (`E_ROLLBACK`), _a revoked release_ (`E_REVOKED`) and _Replay an old fleet status_ (`E_BEACON_REPLAY`). Each verdict comes from the WebAssembly core checking real signatures, or a tampered copy made in your browser. No outcome is hard-coded per button.                                  |
| 2:00–3:00 | **Install the approved release.** Two valid maintainer signatures, so it's installed (counter 2). Use _Reset device_ to start over. Your virtual device runs in your browser and is private to you; its installed counter is saved in this browser (localStorage), so it survives reloads and later visits until you press _Reset device_.                                                                                                                   |
| 3:00–4:00 | **Check the chain.** [`docs/EVIDENCE.md`](EVIDENCE.md) rows 8–13 link every transaction: key registrations with proof of possession, the deployment, the scoped relayer window, fleet creation, approvals, release 2 and the revocation of release 3. [`/verify`](https://kiln-production-408f54cd.up.railway.app/verify) checks a statement in your browser against keys on QoreChain.                                                                      |
| 4:00–5:00 | **Read the code and the limits.** `pqcVerify`/`pqcKeyStatus` calls: [`PqcPrecompiles.sol`](../contracts/src/PqcPrecompiles.sol), used by `_verify` in [`KilnRegistry.sol`](../contracts/src/KilnRegistry.sol). Device check: [`core.c`](../firmware/components/kiln_core/core.c). Real firmware under QEMU: [`evidence/qemu/e2e-uart.log`](../evidence/qemu/e2e-uart.log). QCAI scans: [`AUDIT.md`](AUDIT.md). Limits: [`THREAT_MODEL.md`](THREAT_MODEL.md). |

## What is proven, and where

| Claim                                                                                             | Where it was shown                                                      |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `pqcVerify` accepts a valid ML-DSA-87 signature and rejects a one-byte change                     | Live diana, both nodes (`EVIDENCE.md` row 7)                            |
| The registry only accepts quorum-signed statements from possession-proven keys                    | Live diana transactions (rows 8–12) and 44 Foundry tests (with doubles) |
| The device refuses below quorum, tampered images, rollbacks, revoked releases and replayed status | Live `/try` (row 13), C host tests, QEMU firmware log (row 3)           |
| Approval state rebuilds from the chain alone                                                      | Hosted service started on an empty database (row 12)                    |

## Not done, or not proven

- **Hardware:** no run on a physical ESP32. The firmware ran in Espressif's QEMU against a local chain. The live diana device
  is the WebAssembly build.
- **Wallet:** no real QoreX `signArbitrary` signing has been verified end to end. Live approvals were signed by the `kiln` CLI
  with the same key format and message prefix.
- **Demo keys:** one person holds all three demo maintainer keys.
- **Not implemented:** sealed releases and on-device identity provisioning. Demo devices are not enrolled, so there are no
  on-chain install receipts.
- **Firmware hardening:** secure boot and flash encryption are not enabled in the demo firmware.
- **Audit:** two automated QCAI scans; no independent audit.

**Why it fits Post-Quantum dApp:** the authority to update a device is ML-DSA-87 signatures, verified on chain by
QoreChain's `pqcVerify` against `pqcKeyStatus` keys with proof of possession, and again on the device. Relayed transactions
go through a scoped EVM window limited to the registry.
