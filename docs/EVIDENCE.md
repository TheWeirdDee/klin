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
| 8 | ML-DSA-87 keys registered with proof of possession (`MsgRegisterPQCKeyV2`) for the deployer, relayer and three demo maintainers | [`2ECA3C0D64…`](https://explore.qore.network/tx/2ECA3C0D64E8C47AB7848E689936D2CAB42D7A77B49EC6D173A340E58BF8154F), [`2AD0281243…`](https://explore.qore.network/tx/2AD02812438EC6B2BCD4450EA120E181B68654502CA27C616B12E71D95AF667A), [`96E3BCF887…`](https://explore.qore.network/tx/96E3BCF8879FFFDFF5E79B35E8A93489C90E1110A1A594EA421D64D9B4CF6DE8), [`4D5493956F…`](https://explore.qore.network/tx/4D5493956FE7CF6B5048AE7BAD790DFDC9252A930548DDC365F627B4716B67F5), [`96009AD71B…`](https://explore.qore.network/tx/96009AD71BEDFFCE69499A7823996B059DC8F544B93AD3A869935F35058AD945) | **live diana** |
| 9 | `KilnStatements` and `KilnRegistry` deployed under an unscoped EVM window that was then closed; the on-chain runtime code equals the compiled code linked to the real library address and `chainId()` returns `qorechain-diana` | library `0xa456778c00416c40471d75e7050fe6091af55546` [`0xe521bb11…`](https://explore.qore.network/tx/E521BB116E1A82E7E1EF792348F32B9E04DE4D5658802AA24AF83CE5E0A7A032), registry `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e` [`0x4309f39e…`](https://explore.qore.network/tx/4309F39EC273C61A44E86366D4F1AF71547A5C34CC9FFBD3D9DB43F8136673AF), window opened [`484B43B8B2…`](https://explore.qore.network/tx/484B43B8B2CF23CF15724A653EE3C71DD77C86379168F6860758C3413D67B587), closed [`40705812FA…`](https://explore.qore.network/tx/40705812FAB421DE5388930A57E0B2573BF47B228EF8F839182EE4D3387FC30A), `deployments/diana.json` | **live diana** (blocks 11162393, 11162394) |
| 10 | Relayer EVM window scoped to exactly the registry | [`B304C0F265…`](https://explore.qore.network/tx/B304C0F265C3BCC130B7E2B0F5B09D4B8556430196AD99A0EE85D5B5E7008B48) | **live diana** |
| 11 | Live loop through the real service: Pond Sensors fleet (2 of 3) created; release proposed with approval 1 of 2; the real device core refused it (`E_QUORUM`, 1 of 2); approval 2 of 2 made it Ready; a signed beacon was issued; the device accepted the release (`OK`, 2 of 2) and checked the served image | fleet `43c12d5060440f95`: created [`0x6ecba757…`](https://explore.qore.network/tx/6ECBA75795624672867288871026408988944B437C775AD4D3EA474ABD2C4BDF), proposed [`0xd9163ecf…`](https://explore.qore.network/tx/D9163ECF97E9A1AE8C8C4B798D3BFAE2F5751B7D401D300E9E5E71E0AFED6757), ready [`0xb094862b…`](https://explore.qore.network/tx/B094862B58AD51A4FF4CDAE054B9C3445677469EDD8D5F622EE3FB6AA335BA88); full log `evidence/diana/live-loop.json`, firmware image `evidence/diana/kiln-demo-sensor.bin` | **live diana**; maintainer signatures are real ML-DSA-87 verified on chain by `pqcVerify`; device = real `kiln_core` compiled to WebAssembly (not an ESP32) |

## Not done

* In the live loop the maintainers' three keys are all held by one person (the demo), and the device is the WebAssembly build,
  not hardware. The ESP32 firmware has only been run in QEMU against a local EVM (row 3).
* The registry was deployed by a generated deployer account, not the owner's personal wallet; the registry has no owner, so
  the deployer has no special power.
* QCAI audit (stage 1 or 2), real hardware run, self-test-failure rollback run in QEMU, public hosting, video.
* Sealed releases and on-device identity provisioning are not implemented.
