# For judges

**What to look at in five minutes**

1. Open the `/try` page (see README for the three commands). Attempt each of the six installs and read the refusal reasons.
   That is the real device code running in your browser.
2. Read `evidence/qemu/e2e-uart.log`: the real ESP32-C3 firmware under QEMU refusing a one-signature release and installing at
   two signatures.
3. Read `docs/EVIDENCE.md` for what is proven and `docs/THREAT_MODEL.md` for the limits.

**Live on diana:** registry `0x2f7a147e676c0b983e64bcde0a49d69b418eb81e`; fleet `43c12d5060440f95` went through propose, one approval (device refused), second approval (device accepted). Hashes with explorer links are in `docs/EVIDENCE.md` rows 8 to 11 and `deployments/diana.json`.

**What is missing, honestly:** no audit, no run on real ESP32 hardware (the live-loop device is the WebAssembly build; the firmware ran in QEMU against a local chain). The README status table says so.

**Why it fits Post-Quantum dApp:** the authority to update a device is ML-DSA-87 signatures, verified on chain by the
QoreChain precompile and again on the device, so a future quantum attacker cannot forge a firmware approval.
