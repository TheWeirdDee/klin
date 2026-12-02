# For judges

**What to look at in five minutes**

1. Open the `/try` page (see README for the three commands). Attempt each of the six installs and read the refusal reasons.
   That is the real device code running in your browser.
2. Read `evidence/qemu/e2e-uart.log`: the real ESP32-C3 firmware under QEMU refusing a one-signature release and installing at
   two signatures.
3. Read `docs/EVIDENCE.md` for what is proven and `docs/THREAT_MODEL.md` for the limits.

**What is missing, honestly:** no live deployment on diana, no audit, no hardware run. The README status table says so.

**Why it fits Post-Quantum dApp:** the authority to update a device is ML-DSA-87 signatures, verified on chain by the
QoreChain precompile and again on the device, so a future quantum attacker cannot forge a firmware approval.
