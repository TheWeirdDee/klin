# Threat model

| Attacker                               | Outcome                                                                                                                                              |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Compromised Kiln service               | Cannot make a device install anything: no approval is valid without a quorum signature. Can withhold or delay updates (availability).                |
| Compromised build pipeline             | Image hash is part of the signed statement; a changed image fails `E_HASH`. Maintainers must sign what they actually built.                          |
| One stolen maintainer key              | Below quorum, nothing ships. Key drift is detected through pinned key hashes (`KeyDrift`).                                                           |
| Network attacker / replayed old status | Beacons carry a sequence number and expiry; replay fails `E_BEACON_REPLAY`. Rolled-back images fail `E_ROLLBACK`. Revoked releases fail `E_REVOKED`. |
| Quantum adversary against signatures   | Statements are signed with ML-DSA-87 (post-quantum).                                                                                                 |
| Malformed statements                   | Parsers are fuzzed (libFuzzer with ASan/UBSan) with a parse-then-render round-trip invariant.                                                        |

## Known limits, not hidden

- **Demo trust is collapsed.** In the demo one person holds all three maintainer keys. The security claim only holds when the
  keys are held by different people.
- **Availability is not protected.** A malicious relay can refuse to forward.
- **No audit has been done.** See `AUDIT.md`. The contract and C code have been tested and fuzzed by their author only.
- **The unit tests use precompile doubles.** Real ML-DSA-87 verification on diana is evidenced separately: `pqcVerify` probes
  (row 7) and the live loop (rows 9 to 11), where the deployed registry accepted real maintainer signatures. That run is one fleet, once.
- **QoreX signing shape is unverified.** The `signArbitrary` response shape could not be confirmed against a real wallet;
  the console treats it defensively and CI uses a test double.
- **QEMU is not hardware.** Emulated timings are not hardware timings, and flash wear, brown-out and radio behaviour are untested.
- **Secure boot and flash encryption** are not enabled in the demo firmware; Kiln authenticates updates, it does not by itself
  protect against someone with physical flash access.
