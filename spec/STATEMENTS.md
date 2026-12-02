# Kiln statement and cryptography specification

Normative. Extracted verbatim from the product specification, section 14. Corrections found by live verification are listed in docs/PROTOCOL.md under "Verified corrections".

This section is normative. TypeScript (`packages/kiln-core-ts/src/statements.ts`), C (`firmware/components/kiln_core/statements.c`) and Solidity (`contracts/src/KilnStatements.sol`) MUST produce byte-identical output for every vector in `spec/vectors/statements-v1.json` (CI job `vectors`).

### 14.1 Common rules

- Encoding: UTF-8, ASCII subset only. Lines are joined by a single `\n` (0x0A). No `\r`. No trailing `\n` after the last line. No leading or trailing spaces on any line.
- Line 1 is the statement type, e.g. `kiln/release/v1`. Every other line is `key: value` (one ASCII space after the colon).
- Key order is fixed as listed. Repeated keys (`member`, `revoked`) appear in the order defined below.
- Integers: base-10, no sign, no leading zeros (`0` is written `0`). Ranges are stated per field.
- Hex: lowercase, fixed length, no `0x` prefix, except EVM addresses, which are `0x` + 40 lowercase hex characters.
- Chain: always `qorechain-diana` for this deployment (the renderer takes it as a parameter; tests also cover `qorechain-vladi` to prove domain separation).
- Registry: the KilnRegistry address (`0x…` lowercase).
- Fleet: 16 lowercase hex characters (8 random bytes from a CSPRNG).
- Strings: `name` matches `^[A-Za-z0-9 ._-]{1,48}$` and may not start or end with a space; `version` matches `^[0-9A-Za-z.+-]{1,32}$`; `project` matches `^[A-Za-z0-9._-]{1,32}$`; `reason` matches `^[A-Za-z0-9 .,:;()_-]{1,120}$`.
- Maximum `data` length: 4096 bytes (QoreX limit). Renderers MUST reject longer output.
- `data` MUST NOT start with `qorechain-` (QoreX reserves it). All Kiln types start with `kiln/`.

### 14.2 What is signed

For every statement:

```
M = UTF-8("qorechain-msg-v1|") || UTF-8(chainId) || UTF-8("|") || data
sig = ML-DSA-87.Sign(sk, M, ctx = "")      // FIPS 204 pure ML-DSA, empty context
```

This is exactly QoreSign message-signing v1, which QoreX `signArbitrary` produces for maintainers. `pqcVerify(pubkey, sig, M)` verifies it on chain (V-02). Devices and the beacon signer produce the same form with their own keys. Signature length 4627 bytes; public key 2592 bytes.

The QoreX signature object also carries a secp256k1 ADR-36 half. Kiln stores it in the service database and `/verify` checks it with `verifyMessageWithChain`, but **only the ML-DSA-87 half is authoritative** in the contract and on the device.

### 14.3 Key hashes

`keySha256 = SHA-256(raw 2592-byte ML-DSA-87 public key)` as returned by `pqcKeyStatus`. The REST record returns the same key in base64 (V-04: confirm the bytes are equal).

### 14.4 `kiln/fleet-set/v1`

```
kiln/fleet-set/v1
chain: qorechain-diana
registry: 0x<40 hex>
fleet: <16 hex>
name: <name>
set-version: <uint32, ≥ 1>
threshold: <uint8, 2..n>
member: 0x<40 hex> <64 hex keySha256>      (n lines, n = 2..7, sorted by address ascending as unsigned 160-bit numbers, no duplicates)
beacon: <64 hex SHA-256 of beacon public key>
previous: <64 hex SHA-256 of the previous set's data, or 64 zeros for set-version 1>
```

Transition rule (contract and device): set `v+1` is accepted iff its `previous` equals `SHA-256(data of set v)`, `set-version = v + 1`, `fleet`, `chain` and `registry` are unchanged, at least `threshold(v)` distinct members of set `v` signed it, and at least `threshold(v+1)` distinct members of set `v+1` signed it (a member in both sets counts for both). Genesis (v1) requires all `n` members.

### 14.5 `kiln/release/v1`

```
kiln/release/v1
chain: qorechain-diana
registry: 0x<40 hex>
fleet: <16 hex>
name: <fleet name>
set-version: <uint32>
summary: approve <project> <version> (counter <counter>) for <name>
project: <project>
version: <version>
counter: <uint32, ≥ 1>
target: esp32c3
image-sha256: <64 hex>          (SHA-256 of the plaintext app image .bin)
image-size: <uint32 bytes>
payload: plain | sealed
payload-sha256: <64 hex>        (SHA-256 of the bytes devices download; equals image-sha256 when plain)
epoch: <uint32>                 (0 when plain; the sealing epoch when sealed)
```

The `summary` line is derived from other fields; renderers generate it and the contract rebuilds it, so it cannot disagree with them.

### 14.6 Other statements

```
kiln/revoke/v1
chain: … / registry: … / fleet: … / name: … / set-version: …
counter: <uint32>
reason: <reason>

kiln/pause/v1
chain: … / registry: … / fleet: … / name: … / set-version: …
state: paused | active
pause-seq: <uint32, = stored pause-seq + 1>

kiln/device-enroll/v1
chain: … / registry: … / fleet: … / name: … / set-version: …
device: 0x<40 hex>
device-key: <64 hex SHA-256 of the device ML-DSA-87 public key>
kem-key: <64 hex SHA-256 of the device ML-KEM-1024 public key, raw 1568 bytes>
enroll-seq: <uint32>

kiln/device-remove/v1
chain: … / registry: … / fleet: … / name: … / set-version: …
device: 0x<40 hex>
new-epoch: <uint32, = current epoch + 1>

kiln/install/v1
chain: … / registry: … / fleet: … / name: …
device: 0x<40 hex>
set-version: <uint32>
counter: <uint32>
version: <version>
image-sha256: <64 hex>
result: installed | refused | rolled-back | running-revoked
code: <refusal code, or OK>
boot-seq: <uint32, strictly increasing per device>

kiln/beacon/v1
chain: … / registry: … / fleet: … / name: … / set-version: …
beacon-seq: <uint64, strictly increasing>
latest-counter: <uint32, 0 if none>
revoked-sha256: <64 hex SHA-256 of the revoked list text, see below>
paused: yes | no
epoch: <uint32>
registry-block: <uint64 EVM block number the state was read at>
issued: <unix seconds>
expires: <unix seconds, = issued + 21600>
```

(In the real format each `/`-separated item above is its own line in the order shown.)

Revoked list text: the revoked counters sorted ascending, each as a decimal, joined by `,`; empty string if none. `revoked-sha256 = SHA-256(that text)`. The service sends the list itself alongside the beacon; the device checks its hash.

### 14.7 Verification algorithms (device; the contract applies the on-chain subset)

`VerifyQuorum(statementData, sigs[], set)`:

1. For each `(memberIndex, sig)`: reject if `memberIndex` ≥ n or already seen; build `M`; `ML-DSA-87.Verify(pk[memberIndex], M, sig, ctx="")`; count valid.
2. Return `count ≥ set.threshold`.

`AcceptRelease(stmt, sigs, state)` checks in this order and stops at the first failure (code in brackets): parse OK [`E_PARSE`]; `chain`, `registry`, `fleet` match config [`E_DOMAIN`]; `target = esp32c3` [`E_TARGET`]; `set-version = state.set.version` [`E_SET_VERSION`]; fleet not paused per beacon [`E_PAUSED`]; `counter > state.installedCounter` [`E_ROLLBACK`]; `counter ≤ beacon.latest-counter` [`E_NOT_LATEST`]; counter not in revoked list [`E_REVOKED`]; quorum [`E_QUORUM`]; signer unknown [`E_SIGNER`] (reported when a signature verifies under no set key and quorum fails); payload sealed and no epoch key for `epoch` [`E_SEAL_NO_KEY`]; download size = `image-size` or sealed size [`E_SIZE`]; `payload-sha256` [`E_HASH`]; after decryption `image-sha256` [`E_HASH`].

### 14.8 Device key derivation

- Device seed `s` (32 bytes) = SHA-256(`"kiln/device-seed/v1"` || 32 bytes `esp_fill_random` || 32 bytes host entropy from the provisioning tool). In QEMU the hardware RNG is emulated; the host entropy is what makes the seed unpredictable there (V-20, stated in the README).
- ML-DSA-87 key pair: FIPS 204 `ML-DSA.KeyGen_internal(ξ)` with `ξ = HKDF-SHA256(s, salt="kiln", info="kiln/mldsa87/v1", L=32)`.
- secp256k1 private key: `HKDF-SHA256(s, "kiln", "kiln/secp256k1/v1", 32)`, reduced by rejection: if 0 or ≥ curve order, re-derive with info suffix `/1`, `/2`, …
- QoreSeal keys (ML-KEM-1024 + X25519): `sealKeysFromSeed(HKDF-SHA256(s, "kiln", "kiln/qoreseal/v1", 32))` using the exact QoreSeal v1 derivation, re-implemented in C and checked against `@qorechain/qoreseal` vectors (V-10).
- Address: Cosmos `secp256k1` account address = RIPEMD-160(SHA-256(33-byte compressed public key)); `qor1…` is its bech32 form; the EVM-form `0x…` used in statements is the same 20 bytes (V-17).

### 14.9 Sealed payload format

- Epoch key: a 32-byte random key managed by QoreSeal `EpochKeyManager` (TypeScript, purpose `"kiln-fleet-epoch"`, chain `qorechain-diana`). Each enrolled device receives `sealEpochKey(...)` output addressed to its recipient (ML-KEM-1024 key from the chain's KEM registry + X25519 key from its ML-DSA-87-signed recipient card). Hybrid mode (QoreSeal default).
- Content key: `K = HKDF-SHA256(epochKey, salt = fleetIdBytes(8) || BE32(epoch), info = "kiln/firmware/v1", L = 32)`.
- Payload bytes:

```
header  = "KILNSEAL" (8 bytes ASCII) || 0x01 (version) || BE32(epoch) || 0x00 0x00 0x00   (16 bytes)
nonce   = 12 random bytes
aad     = header || fleetIdBytes(8) || BE32(counter) || image-sha256 (32 bytes)
ct||tag = AES-256-GCM(K, nonce, plaintext image, aad)   (16-byte tag)
payload = header || nonce || ct || tag
```

- Device decrypts streaming (`mbedtls_gcm_update`) into the OTA partition, finishes with the tag check, then checks the plaintext SHA-256, and only then sets the boot partition. A tag failure erases nothing that is booted and reports `E_HASH`.

### 14.10 Libraries and parameters

| Use                            | Library                                                                                                | Notes                                                                                                      |
| ------------------------------ | ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| ML-DSA-87 on device/WASM       | `pq-code-package/mldsa-native` (C90, Apache-2.0 OR ISC OR MIT, CBMC proofs, used by liboqs and AWS-LC) | Pin a commit; build with ML-DSA-87 parameter set only; pure ML-DSA with context; measure stack/heap (V-14) |
| ML-KEM-1024 on device          | `pq-code-package/mlkem-native`                                                                         | Decapsulation only on device; pin commit (V-15)                                                            |
| secp256k1 on device            | `bitcoin-core/secp256k1`                                                                               | RFC 6979 deterministic, low-S output; pin tag (V-16)                                                       |
| SHA-256, HKDF, AES-GCM, X25519 | mbedTLS (ESP-IDF)                                                                                      | Hardware SHA/AES where available                                                                           |
| TypeScript ML-DSA/QoreSign     | `@qorechain/qoresign` 0.2.0, `@noble/post-quantum` (test vectors only)                                 |                                                                                                            |
| Sealing                        | `@qorechain/qoreseal` 0.1.0 (V-09)                                                                     |                                                                                                            |
