// Key derivation helpers. Beacon keys: HKDF-SHA256(KILN_BEACON_SEED_HEX, salt = fleet, info = "kiln/beacon/v1") -> ML-DSA-87 seed.
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { pqKeyFromSeed, type PqKeyPair } from "@qorechain/qoresign";
import { fromHex, statementBytes, toHex } from "@kiln/core";

/** `generation` 0 uses info "kiln/beacon/v1"; later generations (beacon key rotation by set update) append "/<n>". */
export function beaconKey(seedHex: string, fleetHex: string, generation = 0): PqKeyPair {
  const info = generation === 0 ? "kiln/beacon/v1" : `kiln/beacon/v1/${generation}`;
  const seed = hkdf(sha256, fromHex(seedHex), fromHex(fleetHex), statementBytes(info), 32);
  return pqKeyFromSeed(seed);
}
export const beaconKeyHash = (seedHex: string, fleetHex: string, generation = 0): string =>
  toHex(sha256(beaconKey(seedHex, fleetHex, generation).publicKey));

/** AES-256-GCM key for epoch secrets at rest, derived from KILN_EPOCH_MASTER_SEED_HEX. */
export function epochAtRestKey(masterHex: string): Uint8Array {
  return hkdf(
    sha256,
    fromHex(masterHex),
    statementBytes("kiln"),
    statementBytes("kiln/epoch-at-rest/v1"),
    32,
  );
}
