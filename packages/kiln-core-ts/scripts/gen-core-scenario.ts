// Generates firmware/components/kiln_core/test/scenario_data.h: real ML-DSA-87 signatures (QoreSign) over sets,
// beacons and releases for the C host tests. Names map to hex strings.
import { writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { pqKeyFromSeed, pqSign } from "@qorechain/qoresign";
import {
  renderStatement,
  signedMessage,
  statementBytes,
  toHex,
  revokedListText,
  type Statement,
} from "../src/index.js";

const CHAIN = "qorechain-diana";
const REG = "0x4b494c4e00000000000000000000000000000001";
const FLEET = "0123456789abcdef";
const NAME = "Pond Sensors";
const T0 = 1796227200n;
const dom = { chain: CHAIN, registry: REG, fleet: FLEET, name: NAME };
const seedOf = (n: string) => sha256(statementBytes(`kiln-core-scenario/${n}`));
const A: Record<string, ReturnType<typeof pqKeyFromSeed> & { address: string }> = {};
for (const n of ["ada", "tolu", "musa", "musa2", "mallory", "beacon", "beacon2"]) {
  A[n] = {
    ...pqKeyFromSeed(seedOf(n)),
    address: "0x" + toHex(sha256(statementBytes(`kiln-core-addr/${n}`))).slice(0, 40),
  };
}
const items: [string, string][] = [];
const put = (k: string, hex: string) => items.push([k, hex]);
const hx = (u: Uint8Array) => toHex(u);
const sortBy = (xs: string[]) =>
  [...xs].sort((a, b) => (BigInt(A[a]!.address) < BigInt(A[b]!.address) ? -1 : 1));
const keyHash = (n: string) => hx(sha256(A[n]!.publicKey));
for (const n of Object.keys(A)) put(`pk.${n}`, hx(A[n]!.publicKey));
const sign = (key: string, label: string, text: string, chain = CHAIN) =>
  put(`${label}.${key}`, hx(pqSign(A[key]!.secretKey, signedMessage(chain, text))));
const stmt = (label: string, s: Statement, signers: string[], chain = CHAIN) => {
  const text = renderStatement(s);
  put(label, hx(statementBytes(text)));
  for (const w of signers) sign(w, label, text, chain);
  return text;
};

const v1 = sortBy(["ada", "tolu", "musa"]);
const v2 = sortBy(["ada", "tolu", "musa2"]);
const setStmt = (members: string[], version: number, previous: string, beacon: string): Statement => ({
  type: "fleet-set",
  ...dom,
  setVersion: version,
  threshold: 2,
  members: members.map((m) => ({ address: A[m]!.address, keySha256: keyHash(m) })),
  beacon: keyHash(beacon),
  previous,
});
const genText = stmt("gen", setStmt(v1, 1, "0".repeat(64), "beacon"), v1);
const genHash = hx(sha256(statementBytes(genText)));
put("gen.sha256", genHash);
put("order.v1", v1.join(","));
put("order.v2", v2.join(","));
// second set: replaces musa with musa2 and rotates the beacon key; signed by the old quorum and the new quorum
stmt("set2", setStmt(v2, 2, genHash, "beacon2"), ["ada", "tolu", "musa", "musa2"]);
stmt("set2.badprev", setStmt(v2, 2, "11".repeat(32), "beacon2"), ["ada", "tolu", "musa2"]);
stmt("set3.skip", setStmt(v2, 3, genHash, "beacon2"), ["ada", "tolu", "musa2"]);
stmt(
  "set2.otherchain",
  {
    ...(setStmt(v2, 2, genHash, "beacon2") as Extract<Statement, { type: "fleet-set" }>),
    chain: "qorechain-vladi",
  },
  ["ada", "tolu", "musa2"],
  "qorechain-vladi",
);

const beacon = (
  setVersion: number,
  seq: bigint,
  latest: number,
  revoked: number[],
  paused: boolean,
  issued: bigint,
  over: Partial<Extract<Statement, { type: "beacon" }>> = {},
): { s: Statement; list: string } => {
  const list = revokedListText(revoked);
  return {
    list,
    s: {
      type: "beacon",
      ...dom,
      setVersion,
      beaconSeq: seq,
      latestCounter: latest,
      revokedSha256: hx(sha256(statementBytes(list))),
      paused,
      epoch: 1,
      registryBlock: 11154911n,
      issued,
      expires: issued + 21600n,
      ...over,
    },
  };
};
const bea = (label: string, b: { s: Statement; list: string }, signer: string) => {
  stmt(label, b.s, [signer]);
  put(`${label}.revoked`, b.list);
};
bea("bea.s5", beacon(1, 5n, 7, [], false, T0), "beacon");
bea("bea.s6", beacon(1, 6n, 7, [3, 5], false, T0), "beacon");
bea("bea.s7paused", beacon(1, 7n, 7, [], true, T0), "beacon");
bea("bea.s4old", beacon(1, 4n, 7, [], false, T0), "beacon");
bea("bea.s20exp", beacon(1, 20n, 7, [], false, T0 - 30000n), "beacon");
bea("bea.s21badsig", beacon(1, 21n, 7, [], false, T0), "mallory");
bea("bea.s22latest9", beacon(1, 22n, 9, [], false, T0), "beacon");
bea("bea.s23v2", beacon(2, 23n, 7, [], false, T0), "beacon");
bea("bea.v2.s30", beacon(2, 30n, 8, [], false, T0), "beacon2");
bea("bea.v2.s31", beacon(2, 31n, 8, [], false, T0), "beacon2");
// a beacon whose revoked list text does not match its hash
put("bea.s24badlist.revoked", "1,2");
stmt("bea.s24badlist", beacon(1, 24n, 7, [], false, T0).s, ["beacon"]);

const release = (
  counter: number,
  setVersion: number,
  over: Partial<Extract<Statement, { type: "release" }>> = {},
): Statement => ({
  type: "release",
  ...dom,
  setVersion,
  project: "kiln-demo-sensor",
  version: `1.4.${counter}`,
  counter,
  target: "esp32c3",
  imageSha256: hx(sha256(statementBytes(`image-${counter}`))),
  imageSize: 800000 + counter,
  payload: "plain",
  payloadSha256: hx(sha256(statementBytes(`image-${counter}`))),
  epoch: 0,
  ...over,
});
for (let c = 1; c <= 9; c++) stmt(`rel${c}`, release(c, 1), ["ada", "tolu", "musa", "mallory"]);
stmt(
  "rel.vladi",
  { ...(release(5, 1) as Extract<Statement, { type: "release" }>), chain: "qorechain-vladi" },
  ["ada", "tolu"],
  "qorechain-vladi",
);
stmt(
  "rel.otherreg",
  { ...(release(5, 1) as Extract<Statement, { type: "release" }>), registry: "0x" + "cd".repeat(20) },
  ["ada", "tolu"],
);
stmt(
  "rel.otherfleet",
  { ...(release(5, 1) as Extract<Statement, { type: "release" }>), fleet: "fedcba9876543210" },
  ["ada", "tolu"],
);
// wrong target: the TS renderer only allows esp32c3, so build this one by text substitution (and sign the result)
{
  const t = renderStatement(release(5, 1)).replace("target: esp32c3", "target: esp32s3");
  put("rel.s3target", hx(statementBytes(t)));
  for (const w of ["ada", "tolu"]) sign(w, "rel.s3target", t);
}
stmt(
  "rel.sealed",
  release(8, 1, { payload: "sealed", payloadSha256: hx(sha256(statementBytes("sealed-8"))), epoch: 1 }),
  ["ada", "tolu", "musa"],
);
for (let c = 6; c <= 9; c++) stmt(`rel${c}v2`, release(c, 2), ["ada", "tolu", "musa2", "musa"]);
put("img.5.sha256", hx(sha256(statementBytes("image-5"))));
put("sealed.8.sha256", hx(sha256(statementBytes("sealed-8"))));

let h =
  "/* Generated by packages/kiln-core-ts/scripts/gen-core-scenario.ts. Do not edit. Real ML-DSA-87 signatures. */\n#ifndef SCENARIO_DATA_H\n#define SCENARIO_DATA_H\n";
h += `#define SC_CHAIN "${CHAIN}"\n#define SC_REGISTRY_HEX "${REG.slice(2)}"\n#define SC_FLEET_HEX "${FLEET}"\n#define SC_T0 ${T0}ULL\n`;
h += "static const struct { const char *name; const char *hex; } SC_ITEMS[] = {\n";
for (const [k, v] of items)
  h += `    {"${k}", "${/^[0-9a-f]+$/.test(v) ? v : Buffer.from(v).toString("hex")}"},\n`;
h += "};\n#endif\n";
writeFileSync(new URL("../../../firmware/components/kiln_core/test/scenario_data.h", import.meta.url), h);
console.log(`scenario: ${items.length} items`);
