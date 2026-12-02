// Generates contracts/test/fixtures/scenario.json: real ML-DSA-87 signatures (QoreSign, deterministic) over the
// exact statements the registry renders, for the Pond Sensors scenario. The precompile double in
// contracts/test/doubles accepts only these (pk, sig, message) triples.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { pqKeyFromSeed, pqSign, pqVerify } from "@qorechain/qoresign";
import { renderStatement, signedMessage, statementBytes, toHex, type Statement } from "../src/index.js";

const CHAIN = "qorechain-diana";
const REGISTRY = "0x4b494c4e00000000000000000000000000000001";
const FLEET = "0123456789abcdef";
const NAME = "Pond Sensors";
const dom = { chain: CHAIN, registry: REGISTRY, fleet: FLEET, name: NAME };

const actor = (n: string) => {
  const kp = pqKeyFromSeed(sha256(statementBytes(`kiln-test-seed/${n}`)));
  const address = "0x" + toHex(sha256(statementBytes(`kiln-test-addr/${n}`))).slice(0, 40);
  return { name: n, kp, address, pk: toHex(kp.publicKey), keyHash: toHex(sha256(kp.publicKey)) };
};
const A = Object.fromEntries(
  ["ada", "tolu", "musa", "musa2", "dev1", "dev2", "mallory"].map((n) => [n, actor(n)]),
) as Record<string, ReturnType<typeof actor>>;
const byAddr = (xs: string[]) =>
  [...xs].sort((a, b) => (BigInt(A[a]!.address) < BigInt(A[b]!.address) ? -1 : 1));

const triples: { pk: string; sig: string; msg: string }[] = [];
const sigs: Record<string, string> = {};
const index: string[] = [];
const data: Record<string, string> = {};
function sign(label: string, who: string, text: string, chain = CHAIN) {
  const m = signedMessage(chain, text);
  const sig = pqSign(A[who]!.kp.secretKey, m);
  if (!pqVerify(A[who]!.kp.publicKey, m, sig)) throw new Error("self-check failed");
  triples.push({ pk: A[who]!.pk, sig: toHex(sig), msg: toHex(m) });
  sigs[`${label}_${who}`] = toHex(sig);
  index.push(`${label} ${who} ${chain}`);
}
function stmt(label: string, s: Statement, signers: string[], chain = CHAIN) {
  const text = renderStatement(s);
  data[label] = toHex(statementBytes(text));
  for (const w of signers) sign(label, w, text, chain);
  return text;
}

const v1 = byAddr(["ada", "tolu", "musa"]);
const beaconKeyHash = toHex(sha256(statementBytes("kiln-test-beacon")));
const setV1 = (members: string[], version: number, previous: string): Statement => ({
  type: "fleet-set",
  ...dom,
  setVersion: version,
  threshold: 2,
  members: members.map((m) => ({ address: A[m]!.address, keySha256: A[m]!.keyHash })),
  beacon: beaconKeyHash,
  previous,
});
const genText = stmt("gen", setV1(v1, 1, "0".repeat(64)), v1);
// cross-domain replays: same statement text signed for another chain; and a statement naming another registry
sign("gen_vladi", "ada", genText, "qorechain-vladi");
stmt(
  "gen_otherreg",
  {
    ...(setV1(v1, 1, "0".repeat(64)) as Extract<Statement, { type: "fleet-set" }>),
    registry: "0x" + "cd".repeat(20),
  },
  ["ada"],
);
const genHash = toHex(sha256(statementBytes(genText)));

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
  imageSha256: toHex(sha256(statementBytes(`image-${counter}`))),
  imageSize: 800000 + counter,
  payload: "plain",
  payloadSha256: toHex(sha256(statementBytes(`image-${counter}`))),
  epoch: 0,
  ...over,
});
for (let c = 1; c <= 8; c++) stmt(`rel${c}`, release(c, 1), ["ada", "tolu", "musa", "mallory"]);
stmt(
  "rel9",
  release(9, 1, { payload: "sealed", payloadSha256: toHex(sha256(statementBytes("sealed-9"))), epoch: 1 }),
  ["ada", "tolu", "musa"],
);
const v2 = byAddr(["ada", "tolu", "musa2"]);
for (let c = 6; c <= 7; c++) stmt(`rel${c}v2`, release(c, 2), ["ada", "tolu", "musa2", "musa"]);

stmt("revoke1", { type: "revoke", ...dom, setVersion: 1, counter: 1, reason: "Bad firmware" }, [
  "ada",
  "tolu",
  "musa",
]);
stmt("revoke2", { type: "revoke", ...dom, setVersion: 1, counter: 2, reason: "Bad firmware" }, [
  "ada",
  "tolu",
  "musa",
]);
stmt("pause1", { type: "pause", ...dom, setVersion: 1, state: "paused", pauseSeq: 1 }, [
  "ada",
  "tolu",
  "musa",
  "mallory",
]);
stmt("resume2", { type: "pause", ...dom, setVersion: 1, state: "active", pauseSeq: 2 }, [
  "ada",
  "tolu",
  "musa",
]);
stmt("pause3", { type: "pause", ...dom, setVersion: 1, state: "paused", pauseSeq: 3 }, [
  "ada",
  "tolu",
  "musa",
]);
stmt("set2", setV1(v2, 2, genHash), ["ada", "tolu", "musa", "musa2"]);

const enroll = (who: string, seq: number): Statement => ({
  type: "device-enroll",
  ...dom,
  setVersion: 1,
  device: A[who]!.address,
  deviceKey: A[who]!.keyHash,
  kemKey: toHex(sha256(statementBytes(`kem-${who}`))),
  enrollSeq: seq,
});
stmt("enroll_dev1", enroll("dev1", 1), ["dev1", "ada", "tolu", "mallory"]);
stmt("enroll_dev2", enroll("dev2", 1), ["dev2", "ada"]);
stmt("enroll_dev1_again", enroll("dev1", 2), ["dev1", "ada"]);
stmt(
  "remove_dev1",
  { type: "device-remove", ...dom, setVersion: 1, device: A["dev1"]!.address, newEpoch: 2 },
  ["ada", "tolu", "musa"],
);

const install = (
  who: string,
  counter: number,
  seq: number,
  result: "installed" | "refused" | "rolled-back",
  code: Extract<Statement, { type: "install" }>["code"],
): Statement => ({
  type: "install",
  ...dom,
  device: A[who]!.address,
  setVersion: 1,
  counter,
  version: `1.4.${counter}`,
  imageSha256: toHex(sha256(statementBytes(`image-${counter}`))),
  result,
  code,
  bootSeq: seq,
});
stmt("inst_dev1_1", install("dev1", 1, 1, "installed", "OK"), ["dev1", "mallory"]);
stmt("inst_dev1_2", install("dev1", 1, 2, "refused", "E_QUORUM"), ["dev1"]);
stmt("inst_dev1_3", install("dev1", 2, 3, "installed", "OK"), ["dev1"]);
stmt("inst_dev1_rb", install("dev1", 3, 4, "rolled-back", "E_SELFTEST"), ["dev1"]);
stmt(
  "inst_dev1_badhash",
  {
    ...(install("dev1", 1, 5, "installed", "OK") as Extract<Statement, { type: "install" }>),
    imageSha256: "ee".repeat(32),
  },
  ["dev1"],
);

const dir = new URL("../../../contracts/test/fixtures/", import.meta.url);
rmSync(dir, { recursive: true, force: true });
mkdirSync(new URL("sigs/", dir), { recursive: true });
mkdirSync(new URL("data/", dir), { recursive: true });
data["gen_vladi"] = data["gen"]!; // same statement text, signed for another chain
for (const [k, v] of Object.entries(sigs)) writeFileSync(new URL(`sigs/${k}.hex`, dir), "0x" + v);
for (const [k, v] of Object.entries(data)) writeFileSync(new URL(`data/${k}.hex`, dir), "0x" + v);
writeFileSync(new URL("index.txt", dir), index.join("\n") + "\n");
const meta = {
  chain: CHAIN,
  registry: REGISTRY,
  fleet: "0x" + FLEET,
  name: NAME,
  beaconKeyHash: "0x" + beaconKeyHash,
  actors: Object.fromEntries(
    Object.entries(A).map(([k, v]) => [
      k,
      { address: v.address, pk: "0x" + v.pk, keyHash: "0x" + v.keyHash },
    ]),
  ),
  v1Order: v1,
  v2Order: v2,
  images: Object.fromEntries(
    Array.from({ length: 9 }, (_, i) => [
      String(i + 1),
      "0x" + toHex(sha256(statementBytes(`image-${i + 1}`))),
    ]),
  ),
  sealed9: "0x" + toHex(sha256(statementBytes("sealed-9"))),
  kem: Object.fromEntries(["dev1", "dev2"].map((w) => [w, "0x" + toHex(sha256(statementBytes(`kem-${w}`)))])),
};
writeFileSync(new URL("meta.json", dir), JSON.stringify(meta) + "\n");
console.log(`scenario: ${triples.length} real ML-DSA-87 signatures, ${Object.keys(data).length} statements`);
