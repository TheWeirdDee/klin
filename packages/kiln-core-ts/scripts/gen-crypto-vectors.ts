// Generates spec/vectors/mldsa87-v1.{json,tsv} (verify cases, valid and invalid) and
// mldsa87-keygen-v1.tsv (seed -> pk and a deterministic signature) with QoreSign and @noble/post-quantum.
import { writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { pqKeyFromSeed, pqSign, pqVerify } from "@qorechain/qoresign";
import { signedMessage, statementBytes, toHex } from "../src/index.js";

const seed = (n: number) => sha256(statementBytes(`kiln-mldsa-vector-seed/${n}`));
const enc = (s: string) => statementBytes(s);
interface Case {
  id: string;
  note: string;
  valid: boolean;
  pk: Uint8Array;
  msg: Uint8Array;
  sig: Uint8Array;
}
const cases: Case[] = [];
const keys = [0, 1, 2, 3].map((i) => pqKeyFromSeed(seed(i)));

// cross-implementation key agreement: QoreSign and noble derive the same public key from the same seed
for (let i = 0; i < 4; i++) {
  const nk = ml_dsa87.keygen(seed(i));
  if (toHex(nk.publicKey) !== toHex(keys[i]!.publicKey))
    throw new Error("QoreSign and noble disagree on keygen");
}
const msgs = [
  enc("a"),
  enc("kiln"),
  new Uint8Array(32).fill(7),
  enc("x".repeat(255)),
  enc("y".repeat(4096)),
  signedMessage("qorechain-diana", "kiln/pause/v1\nchain: qorechain-diana"),
];
msgs.forEach((m, i) => {
  const k = keys[i % 4]!;
  const sig = pqSign(k.secretKey, m);
  if (!pqVerify(k.publicKey, m, sig)) throw new Error("self-check failed");
  cases.push({
    id: `valid-${i}`,
    note: `valid signature, message length ${m.length}`,
    valid: true,
    pk: k.publicKey,
    msg: m,
    sig,
  });
});
const base = msgs[1]!;
const k0 = keys[0]!;
const sig0 = pqSign(k0.secretKey, base);
const flip = (b: Uint8Array, i: number) => {
  const c = b.slice();
  c[i] = c[i]! ^ 1;
  return c;
};
for (const pos of [0, 31, 100, 2000, 4626])
  cases.push({
    id: `bad-sig-byte-${pos}`,
    note: `signature byte ${pos} flipped`,
    valid: false,
    pk: k0.publicKey,
    msg: base,
    sig: flip(sig0, pos),
  });
cases.push({
  id: "bad-msg-byte",
  note: "message byte flipped",
  valid: false,
  pk: k0.publicKey,
  msg: flip(base, 0),
  sig: sig0,
});
cases.push({
  id: "msg-extended",
  note: "message with an extra byte",
  valid: false,
  pk: k0.publicKey,
  msg: new Uint8Array([...base, 0]),
  sig: sig0,
});
cases.push({
  id: "wrong-key",
  note: "valid signature under another key",
  valid: false,
  pk: keys[1]!.publicKey,
  msg: base,
  sig: sig0,
});
cases.push({
  id: "short-sig",
  note: "signature truncated by one byte",
  valid: false,
  pk: k0.publicKey,
  msg: base,
  sig: sig0.slice(0, 4626),
});
cases.push({
  id: "long-sig",
  note: "signature with one extra byte",
  valid: false,
  pk: k0.publicKey,
  msg: base,
  sig: new Uint8Array([...sig0, 0]),
});
cases.push({
  id: "empty-sig",
  note: "empty signature",
  valid: false,
  pk: k0.publicKey,
  msg: base,
  sig: new Uint8Array(0),
});
cases.push({
  id: "zero-sig",
  note: "all-zero signature",
  valid: false,
  pk: k0.publicKey,
  msg: base,
  sig: new Uint8Array(4627),
});
// a genuine signature made with a non-empty context must not verify under the empty context Kiln uses
const ctxSig = ml_dsa87.sign(base, k0.secretKey, { context: enc("kiln") });
cases.push({
  id: "wrong-context",
  note: "valid ML-DSA-87 signature with context 'kiln' (Kiln verifies with empty context)",
  valid: false,
  pk: k0.publicKey,
  msg: base,
  sig: ctxSig,
});
// the noble signature with the empty context verifies (interop with another implementation)
const nobleSig = ml_dsa87.sign(base, k0.secretKey);
cases.push({
  id: "valid-noble-signed",
  note: "valid signature produced by @noble/post-quantum",
  valid: true,
  pk: k0.publicKey,
  msg: base,
  sig: nobleSig,
});
// the unprefixed statement is a different message than the signed prefixed one
const stmt = "kiln/pause/v1\nchain: qorechain-diana";
const prefixed = signedMessage("qorechain-diana", stmt);
const sigP = pqSign(k0.secretKey, prefixed);
cases.push({
  id: "unprefixed-message",
  note: "signature over the prefixed message verified against the bare statement",
  valid: false,
  pk: k0.publicKey,
  msg: enc(stmt),
  sig: sigP,
});
cases.push({
  id: "other-chain-prefix",
  note: "signature over the diana-prefixed message verified against the vladi-prefixed message",
  valid: false,
  pk: k0.publicKey,
  msg: signedMessage("qorechain-vladi", stmt),
  sig: sigP,
});

for (const c of cases) {
  const got = pqVerify(c.pk, c.msg, c.sig);
  if (got !== c.valid) throw new Error(`${c.id}: QoreSign says ${got}, expected ${c.valid}`);
}
writeFileSync(
  new URL("../../../spec/vectors/mldsa87-v1.json", import.meta.url),
  JSON.stringify(
    {
      version: 1,
      cases: cases.map((c) => ({
        id: c.id,
        note: c.note,
        valid: c.valid,
        pk: toHex(c.pk),
        msg: toHex(c.msg),
        sig: toHex(c.sig),
      })),
    },
    null,
    2,
  ) + "\n",
);
writeFileSync(
  new URL("../../../spec/vectors/mldsa87-v1.tsv", import.meta.url),
  cases
    .map((c) => `${c.id}\t${c.valid ? 1 : 0}\t${toHex(c.pk)}\t${toHex(c.msg)}\t${toHex(c.sig)}`)
    .join("\n") + "\n",
);
// keygen + deterministic signing vectors
const kg = [0, 1, 2, 3, 4].map((i) => {
  const k = pqKeyFromSeed(seed(i));
  const m = signedMessage("qorechain-diana", `kiln/keygen-vector/${i}`);
  return `${toHex(seed(i))}\t${toHex(k.publicKey)}\t${toHex(m)}\t${toHex(pqSign(k.secretKey, m))}`;
});
writeFileSync(new URL("../../../spec/vectors/mldsa87-keygen-v1.tsv", import.meta.url), kg.join("\n") + "\n");
console.log(
  `${cases.length} ML-DSA-87 verify cases (${cases.filter((c) => c.valid).length} valid), ${kg.length} keygen vectors`,
);
