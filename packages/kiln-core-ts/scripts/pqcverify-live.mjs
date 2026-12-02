// Live check of QoreChain's pqcVerify precompile (0x…0a01) on diana, on both public EVM nodes.
// Signs one QoreSign-v1 message with a fresh ML-DSA-87 key (pure, empty context), then calls the
// precompile with the exact ABI KilnRegistry uses: once as signed, once with one message byte flipped.
// Read-only (eth_call); sends no transaction. Run: node packages/kiln-core-ts/scripts/pqcverify-live.mjs
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

const NODES = ["https://evm-testnet.qore.host", "https://evm-testnet-2.qore.host"];
const PQC_VERIFY = "0x0000000000000000000000000000000000000a01";

const hex = (b) => Buffer.from(b).toString("hex");
const word = (n) => n.toString(16).padStart(64, "0");
const padded = (b) => hex(b) + "0".repeat(((32 - (b.length % 32)) % 32) * 2);

function encodeCall(pk, sig, msg) {
  const selector = hex(keccak_256(new TextEncoder().encode("pqcVerify(bytes,bytes,bytes)"))).slice(0, 8);
  const parts = [pk, sig, msg];
  let offset = 32 * parts.length;
  const heads = [];
  const tails = [];
  for (const p of parts) {
    heads.push(word(offset));
    const t = word(p.length) + padded(p);
    tails.push(t);
    offset += t.length / 2;
  }
  return "0x" + selector + heads.join("") + tails.join("");
}

async function rpc(url, method, params) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(`${url} ${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

const { publicKey, secretKey } = ml_dsa87.keygen(crypto.getRandomValues(new Uint8Array(32)));
const msg = new TextEncoder().encode("qorechain-msg-v1|qorechain-diana|kiln/live-check/v1");
const sig = ml_dsa87.sign(msg, secretKey);
const tampered = msg.slice();
tampered[tampered.length - 1] ^= 1;

let failed = false;
for (const url of NODES) {
  const chainId = parseInt(await rpc(url, "eth_chainId", []), 16);
  const block = parseInt(await rpc(url, "eth_blockNumber", []), 16);
  const valid = await rpc(url, "eth_call", [
    { to: PQC_VERIFY, data: encodeCall(publicKey, sig, msg) },
    "latest",
  ]);
  const bad = await rpc(url, "eth_call", [
    { to: PQC_VERIFY, data: encodeCall(publicKey, sig, tampered) },
    "latest",
  ]);
  const ok = chainId === 9800 && BigInt(valid) === 1n && BigInt(bad) === 0n && valid.length === 66;
  failed ||= !ok;
  console.log(
    JSON.stringify({
      node: url,
      chainId,
      block,
      pk: publicKey.length,
      sig: sig.length,
      valid,
      tampered: bad,
      ok,
    }),
  );
}
process.exit(failed ? 1 : 0);
