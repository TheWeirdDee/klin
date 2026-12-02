// Generates spec/vectors/statements-v1.json and statements-invalid-v1.json.
// Run: pnpm --filter @kiln/core vectors. The C and Solidity renderers must reproduce every `data` exactly.
import { writeFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  renderStatement,
  statementBytes,
  toHex,
  sha256Hex,
  CODES,
  type Statement,
} from "../src/statements.js";

const det = (label: string, n: number) => toHex(sha256(statementBytes(label))).slice(0, n);
const h32 = (label: string) => det(label, 64);
const addr = (label: string) => "0x" + det(label, 40);
const sortedMembers = (n: number, seed: string) =>
  Array.from({ length: n }, (_, i) => ({
    address: addr(`${seed}-m${i}`),
    keySha256: h32(`${seed}-k${i}`),
  })).sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
const REG = "0x" + "ab".repeat(20);
const dom = (chain = "qorechain-diana", name = "Pond Sensors") => ({
  chain,
  registry: REG,
  fleet: "0123456789abcdef",
  name,
});
const cases: { id: string; statement: Statement }[] = [];
const add = (id: string, statement: Statement) => cases.push({ id, statement });

for (const chain of ["qorechain-diana", "qorechain-vladi"]) {
  const c = chain.split("-")[1]!;
  add(`fleet-set-v1-3of2-${c}`, {
    type: "fleet-set",
    ...dom(chain),
    setVersion: 1,
    threshold: 2,
    members: sortedMembers(3, "a"),
    beacon: h32("beacon1"),
    previous: "0".repeat(64),
  });
  add(`release-plain-${c}`, {
    type: "release",
    ...dom(chain),
    setVersion: 1,
    project: "kiln-demo-sensor",
    version: "1.4.2",
    counter: 7,
    target: "esp32c3",
    imageSha256: h32("img7"),
    imageSize: 812345,
    payload: "plain",
    payloadSha256: h32("img7"),
    epoch: 0,
  });
  add(`release-sealed-${c}`, {
    type: "release",
    ...dom(chain),
    setVersion: 2,
    project: "kiln-demo-sensor",
    version: "1.4.3+sealed",
    counter: 8,
    target: "esp32c3",
    imageSha256: h32("img8"),
    imageSize: 812345,
    payload: "sealed",
    payloadSha256: h32("img8s"),
    epoch: 3,
  });
  add(`revoke-${c}`, {
    type: "revoke",
    ...dom(chain),
    setVersion: 1,
    counter: 7,
    reason: "Bad sensor calibration (see ticket 12)",
  });
  add(`pause-paused-${c}`, { type: "pause", ...dom(chain), setVersion: 1, state: "paused", pauseSeq: 1 });
  add(`pause-active-${c}`, { type: "pause", ...dom(chain), setVersion: 1, state: "active", pauseSeq: 2 });
  add(`enroll-${c}`, {
    type: "device-enroll",
    ...dom(chain),
    setVersion: 1,
    device: addr("dev1"),
    deviceKey: h32("dk1"),
    kemKey: h32("kk1"),
    enrollSeq: 1,
  });
  add(`remove-${c}`, {
    type: "device-remove",
    ...dom(chain),
    setVersion: 1,
    device: addr("dev1"),
    newEpoch: 2,
  });
  add(`install-installed-${c}`, {
    type: "install",
    chain,
    registry: REG,
    fleet: "0123456789abcdef",
    name: "Pond Sensors",
    device: addr("dev1"),
    setVersion: 1,
    counter: 7,
    version: "1.4.2",
    imageSha256: h32("img7"),
    result: "installed",
    code: "OK",
    bootSeq: 4,
  });
  add(`beacon-${c}`, {
    type: "beacon",
    ...dom(chain),
    setVersion: 1,
    beaconSeq: 12n,
    latestCounter: 7,
    revokedSha256: h32("rev"),
    paused: false,
    epoch: 1,
    registryBlock: 11154911n,
    issued: 1796227200n,
    expires: 1796227200n + 21600n,
  });
}
for (const n of [2, 4, 5, 6, 7]) {
  add(`fleet-set-v1-${n}members`, {
    type: "fleet-set",
    ...dom(),
    setVersion: 1,
    threshold: n === 2 ? 2 : n - 1,
    members: sortedMembers(n, `s${n}`),
    beacon: h32(`b${n}`),
    previous: "0".repeat(64),
  });
}
add("fleet-set-v2-7of7", {
  type: "fleet-set",
  ...dom(),
  setVersion: 2,
  threshold: 7,
  members: sortedMembers(7, "v2"),
  beacon: h32("b2"),
  previous: h32("prev-set-v1"),
});
add("fleet-set-v4294967295", {
  type: "fleet-set",
  ...dom(),
  setVersion: 4294967295,
  threshold: 2,
  members: sortedMembers(2, "max"),
  beacon: h32("bm"),
  previous: h32("pm"),
});
add("fleet-name-48chars", {
  type: "fleet-set",
  ...dom("qorechain-diana", "A".repeat(23) + " ._-" + "z".repeat(21)),
  setVersion: 1,
  threshold: 2,
  members: sortedMembers(2, "n48"),
  beacon: h32("bn"),
  previous: "0".repeat(64),
});
add("release-max-counter-size", {
  type: "release",
  ...dom(),
  setVersion: 4294967295,
  project: "p".repeat(32),
  version: "v".repeat(32),
  counter: 4294967295,
  target: "esp32c3",
  imageSha256: h32("big"),
  imageSize: 4294967295,
  payload: "plain",
  payloadSha256: h32("big"),
  epoch: 0,
});
add("release-counter-1", {
  type: "release",
  ...dom(),
  setVersion: 1,
  project: "a",
  version: "0",
  counter: 1,
  target: "esp32c3",
  imageSha256: h32("c1"),
  imageSize: 1,
  payload: "plain",
  payloadSha256: h32("c1"),
  epoch: 0,
});
add("revoke-max-reason", { type: "revoke", ...dom(), setVersion: 1, counter: 2, reason: "r".repeat(120) });
add("revoke-punctuation", {
  type: "revoke",
  ...dom(),
  setVersion: 1,
  counter: 2,
  reason: "a.b,c:d;e(f)_g-h",
});
add("enroll-seq-max", {
  type: "device-enroll",
  ...dom(),
  setVersion: 1,
  device: addr("dev2"),
  deviceKey: h32("dk2"),
  kemKey: h32("kk2"),
  enrollSeq: 4294967295,
});
add("remove-epoch-max", {
  type: "device-remove",
  ...dom(),
  setVersion: 1,
  device: "0x" + "00".repeat(20),
  newEpoch: 4294967295,
});
add("beacon-paused-max-u64", {
  type: "beacon",
  ...dom(),
  setVersion: 1,
  beaconSeq: 18446744073709551615n - 21600n,
  latestCounter: 0,
  revokedSha256: sha256Hex(""),
  paused: true,
  epoch: 1,
  registryBlock: 18446744073709551615n - 21600n,
  issued: 18446744073709551615n - 21600n,
  expires: 18446744073709551615n,
});
add("beacon-no-releases", {
  type: "beacon",
  ...dom(),
  setVersion: 3,
  beaconSeq: 1n,
  latestCounter: 0,
  revokedSha256: sha256Hex(""),
  paused: false,
  epoch: 1,
  registryBlock: 1n,
  issued: 0n,
  expires: 21600n,
});
CODES.forEach((code, i) => {
  if (code === "OK") return;
  const result = (["refused", "rolled-back", "running-revoked"] as const)[i % 3]!;
  add(`install-${result}-${code.toLowerCase()}`, {
    type: "install",
    ...dom(),
    device: addr(`dev-${i}`),
    setVersion: 1,
    counter: 5 + i,
    version: "2.0.0-rc.1",
    imageSha256: h32(`img-${i}`),
    result,
    code,
    bootSeq: i + 1,
  });
});

const out = cases.map(({ id, statement }) => {
  const data = renderStatement(statement);
  const bytes = statementBytes(data);
  const inputs = JSON.parse(
    JSON.stringify(statement, (_, v) => (typeof v === "bigint" ? `u64:${v.toString()}` : v)),
  );
  // `sol`: flat scalar inputs (numbers as decimal strings) so Foundry tests can read them with vm.parseJson*.
  const sol: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(statement)) {
    if (k === "type") continue;
    if (k === "members") {
      sol["addresses"] = (v as { address: string }[]).map((m) => m.address);
      sol["keyHashes"] = (v as { keySha256: string }[]).map((m) => "0x" + m.keySha256);
    } else if (typeof v === "bigint" || typeof v === "number") sol[k] = v.toString();
    else if (typeof v === "string" && /^[0-9a-f]{64}$/.test(v)) sol[k] = "0x" + v;
    else sol[k] = v;
  }
  sol["fleetHex"] = "0x" + (statement as { fleet: string }).fleet;
  return {
    id,
    type: statement.type,
    inputs,
    sol,
    data,
    dataHex: "0x" + toHex(bytes),
    sha256: sha256Hex(bytes),
    sha256Hex: "0x" + sha256Hex(bytes),
  };
});
writeFileSync(
  new URL("../../../spec/vectors/statements-v1.json", import.meta.url),
  JSON.stringify({ version: 1, codes: CODES, cases: out }, null, 2) + "\n",
);

// Invalid statements: every parser (TS and C) must reject each of these.
const good = renderStatement(cases.find((c) => c.id === "release-plain-diana")!.statement);
const goodSet = renderStatement(cases.find((c) => c.id === "fleet-set-v1-3of2-diana")!.statement);
const goodBeacon = renderStatement(cases.find((c) => c.id === "beacon-diana")!.statement);
const rep = (s: string, a: string, b: string) => {
  if (!s.includes(a)) throw new Error(`generator: ${a} missing`);
  return s.replace(a, b);
};
const invalid: { id: string; reason: string; data: string }[] = [
  { id: "crlf", reason: "CR in line ending", data: good.replace(/\n/g, "\r\n") },
  { id: "trailing-newline", reason: "trailing newline", data: good + "\n" },
  { id: "trailing-space", reason: "trailing space on a line", data: rep(good, "counter: 7", "counter: 7 ") },
  { id: "leading-space", reason: "leading space", data: rep(good, "\ncounter:", "\n counter:") },
  { id: "double-space", reason: "two spaces after colon", data: rep(good, "counter: 7", "counter:  7") },
  { id: "leading-zero", reason: "leading zero integer", data: rep(good, "counter: 7", "counter: 07") },
  { id: "plus-sign", reason: "signed integer", data: rep(good, "counter: 7", "counter: +7") },
  { id: "u32-overflow", reason: "uint32 overflow", data: rep(good, "counter: 7", "counter: 4294967296") },
  { id: "zero-counter", reason: "counter zero", data: rep(good, "counter: 7", "counter: 0") },
  { id: "unknown-header", reason: "unknown type", data: rep(good, "kiln/release/v1", "kiln/release/v2") },
  { id: "empty", reason: "empty input", data: "" },
  { id: "header-only", reason: "no fields", data: "kiln/release/v1" },
  { id: "extra-field", reason: "unknown trailing field", data: good + "\nextra: 1" },
  {
    id: "duplicate-field",
    reason: "duplicate key",
    data: rep(good, "counter: 7\n", "counter: 7\ncounter: 7\n"),
  },
  {
    id: "swapped-order",
    reason: "fields out of order",
    data: rep(
      rep(good, "project: kiln-demo-sensor\nversion: 1.4.2", "version: 1.4.2\nproject: kiln-demo-sensor"),
      "x",
      "x",
    ),
  },
  {
    id: "uppercase-hash",
    reason: "uppercase hex",
    data: good.replace(/image-sha256: ([0-9a-f]{64})/, (_, h: string) => `image-sha256: ${h.toUpperCase()}`),
  },
  {
    id: "short-hash",
    reason: "63-char hash",
    data: good.replace(/image-sha256: ([0-9a-f]{63})[0-9a-f]/, "image-sha256: $1"),
  },
  { id: "0x-hash", reason: "0x prefix on hash", data: good.replace("image-sha256: ", "image-sha256: 0x") },
  {
    id: "mixed-case-address",
    reason: "checksummed address",
    data: good.replace("registry: 0xabab", "registry: 0xABab"),
  },
  { id: "bad-target", reason: "wrong target", data: rep(good, "target: esp32c3", "target: esp32s3") },
  { id: "bad-payload", reason: "payload value", data: rep(good, "payload: plain", "payload: other") },
  {
    id: "plain-hash-mismatch",
    reason: "plain payload hash differs",
    data: good.replace(/payload-sha256: [0-9a-f]{64}/, `payload-sha256: ${"1".repeat(64)}`),
  },
  { id: "plain-epoch", reason: "plain with epoch", data: rep(good, "epoch: 0", "epoch: 1") },
  {
    id: "summary-mismatch",
    reason: "summary disagrees",
    data: rep(good, "counter 7) for", "counter 8) for"),
  },
  { id: "non-ascii", reason: "non-ASCII byte", data: rep(good, "name: Pond Sensors", "name: Pönd Sensors") },
  {
    id: "name-trailing-space",
    reason: "name ends with space",
    data: rep(good, "name: Pond Sensors", "name: Pond Sensors "),
  },
  {
    id: "name-too-long",
    reason: "49-char name",
    data: rep(good, "name: Pond Sensors", `name: ${"a".repeat(49)}`),
  },
  { id: "qorechain-prefix", reason: "reserved prefix", data: "qorechain-" + good },
  { id: "tab", reason: "tab character", data: rep(good, "counter: 7", "counter:\t7") },
  { id: "nul", reason: "NUL byte", data: rep(good, "counter: 7", "counter: 7\u0000") },
  { id: "too-long", reason: "over 4096 bytes", data: good + "\n" + "x: ".padEnd(4100, "a") },
  {
    id: "set-unsorted",
    reason: "members not ascending",
    data: (() => {
      const l = goodSet.split("\n");
      const i = l.findIndex((x) => x.startsWith("member:"));
      [l[i], l[i + 1]] = [l[i + 1]!, l[i]!];
      return l.join("\n");
    })(),
  },
  {
    id: "set-duplicate-member",
    reason: "duplicate member",
    data: (() => {
      const l = goodSet.split("\n");
      const i = l.findIndex((x) => x.startsWith("member:"));
      l[i + 1] = l[i]!;
      return l.join("\n");
    })(),
  },
  {
    id: "set-one-member",
    reason: "fewer than 2 members",
    data: (() => {
      const l = goodSet
        .split("\n")
        .filter((x, i, a) => !(x.startsWith("member:") && i > a.findIndex((y) => y.startsWith("member:"))));
      return l.join("\n");
    })(),
  },
  { id: "set-threshold-1", reason: "threshold below 2", data: rep(goodSet, "threshold: 2", "threshold: 1") },
  {
    id: "set-threshold-over-n",
    reason: "threshold above n",
    data: rep(goodSet, "threshold: 2", "threshold: 4"),
  },
  {
    id: "set-v1-nonzero-previous",
    reason: "v1 must have zero previous",
    data: goodSet.replace(/previous: 0{64}/, `previous: ${"2".repeat(64)}`),
  },
  {
    id: "set-v2-zero-previous",
    reason: "v2 must have real previous",
    data: rep(goodSet, "set-version: 1", "set-version: 2"),
  },
  {
    id: "beacon-bad-ttl",
    reason: "expires != issued + 21600",
    data: goodBeacon.replace(/expires: \d+/, "expires: 1796227201"),
  },
  { id: "beacon-bad-paused", reason: "paused value", data: rep(goodBeacon, "paused: no", "paused: false") },
  {
    id: "beacon-seq-zero",
    reason: "beacon-seq zero",
    data: rep(goodBeacon, "beacon-seq: 12", "beacon-seq: 0"),
  },
  {
    id: "beacon-u64-overflow",
    reason: "uint64 overflow",
    data: rep(goodBeacon, "beacon-seq: 12", "beacon-seq: 18446744073709551616"),
  },
];
writeFileSync(
  new URL("../../../spec/vectors/statements-invalid-v1.json", import.meta.url),
  JSON.stringify(
    { version: 1, cases: invalid.map((c) => ({ ...c, dataHex: toHex(new TextEncoder().encode(c.data)) })) },
    null,
    2,
  ) + "\n",
);
// Line-oriented copies for the C host tests (no JSON parser needed): id<TAB>type<TAB>hex
writeFileSync(
  new URL("../../../spec/vectors/statements-v1.tsv", import.meta.url),
  out.map((c) => `${c.id}\t${c.type}\t${c.dataHex.slice(2)}`).join("\n") + "\n",
);
writeFileSync(
  new URL("../../../spec/vectors/statements-invalid-v1.tsv", import.meta.url),
  invalid.map((c) => `${c.id}\t-\t${toHex(new TextEncoder().encode(c.data))}`).join("\n") + "\n",
);
console.log(`${out.length} valid, ${invalid.length} invalid cases`);
