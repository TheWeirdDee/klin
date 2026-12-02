// Canonical Kiln statements (spec/STATEMENTS.md, section 14). One renderer and one strict parser.
// Every statement is ASCII, LF-joined, no trailing newline, fixed key order, canonical integers.
import { sha256 } from "@noble/hashes/sha2.js";

export const MAX_STATEMENT_BYTES = 4096;
export const BEACON_TTL_SECONDS = 21600;
export const MAX_MEMBERS = 7;
export const ZERO_HASH = "0".repeat(64);
export const MSG_PREFIX = "qorechain-msg-v1|";

/** Refusal codes in stable order. The index is the on-chain `code` value for receipts. */
export const CODES = [
  "OK",
  "E_PARSE",
  "E_DOMAIN",
  "E_TARGET",
  "E_SET_VERSION",
  "E_SET_CHAIN",
  "E_GENESIS",
  "E_BEACON_SIG",
  "E_BEACON_REPLAY",
  "E_BEACON_EXPIRED",
  "E_PAUSED",
  "E_ROLLBACK",
  "E_NOT_LATEST",
  "E_REVOKED",
  "E_QUORUM",
  "E_SIGNER",
  "E_SEAL_NO_KEY",
  "E_SIZE",
  "E_HASH",
  "E_NET",
  "E_FLASH",
  "E_SELFTEST",
  "E_RECEIPT_INVALID",
] as const;
export type Code = (typeof CODES)[number];
export const RESULTS = ["installed", "refused", "rolled-back", "running-revoked"] as const;
export type Result = (typeof RESULTS)[number];

export class StatementError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StatementError";
  }
}

const RE = {
  chain: /^[a-z0-9-]{3,32}$/,
  addr: /^0x[0-9a-f]{40}$/,
  fleet: /^[0-9a-f]{16}$/,
  h32: /^[0-9a-f]{64}$/,
  name: /^[A-Za-z0-9 ._-]{1,48}$/,
  version: /^[0-9A-Za-z.+-]{1,32}$/,
  project: /^[A-Za-z0-9._-]{1,32}$/,
  reason: /^[A-Za-z0-9 .,:;()_-]{1,120}$/,
  uint: /^(0|[1-9][0-9]*)$/,
};
const U32_MAX = 0xffffffff;
const U64_MAX = (1n << 64n) - 1n;

export interface Member {
  address: string;
  keySha256: string;
}
interface Domain {
  chain: string;
  registry: string;
  fleet: string;
  name: string;
}

export interface FleetSetStatement extends Domain {
  type: "fleet-set";
  setVersion: number;
  threshold: number;
  members: Member[];
  beacon: string;
  previous: string;
}
export interface ReleaseStatement extends Domain {
  type: "release";
  setVersion: number;
  project: string;
  version: string;
  counter: number;
  target: "esp32c3";
  imageSha256: string;
  imageSize: number;
  payload: "plain" | "sealed";
  payloadSha256: string;
  epoch: number;
}
export interface RevokeStatement extends Domain {
  type: "revoke";
  setVersion: number;
  counter: number;
  reason: string;
}
export interface PauseStatement extends Domain {
  type: "pause";
  setVersion: number;
  state: "paused" | "active";
  pauseSeq: number;
}
export interface DeviceEnrollStatement extends Domain {
  type: "device-enroll";
  setVersion: number;
  device: string;
  deviceKey: string;
  kemKey: string;
  enrollSeq: number;
}
export interface DeviceRemoveStatement extends Domain {
  type: "device-remove";
  setVersion: number;
  device: string;
  newEpoch: number;
}
export interface InstallStatement extends Domain {
  type: "install";
  device: string;
  setVersion: number;
  counter: number;
  version: string;
  imageSha256: string;
  result: Result;
  code: Code;
  bootSeq: number;
}
export interface BeaconStatement extends Domain {
  type: "beacon";
  setVersion: number;
  beaconSeq: bigint;
  latestCounter: number;
  revokedSha256: string;
  paused: boolean;
  epoch: number;
  registryBlock: bigint;
  issued: bigint;
  expires: bigint;
}
export type Statement =
  | FleetSetStatement
  | ReleaseStatement
  | RevokeStatement
  | PauseStatement
  | DeviceEnrollStatement
  | DeviceRemoveStatement
  | InstallStatement
  | BeaconStatement;
export type StatementType = Statement["type"];

type Kind =
  | "chain"
  | "addr"
  | "fleet"
  | "name"
  | "u8"
  | "u32"
  | "u64"
  | "h32"
  | "version"
  | "project"
  | "reason"
  | "target"
  | "payload"
  | "state"
  | "result"
  | "code"
  | "yesno"
  | "summary"
  | "member";
interface Field {
  key: string;
  prop: string;
  kind: Kind;
}
const f = (key: string, kind: Kind): Field => ({
  key,
  prop: key.replace(/-([a-z0-9])/g, (_, c: string) => c.toUpperCase()),
  kind,
});
const DOMAIN: Field[] = [f("chain", "chain"), f("registry", "addr"), f("fleet", "fleet"), f("name", "name")];
const SETV = f("set-version", "u32");

const SCHEMAS: Record<StatementType, { header: string; fields: Field[] }> = {
  "fleet-set": {
    header: "kiln/fleet-set/v1",
    fields: [
      ...DOMAIN,
      SETV,
      f("threshold", "u8"),
      f("member", "member"),
      f("beacon", "h32"),
      f("previous", "h32"),
    ],
  },
  release: {
    header: "kiln/release/v1",
    fields: [
      ...DOMAIN,
      SETV,
      f("summary", "summary"),
      f("project", "project"),
      f("version", "version"),
      f("counter", "u32"),
      f("target", "target"),
      f("image-sha256", "h32"),
      f("image-size", "u32"),
      f("payload", "payload"),
      f("payload-sha256", "h32"),
      f("epoch", "u32"),
    ],
  },
  revoke: { header: "kiln/revoke/v1", fields: [...DOMAIN, SETV, f("counter", "u32"), f("reason", "reason")] },
  pause: { header: "kiln/pause/v1", fields: [...DOMAIN, SETV, f("state", "state"), f("pause-seq", "u32")] },
  "device-enroll": {
    header: "kiln/device-enroll/v1",
    fields: [
      ...DOMAIN,
      SETV,
      f("device", "addr"),
      f("device-key", "h32"),
      f("kem-key", "h32"),
      f("enroll-seq", "u32"),
    ],
  },
  "device-remove": {
    header: "kiln/device-remove/v1",
    fields: [...DOMAIN, SETV, f("device", "addr"), f("new-epoch", "u32")],
  },
  install: {
    header: "kiln/install/v1",
    fields: [
      ...DOMAIN,
      f("device", "addr"),
      SETV,
      f("counter", "u32"),
      f("version", "version"),
      f("image-sha256", "h32"),
      f("result", "result"),
      f("code", "code"),
      f("boot-seq", "u32"),
    ],
  },
  beacon: {
    header: "kiln/beacon/v1",
    fields: [
      ...DOMAIN,
      SETV,
      f("beacon-seq", "u64"),
      f("latest-counter", "u32"),
      f("revoked-sha256", "h32"),
      f("paused", "yesno"),
      f("epoch", "u32"),
      f("registry-block", "u64"),
      f("issued", "u64"),
      f("expires", "u64"),
    ],
  },
};
export const HEADERS: Record<string, StatementType> = Object.fromEntries(
  (Object.keys(SCHEMAS) as StatementType[]).map((t) => [SCHEMAS[t].header, t]),
);

function fail(msg: string): never {
  throw new StatementError(msg);
}

function checkValue(kind: Kind, v: unknown, what: string): string {
  const s = (x: boolean, m: string) => (x ? undefined : fail(`${what}: ${m}`));
  switch (kind) {
    case "chain":
      s(typeof v === "string" && RE.chain.test(v), "bad chain id");
      return v as string;
    case "addr":
      s(typeof v === "string" && RE.addr.test(v), "bad address (0x + 40 lowercase hex)");
      return v as string;
    case "fleet":
      s(typeof v === "string" && RE.fleet.test(v), "bad fleet id (16 lowercase hex)");
      return v as string;
    case "h32":
      s(typeof v === "string" && RE.h32.test(v), "bad hash (64 lowercase hex)");
      return v as string;
    case "name":
      s(typeof v === "string" && RE.name.test(v) && v === v.trim(), "bad name");
      return v as string;
    case "version":
      s(typeof v === "string" && RE.version.test(v), "bad version");
      return v as string;
    case "project":
      s(typeof v === "string" && RE.project.test(v), "bad project");
      return v as string;
    case "reason":
      s(typeof v === "string" && RE.reason.test(v) && v === v.trim(), "bad reason");
      return v as string;
    case "target":
      s(v === "esp32c3", "target must be esp32c3");
      return v as string;
    case "payload":
      s(v === "plain" || v === "sealed", "payload must be plain or sealed");
      return v as string;
    case "state":
      s(v === "paused" || v === "active", "state must be paused or active");
      return v as string;
    case "result":
      s(typeof v === "string" && (RESULTS as readonly string[]).includes(v), "bad result");
      return v as string;
    case "code":
      s(typeof v === "string" && (CODES as readonly string[]).includes(v), "bad code");
      return v as string;
    case "u8":
    case "u32": {
      const max = kind === "u8" ? 255 : U32_MAX;
      s(typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max, `integer out of range 0..${max}`);
      return String(v);
    }
    case "u64":
      s(typeof v === "bigint" && v >= 0n && v <= U64_MAX, "uint64 out of range");
      return (v as bigint).toString();
    case "yesno":
      s(typeof v === "boolean", "must be boolean");
      return v ? "yes" : "no";
    default:
      return fail(`${what}: unsupported kind`);
  }
}

function addrNum(a: string): bigint {
  return BigInt(a);
}

function validate(st: Statement): void {
  switch (st.type) {
    case "fleet-set": {
      const n = st.members.length;
      if (n < 2 || n > MAX_MEMBERS) fail("member count must be 2..7");
      if (st.threshold < 2 || st.threshold > n) fail("threshold must be 2..n");
      if (st.setVersion < 1) fail("set-version must be >= 1");
      for (let i = 1; i < n; i++) {
        if (addrNum(st.members[i]!.address) <= addrNum(st.members[i - 1]!.address))
          fail("members must be strictly ascending");
      }
      if ((st.setVersion === 1) !== (st.previous === ZERO_HASH))
        fail("previous must be 64 zeros exactly for set-version 1");
      break;
    }
    case "release":
      if (st.counter < 1) fail("counter must be >= 1");
      if (st.imageSize < 1) fail("image-size must be >= 1");
      if (st.setVersion < 1) fail("set-version must be >= 1");
      if (st.payload === "plain") {
        if (st.payloadSha256 !== st.imageSha256) fail("plain payload-sha256 must equal image-sha256");
        if (st.epoch !== 0) fail("plain epoch must be 0");
      } else if (st.epoch < 1) fail("sealed epoch must be >= 1");
      break;
    case "revoke":
      if (st.counter < 1) fail("counter must be >= 1");
      break;
    case "pause":
      if (st.pauseSeq < 1) fail("pause-seq must be >= 1");
      break;
    case "device-enroll":
      if (st.enrollSeq < 1) fail("enroll-seq must be >= 1");
      break;
    case "device-remove":
      if (st.newEpoch < 2) fail("new-epoch must be >= 2");
      break;
    case "install":
      if (st.bootSeq < 1) fail("boot-seq must be >= 1");
      if ((st.result === "installed") !== (st.code === "OK")) fail("code OK iff result installed");
      break;
    case "beacon":
      if (st.beaconSeq < 1n) fail("beacon-seq must be >= 1");
      if (st.expires - st.issued !== BigInt(BEACON_TTL_SECONDS)) fail("expires must equal issued + 21600");
      break;
  }
}

export function releaseSummary(
  r: Pick<ReleaseStatement, "project" | "version" | "counter" | "name">,
): string {
  return `approve ${r.project} ${r.version} (counter ${r.counter}) for ${r.name}`;
}

/** Render canonical statement text. Throws StatementError on any invalid field. */
export function renderStatement(st: Statement): string {
  validate0(st);
  const schema = SCHEMAS[st.type];
  const lines = [schema.header];
  const rec = st as unknown as Record<string, unknown>;
  for (const fld of schema.fields) {
    if (fld.kind === "member") {
      for (const m of (st as FleetSetStatement).members) {
        checkValue("addr", m.address, "member address");
        checkValue("h32", m.keySha256, "member key hash");
        lines.push(`member: ${m.address} ${m.keySha256}`);
      }
    } else if (fld.kind === "summary") {
      lines.push(`summary: ${releaseSummary(st as ReleaseStatement)}`);
    } else {
      lines.push(`${fld.key}: ${checkValue(fld.kind, rec[fld.prop], fld.key)}`);
    }
  }
  validate(st);
  const text = lines.join("\n");
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > MAX_STATEMENT_BYTES)
    fail(`statement is ${bytes.length} bytes, limit ${MAX_STATEMENT_BYTES}`);
  if (text.startsWith("qorechain-")) fail("statement may not start with qorechain-");
  return text;
}

function validate0(st: Statement): void {
  if (!st || typeof st !== "object" || !(st.type in SCHEMAS)) fail("unknown statement type");
  if (st.type === "fleet-set" && !Array.isArray(st.members)) fail("members required");
}

/** Parse canonical text strictly. Rejects anything renderStatement would not produce byte-for-byte. */
export function parseStatement(input: string | Uint8Array): Statement {
  let text: string;
  if (typeof input === "string") {
    text = input;
  } else {
    if (input.length > MAX_STATEMENT_BYTES) fail("statement too long");
    for (const b of input) if (b > 0x7e || (b < 0x20 && b !== 0x0a)) fail("non-ASCII or control byte");
    text = new TextDecoder("utf-8", { fatal: true }).decode(input);
  }
  if (new TextEncoder().encode(text).length > MAX_STATEMENT_BYTES) fail("statement too long");
  if (/[^\x20-\x7e\n]/.test(text)) fail("non-ASCII or control character");
  if (text.endsWith("\n")) fail("trailing newline");
  const lines = text.split("\n");
  const header = lines[0] ?? "";
  const type = HEADERS[header];
  if (!type) fail("unknown statement header");
  const schema = SCHEMAS[type];
  const out: Record<string, unknown> = { type };
  const members: Member[] = [];
  let li = 1;
  const take = (key: string): string => {
    const line = lines[li++];
    if (line === undefined) return fail(`missing line: ${key}`);
    if (line !== line.trim()) fail(`line has leading/trailing space: ${key}`);
    const prefix = `${key}: `;
    if (!line.startsWith(prefix)) return fail(`expected "${key}:" at line ${li}`);
    const v = line.slice(prefix.length);
    if (v.length === 0 || v.startsWith(" ")) return fail(`bad value for ${key}`);
    return v;
  };
  const uint = (key: string, v: string, max: bigint): bigint => {
    if (!RE.uint.test(v)) fail(`${key}: non-canonical integer`);
    const n = BigInt(v);
    if (n > max) fail(`${key}: out of range`);
    return n;
  };
  for (const fld of schema.fields) {
    if (fld.kind === "member") {
      for (;;) {
        const peek = lines[li];
        if (peek === undefined || !peek.startsWith("member: ")) break;
        const v = take("member");
        const m = /^(0x[0-9a-f]{40}) ([0-9a-f]{64})$/.exec(v);
        if (!m) fail("bad member line");
        members.push({ address: m[1]!, keySha256: m[2]! });
        if (members.length > MAX_MEMBERS) fail("too many members");
      }
      out["members"] = members;
      continue;
    }
    const v = take(fld.key);
    switch (fld.kind) {
      case "u8":
        out[fld.prop] = Number(uint(fld.key, v, 255n));
        break;
      case "u32":
        out[fld.prop] = Number(uint(fld.key, v, BigInt(U32_MAX)));
        break;
      case "u64":
        out[fld.prop] = uint(fld.key, v, U64_MAX);
        break;
      case "yesno":
        if (v !== "yes" && v !== "no") fail("paused must be yes or no");
        out[fld.prop] = v === "yes";
        break;
      case "summary":
        out[fld.prop] = v;
        break;
      default:
        out[fld.prop] = checkValue(fld.kind, v, fld.key);
    }
  }
  if (li !== lines.length) fail("trailing data after last field");
  const st = out as unknown as Statement;
  const re = renderStatement(st);
  if (re !== text) fail("not canonical");
  return st;
}

export function statementBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
export function fromHex(h: string): Uint8Array {
  if (!/^([0-9a-f]{2})*$/i.test(h)) throw new StatementError("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export const sha256Hex = (b: Uint8Array | string): string =>
  toHex(sha256(typeof b === "string" ? statementBytes(b) : b));

/** The bytes every Kiln signature covers: "qorechain-msg-v1|" + chain + "|" + statement. */
export function signedMessage(chain: string, data: string | Uint8Array): Uint8Array {
  const d = typeof data === "string" ? statementBytes(data) : data;
  if (d.length < 1 || d.length > MAX_STATEMENT_BYTES) fail("statement length out of range");
  const prefix = statementBytes(`${MSG_PREFIX}${chain}|`);
  const out = new Uint8Array(prefix.length + d.length);
  out.set(prefix, 0);
  out.set(d, prefix.length);
  return out;
}

export function revokedListText(counters: number[]): string {
  return [...counters].sort((a, b) => a - b).join(",");
}
