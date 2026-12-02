import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { messagePqSignBytes } from "@qorechain/qoresign";
import {
  renderStatement,
  parseStatement,
  signedMessage,
  sha256Hex,
  statementBytes,
  StatementError,
  toHex,
  revokedListText,
  parseEspImage,
  ImageError,
  type Statement,
} from "../src/index.js";

const load = (f: string) =>
  JSON.parse(readFileSync(new URL(`../../../spec/vectors/${f}`, import.meta.url), "utf8"));
const valid = load("statements-v1.json");
const invalid = load("statements-invalid-v1.json");

const revive = (inputs: Record<string, unknown>): Statement =>
  JSON.parse(JSON.stringify(inputs), (_, v) =>
    typeof v === "string" && v.startsWith("u64:") ? BigInt(v.slice(4)) : v,
  );

describe("T-X01 statement vectors", () => {
  it("has at least 40 valid cases covering every statement type", () => {
    expect(valid.cases.length).toBeGreaterThanOrEqual(40);
    const types = new Set(valid.cases.map((c: { type: string }) => c.type));
    expect(types).toEqual(
      new Set([
        "fleet-set",
        "release",
        "revoke",
        "pause",
        "device-enroll",
        "device-remove",
        "install",
        "beacon",
      ]),
    );
  });
  for (const c of valid.cases) {
    it(`renders ${c.id} byte-for-byte`, () => {
      const text = renderStatement(revive(c.inputs));
      expect(text).toBe(c.data);
      expect("0x" + toHex(statementBytes(text))).toBe(c.dataHex);
      expect(sha256Hex(text)).toBe(c.sha256);
    });
    it(`parses ${c.id} back to the same text`, () => {
      expect(renderStatement(parseStatement(c.data))).toBe(c.data);
      expect(renderStatement(parseStatement(statementBytes(c.data)))).toBe(c.data);
    });
  }
  for (const c of invalid.cases) {
    it(`rejects ${c.id} (${c.reason})`, () => {
      expect(() => parseStatement(c.data)).toThrow(StatementError);
    });
  }
  it("covers both chain ids so signatures cannot cross domains", () => {
    const a = valid.cases.find((c: { id: string }) => c.id === "release-plain-diana");
    const b = valid.cases.find((c: { id: string }) => c.id === "release-plain-vladi");
    expect(a.data).not.toBe(b.data);
    expect(toHex(signedMessage("qorechain-diana", a.data))).not.toBe(
      toHex(signedMessage("qorechain-vladi", a.data)),
    );
  });
});

describe("hand-written golden statement", () => {
  it("matches the specification text exactly", () => {
    const golden = [
      "kiln/release/v1",
      "chain: qorechain-diana",
      `registry: 0x${"ab".repeat(20)}`,
      "fleet: 0123456789abcdef",
      "name: Pond Sensors",
      "set-version: 1",
      "summary: approve kiln-demo-sensor 1.4.2 (counter 7) for Pond Sensors",
      "project: kiln-demo-sensor",
      "version: 1.4.2",
      "counter: 7",
      "target: esp32c3",
      `image-sha256: ${"11".repeat(32)}`,
      "image-size: 812345",
      "payload: plain",
      `payload-sha256: ${"11".repeat(32)}`,
      "epoch: 0",
    ].join("\n");
    const text = renderStatement({
      type: "release",
      chain: "qorechain-diana",
      registry: `0x${"ab".repeat(20)}`,
      fleet: "0123456789abcdef",
      name: "Pond Sensors",
      setVersion: 1,
      project: "kiln-demo-sensor",
      version: "1.4.2",
      counter: 7,
      target: "esp32c3",
      imageSha256: "11".repeat(32),
      imageSize: 812345,
      payload: "plain",
      payloadSha256: "11".repeat(32),
      epoch: 0,
    });
    expect(text).toBe(golden);
    expect(parseStatement(golden)).toMatchObject({ type: "release", counter: 7, imageSize: 812345 });
  });
});

describe("signed message form", () => {
  it("equals QoreSign messagePqSignBytes (qorechain-msg-v1|chain|data)", () => {
    for (const c of valid.cases.slice(0, 10)) {
      expect(toHex(signedMessage("qorechain-diana", c.data))).toBe(
        toHex(messagePqSignBytes("qorechain-diana", c.data)),
      );
    }
  });
  it("rejects empty and oversized data", () => {
    expect(() => signedMessage("qorechain-diana", "")).toThrow(StatementError);
    expect(() => signedMessage("qorechain-diana", "a".repeat(4097))).toThrow(StatementError);
  });
});

describe("render validation", () => {
  const base = valid.cases.find((c: { id: string }) => c.id === "release-plain-diana");
  it("rejects invalid inputs when rendering", () => {
    const st = revive(base.inputs) as Extract<Statement, { type: "release" }>;
    expect(() => renderStatement({ ...st, counter: 0 })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, counter: 1.5 })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, counter: -1 })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, version: "bad version" })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, imageSha256: "AB".repeat(32) })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, registry: "0x" + "AB".repeat(20) })).toThrow(StatementError);
    expect(() => renderStatement({ ...st, target: "esp32s3" as "esp32c3" })).toThrow(StatementError);
  });
  it("renders revoked list text sorted", () => {
    expect(revokedListText([4, 1, 10])).toBe("1,4,10");
    expect(revokedListText([])).toBe("");
  });
});

describe("ESP-IDF image parser", () => {
  const make = (over: Partial<{ magic: number; chip: number; desc: number }> = {}) => {
    const b = new Uint8Array(1024);
    b[0] = over.magic ?? 0xe9;
    b[1] = 3;
    new DataView(b.buffer).setUint16(12, over.chip ?? 5, true);
    new DataView(b.buffer).setUint32(32, over.desc ?? 0xabcd5432, true);
    b.set(new TextEncoder().encode("1.4.2"), 32 + 16);
    b.set(new TextEncoder().encode("kiln-demo-sensor"), 32 + 48);
    b.set(new TextEncoder().encode("v6.0.3"), 32 + 112);
    return b;
  };
  it("extracts metadata", () => {
    const i = parseEspImage(make());
    expect(i).toMatchObject({
      version: "1.4.2",
      projectName: "kiln-demo-sensor",
      idfVersion: "v6.0.3",
      target: "esp32c3",
      size: 1024,
    });
    expect(i.sha256).toHaveLength(64);
  });
  it("rejects wrong magic, missing app desc, short and huge files", () => {
    expect(() => parseEspImage(make({ magic: 0x7f }))).toThrow(/0xE9/);
    expect(() => parseEspImage(make({ desc: 0 }))).toThrow(ImageError);
    expect(() => parseEspImage(new Uint8Array(10))).toThrow(ImageError);
    expect(() => parseEspImage(new Uint8Array(5 * 1024 * 1024))).toThrow(ImageError);
  });
  it("reports other chips", () => {
    expect(parseEspImage(make({ chip: 9 })).target).toBe("esp32s3");
  });
});
