// T-W01: the browser device runs the real kiln_core.wasm (built from the firmware's C sources). Requires `pnpm wasm:build`.
import { describe, it, expect, beforeAll } from "vitest";
import { existsSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { pqKeyFromSeed, pqSign } from "@qorechain/qoresign";
import {
  KilnDevice,
  renderStatement,
  signedMessage,
  statementBytes,
  toHex,
  revokedListText,
  type Statement,
  type IndexedSig,
} from "../src/index.js";

const wasmPath = new URL("../../../wasm/out/kiln_core.js", import.meta.url);
const built = existsSync(wasmPath);
const CHAIN = "qorechain-diana";
const REG = "0x4b494c4e00000000000000000000000000000001";
const FLEET = "0123456789abcdef";
const dom = { chain: CHAIN, registry: REG, fleet: FLEET, name: "Pond Sensors" };
const T0 = 1796227200;
const key = (n: string) => pqKeyFromSeed(sha256(statementBytes(`kiln-wasm-test/${n}`)));
const K = {
  ada: key("ada"),
  tolu: key("tolu"),
  musa: key("musa"),
  beacon: key("beacon"),
  mallory: key("mallory"),
};
const addr = (n: string) => "0x" + toHex(sha256(statementBytes(`a/${n}`))).slice(0, 40);
const order = ["ada", "tolu", "musa"].sort((a, b) => (BigInt(addr(a)) < BigInt(addr(b)) ? -1 : 1));
const sign = (who: keyof typeof K, text: string, chain = CHAIN) =>
  pqSign(K[who].secretKey, signedMessage(chain, text));
const idx = (who: string) => order.indexOf(who);
const sigsFor = (text: string, who: (keyof typeof K)[]): IndexedSig[] =>
  who.map((w) => ({ idx: Math.max(0, idx(w)), sig: sign(w, text) }));

const setText = renderStatement({
  type: "fleet-set",
  ...dom,
  setVersion: 1,
  threshold: 2,
  members: order.map((n) => ({
    address: addr(n),
    keySha256: toHex(sha256(K[n as keyof typeof K].publicKey)),
  })),
  beacon: toHex(sha256(K.beacon.publicKey)),
  previous: "0".repeat(64),
});
const image = (c: number) => new Uint8Array(1000).map((_, i) => (i * 7 + c) & 255);
const rel = (c: number, over: Partial<Extract<Statement, { type: "release" }>> = {}): string =>
  renderStatement({
    type: "release",
    ...dom,
    setVersion: 1,
    project: "kiln-demo-sensor",
    version: `1.4.${c}`,
    counter: c,
    target: "esp32c3",
    imageSha256: toHex(sha256(image(c))),
    imageSize: 1000,
    payload: "plain",
    payloadSha256: toHex(sha256(image(c))),
    epoch: 0,
    ...over,
  } as Statement);
const beaconSigned = (seq: bigint, latest: number, revoked: number[], paused = false) => {
  const list = revokedListText(revoked);
  const text = renderStatement({
    type: "beacon",
    ...dom,
    setVersion: 1,
    beaconSeq: seq,
    latestCounter: latest,
    revokedSha256: toHex(sha256(statementBytes(list))),
    paused,
    epoch: 1,
    registryBlock: 1n,
    issued: BigInt(T0),
    expires: BigInt(T0 + 21600),
  });
  return { data: statementBytes(text), sig: sign("beacon", text), list };
};

describe.skipIf(!built)("browser virtual device (kiln_core.wasm)", () => {
  let dev: KilnDevice;
  beforeAll(async () => {
    const mod = await import(wasmPath.href);
    dev = await KilnDevice.create(mod.default);
  });
  const boot = () => {
    dev.reset({
      chain: CHAIN,
      registry: REG,
      fleet: FLEET,
      genesisSha256: toHex(sha256(statementBytes(setText))),
    });
    const code = dev.loadGenesis(
      statementBytes(setText),
      order.map((n) => K[n as keyof typeof K].publicKey),
      K.beacon.publicKey,
      sigsFor(setText, order as (keyof typeof K)[]),
    );
    expect(code).toBe("OK");
    const b = beaconSigned(5n, 9, []);
    expect(dev.verifyBeacon(b.data, b.sig, b.list, T0 + 10)).toBe("OK");
  };
  const offer = (c: number, who: (keyof typeof K)[], text = rel(c)) =>
    dev.acceptRelease(statementBytes(text), sigsFor(text, who), T0 + 10);

  it("S1 approved release (2 of 3) is accepted, the real image hash is checked, then installed", () => {
    boot();
    expect(offer(7, ["ada", "tolu"])).toMatchObject({ code: "OK", have: 2, need: 2 });
    expect(dev.checkImage(image(7))).toBe("OK");
    expect(dev.install()).toBe(7);
    expect(dev.state()).toMatchObject({ installedCounter: 7, setVersion: 1, threshold: 2 });
  });
  it("S2 a single signature is refused with quorum 1 of 2", () => {
    boot();
    expect(offer(7, ["musa"])).toMatchObject({ code: "E_QUORUM", have: 1, need: 2 });
  });
  it("S3 one changed byte in the image is refused with E_HASH", () => {
    boot();
    expect(offer(7, ["ada", "tolu"]).code).toBe("OK");
    const bad = image(7).slice();
    bad[500] = bad[500]! ^ 1;
    expect(dev.checkImage(bad)).toBe("E_HASH");
    expect(dev.checkImage(image(7).slice(0, 999))).toBe("E_SIZE");
  });
  it("S4 an older release is refused with E_ROLLBACK", () => {
    boot();
    expect(offer(7, ["ada", "tolu"]).code).toBe("OK");
    dev.checkImage(image(7));
    dev.install();
    expect(offer(6, ["ada", "tolu"]).code).toBe("E_ROLLBACK");
    expect(offer(7, ["ada", "tolu"]).code).toBe("E_ROLLBACK");
  });
  it("S5 a revoked release is refused with E_REVOKED even with a valid quorum", () => {
    boot();
    const b = beaconSigned(6n, 9, [7]);
    expect(dev.verifyBeacon(b.data, b.sig, b.list, T0 + 10)).toBe("OK");
    expect(offer(7, ["ada", "tolu"]).code).toBe("E_REVOKED");
  });
  it("S6 a paused fleet is refused with E_PAUSED", () => {
    boot();
    const b = beaconSigned(6n, 9, [], true);
    expect(dev.verifyBeacon(b.data, b.sig, b.list, T0 + 10)).toBe("OK");
    expect(offer(7, ["ada", "tolu"]).code).toBe("E_PAUSED");
  });
  it("S7 a statement for another chain is refused with E_DOMAIN", () => {
    boot();
    const text = renderStatement({
      type: "release",
      ...dom,
      chain: "qorechain-vladi",
      setVersion: 1,
      project: "kiln-demo-sensor",
      version: "1.4.7",
      counter: 7,
      target: "esp32c3",
      imageSha256: toHex(sha256(image(7))),
      imageSize: 1000,
      payload: "plain",
      payloadSha256: toHex(sha256(image(7))),
      epoch: 0,
    });
    expect(dev.acceptRelease(statementBytes(text), sigsFor(text, ["ada", "tolu"]), T0 + 10).code).toBe(
      "E_DOMAIN",
    );
  });
  it("S11 an old beacon replayed is refused with E_BEACON_REPLAY", () => {
    boot();
    const old = beaconSigned(4n, 9, []);
    expect(dev.verifyBeacon(old.data, old.sig, old.list, T0 + 10)).toBe("E_BEACON_REPLAY");
  });
  it("fails closed without trusted time and after beacon expiry", () => {
    boot();
    const text = rel(7);
    expect(dev.acceptRelease(statementBytes(text), sigsFor(text, ["ada", "tolu"]), 0).code).toBe(
      "E_BEACON_EXPIRED",
    );
    expect(dev.acceptRelease(statementBytes(text), sigsFor(text, ["ada", "tolu"]), T0 + 21600 + 1).code).toBe(
      "E_BEACON_EXPIRED",
    );
  });
  it("a signer outside the set is reported as E_SIGNER", () => {
    boot();
    const text = rel(7);
    const sigs: IndexedSig[] = [
      { idx: idx("ada"), sig: sign("ada", text) },
      { idx: idx("tolu"), sig: sign("mallory", text) },
    ];
    expect(dev.acceptRelease(statementBytes(text), sigs, T0 + 10).code).toBe("E_SIGNER");
  });
  it("rejects wrong-size signatures before they reach WebAssembly", () => {
    boot();
    expect(() =>
      dev.acceptRelease(statementBytes(rel(7)), [{ idx: 0, sig: new Uint8Array(10) }], T0),
    ).toThrow(/4627/);
  });
  it("/verify helpers: signature check, canonical check, sha256", () => {
    const text = rel(7);
    const sig = sign("ada", text);
    expect(dev.verifyStatementSig(CHAIN, statementBytes(text), sig, K.ada.publicKey)).toBe(true);
    expect(dev.verifyStatementSig("qorechain-vladi", statementBytes(text), sig, K.ada.publicKey)).toBe(false);
    expect(dev.verifyStatementSig(CHAIN, statementBytes(text), sig, K.tolu.publicKey)).toBe(false);
    expect(dev.canonicalType(statementBytes(text))).toBe("release");
    expect(dev.canonicalType(statementBytes(text + "\n"))).toBeNull();
    expect(toHex(dev.sha256(statementBytes("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});
