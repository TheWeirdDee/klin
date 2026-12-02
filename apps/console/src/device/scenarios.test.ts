// Regression tests for the /try scenarios, using a scripted device that applies the same refusal rules as the C core
// (quorum, then revocation, then counter, then image hash). They pin down two bugs:
//  - 60b304d: after the approved release was installed, every attack was refused by the counter (E_ROLLBACK) instead of
//    the property it tests;
//  - the temporary counter change made for those attacks must be undone even when the download or the worker fails.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DeviceClient } from "./client";
import { run, type DemoData, type ScenarioId } from "./scenarios";

const GOOD = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
const rel = (counter: number, status: string) => ({
  counter,
  version: `1.${counter}.0`,
  status,
  setVersion: 1,
  data: `counter: ${counter}`,
  approvals: [
    { idx: 0, address: "0xaaaa000000", sig: "AA==" },
    { idx: 1, address: "0xbbbb000000", sig: "AA==" },
  ],
  download: { url: `/artifacts/${counter}.bin`, size: GOOD.length, payloadSha256: "" },
});
const demo: DemoData = {
  fleet: "f",
  name: "Test",
  chain: "qorechain-diana",
  registry: "0x0",
  threshold: 2,
  genesis: { data: "", members: [], beaconPubkey: "", sigs: [] },
  releases: [rel(3, "ready"), rel(2, "ready"), rel(4, "revoked")],
  beacons: [
    { seq: 9, data: "seq: 9", sig: "AA==", revoked: "4", issued: 0 },
    { seq: 5, data: "seq: 5", sig: "AA==", revoked: "", issued: 0 },
  ],
  memberNames: {},
};

type Fake = DeviceClient & { counter: number };
function device(opts: { acceptEverything?: boolean; checkImageThrows?: boolean } = {}): Fake {
  const dec = new TextDecoder();
  let pending = 0;
  let seq = 9;
  const d = {
    counter: 1,
    lastMs: 1,
    state: async () => ({ installedCounter: d.counter }),
    setInstalled: async (c: number) => {
      d.counter = c;
    },
    acceptRelease: async (data: Uint8Array, sigs: unknown[]) => {
      const c = Number(/counter: (\d+)/.exec(dec.decode(data))![1]);
      if (opts.acceptEverything) return (pending = c), { code: "OK" };
      if (sigs.length < 2) return { code: "E_QUORUM", have: sigs.length, need: 2 };
      if (c === 4) return { code: "E_REVOKED" };
      if (c <= d.counter) return { code: "E_ROLLBACK" };
      pending = c;
      return { code: "OK" };
    },
    checkImage: async (img: Uint8Array) => {
      if (opts.checkImageThrows) throw new Error("wasm-blocked");
      if (opts.acceptEverything) return "OK";
      return img.every((b, i) => b === GOOD[i]) && img.length === GOOD.length ? "OK" : "E_HASH";
    },
    install: async () => (d.counter = pending),
    verifyBeacon: async (data: Uint8Array) => {
      const s = Number(/seq: (\d+)/.exec(dec.decode(data))![1]);
      if (opts.acceptEverything) return "OK";
      if (s <= seq) return "E_BEACON_REPLAY";
      seq = s;
      return "OK";
    },
  };
  return d as unknown as Fake;
}

const serveImage = () =>
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(GOOD.slice())),
  );
afterEach(() => vi.unstubAllGlobals());

const EXPECT: Record<ScenarioId, string> = {
  approved: "OK",
  "one-signature": "E_QUORUM",
  "modified-byte": "E_HASH",
  older: "E_ROLLBACK",
  revoked: "E_REVOKED",
  replay: "E_BEACON_REPLAY",
};
const ORDER: ScenarioId[] = ["approved", "one-signature", "modified-byte", "older", "revoked", "replay"];

describe("/try scenarios", () => {
  for (const [name, order] of [
    ["approved first (the 60b304d bug)", ORDER],
    ["reversed order", [...ORDER].reverse()],
  ] as const) {
    it(`each attack is refused for the property it tests: ${name}`, async () => {
      serveImage();
      const d = device();
      for (const id of order) {
        const before = d.counter;
        const o = await run(id, d, demo);
        // "approved" is refused as already installed if "older" ran first and brought the device up to date.
        expect(o.code, id).toBe(id === "approved" && before >= 3 ? "E_ROLLBACK" : EXPECT[id]);
        expect(o.line, id).not.toMatch(/FAILED/);
        // Only "approved" (and "older", which installs the latest release first) may move the counter.
        if (id !== "approved" && id !== "older") expect(d.counter, id).toBe(before);
      }
      expect(d.counter).toBe(3);
    });
  }

  it("restores the device counter when the firmware download fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("network down");
      }),
    );
    const d = device();
    d.counter = 3;
    await expect(run("modified-byte", d, demo)).rejects.toThrow("network down");
    expect(d.counter).toBe(3);
  });

  it("restores the device counter when the download returns an error status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("nope", { status: 502 })),
    );
    const d = device();
    d.counter = 3;
    await expect(run("modified-byte", d, demo)).rejects.toThrow("artifact 502");
    expect(d.counter).toBe(3);
  });

  it("restores the device counter when the worker fails during verification", async () => {
    serveImage();
    const d = device({ checkImageThrows: true });
    d.counter = 3;
    await expect(run("modified-byte", d, demo)).rejects.toThrow("wasm-blocked");
    expect(d.counter).toBe(3);
  });

  it("runs one scenario at a time on a device", async () => {
    serveImage();
    const d = device();
    d.counter = 3;
    const first = run("modified-byte", d, demo);
    await expect(run("one-signature", d, demo)).rejects.toThrow(/still running/);
    expect((await first).code).toBe("E_HASH");
    expect(d.counter).toBe(3);
    // The lock is released afterwards, including after a failure.
    expect((await run("one-signature", d, demo)).code).toBe("E_QUORUM");
  });

  it("reports an accepted attack as a failed security test, never as a refusal", async () => {
    serveImage();
    for (const id of ORDER.filter((x) => x !== "approved")) {
      const d = device({ acceptEverything: true });
      const o = await run(id, d, demo);
      expect(o.line, id).toMatch(/^SECURITY TEST FAILED/);
    }
  });
});
