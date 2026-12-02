// T-S01...: the service against a local EVM running the real registry. Real ML-DSA-87 signatures from QoreSign; the
// device-side check at the end is the REAL kiln_core WebAssembly build, so what the service serves is what a device accepts.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { existsSync } from "node:fs";
import type { FastifyInstance } from "fastify";
import { KilnDevice, fromHex, toHex, type IndexedSig } from "@kiln/core";
import { sha256 } from "@noble/hashes/sha2.js";
import { Harness, actor, fakeImage } from "./harness.js";

const wasmPath = new URL("../../../wasm/out/kiln_core.js", import.meta.url);
const built = existsSync(wasmPath);
const ada = actor("ada"),
  tolu = actor("tolu"),
  musa = actor("musa"),
  mallory = actor("mallory");

function multipart(name: string, bytes: Uint8Array): { body: Buffer; headers: Record<string, string> } {
  const b = "----kilnboundary";
  const head = Buffer.from(
    `--${b}\r\ncontent-disposition: form-data; name="file"; filename="${name}"\r\ncontent-type: application/octet-stream\r\n\r\n`,
  );
  return {
    body: Buffer.concat([head, Buffer.from(bytes), Buffer.from(`\r\n--${b}--\r\n`)]),
    headers: { "content-type": `multipart/form-data; boundary=${b}` },
  };
}

describe.sequential("core loop: fleet, release, approvals, device offer", () => {
  let h: Harness;
  let app: FastifyInstance;
  let cookie: string;
  let fleet = "";
  const j = async (method: "GET" | "POST", url: string, payload?: unknown, ck?: string) => {
    const r = await app.inject({
      method,
      url,
      payload: payload as never,
      headers: ck ? { cookie: ck, origin: "https://kiln.test" } : {},
    });
    return { status: r.statusCode, body: r.body ? JSON.parse(r.body) : null };
  };

  beforeAll(async () => {
    h = await Harness.start({ port: 18545 });
    for (const a of [ada, tolu, musa]) await h.register(a);
    app = await h.app();
    cookie = await h.login(ada);
  }, 60000);
  afterAll(async () => {
    await app?.close();
    await h?.stop();
  });

  it("T-S01 refuses unauthenticated drafts and members without a usable key", async () => {
    expect(
      (
        await j("POST", "/api/v1/fleets/draft", {
          name: "Pond Sensors",
          members: [ada.qor1, tolu.qor1],
          threshold: 2,
        })
      ).status,
    ).toBe(401);
    const r = await j(
      "POST",
      "/api/v1/fleets/draft",
      { name: "Pond Sensors", members: [ada.qor1, mallory.qor1], threshold: 2 },
      cookie,
    );
    expect(r.status).toBe(422);
    expect(r.body.error.code).toBe("MEMBER_KEYS");
    expect(
      r.body.error.details.members.find(
        (m: { address: string }) => m.address === mallory.address.toLowerCase(),
      ).status,
    ).toBe("no-key");
    expect(
      (
        await j(
          "POST",
          "/api/v1/fleets/draft",
          { name: "bad/name", members: [ada.qor1, tolu.qor1], threshold: 2 },
          cookie,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await j(
          "POST",
          "/api/v1/fleets/draft",
          { name: "x", members: [ada.qor1, tolu.qor1, musa.qor1], threshold: 1 },
          cookie,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await j(
          "POST",
          "/api/v1/fleets/draft",
          { name: "x", members: [ada.qor1, ada.qor1], threshold: 2 },
          cookie,
        )
      ).status,
    ).toBe(400);
  });

  it("T-S02 drafts a fleet, collects every genesis signature and creates it on chain via the relay", async () => {
    const d = await j(
      "POST",
      "/api/v1/fleets/draft",
      { name: "Pond Sensors", members: [musa.qor1, ada.qor1, tolu.qor1], threshold: 2 },
      cookie,
    );
    expect(d.status).toBe(200);
    fleet = d.body.fleet;
    expect(d.body.data.startsWith("kiln/fleet-set/v1\n")).toBe(true);
    // creating before everyone signed is refused with a clear message
    expect((await j("POST", `/api/v1/fleets/${fleet}/create`, {}, cookie)).status).toBe(409);
    // a forged signature (another key's) is refused
    const bad = await h.sign(mallory, d.body.data);
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/set-signatures`, {
          version: 1,
          signer: ada.qor1,
          mldsaSig: bad,
        })
      ).status,
    ).toBe(400);
    for (const a of [ada, tolu, musa]) {
      const sig = await h.sign(a, d.body.data);
      const r = await j("POST", `/api/v1/fleets/${fleet}/set-signatures`, {
        version: 1,
        signer: a.qor1,
        mldsaSig: sig,
      });
      expect(r.status).toBe(200);
    }
    const pending = await j("GET", `/api/v1/fleets/${fleet}/draft`);
    expect(pending.body.members.every((m: { signed: string[] }) => m.signed.includes("genesis"))).toBe(true);
    const c = await j("POST", `/api/v1/fleets/${fleet}/create`, {}, cookie);
    expect(c.status).toBe(202);
    await h.settle();
    const jobRow = h.parts.relay.get(c.body.job)!;
    expect({ state: jobRow.state, error: jobRow.error, code: jobRow.errorCode }).toEqual({
      state: "confirmed",
      error: null,
      code: null,
    });
    const f = await j("GET", `/api/v1/fleets/${fleet}`);
    expect(f.body).toMatchObject({ state: "onchain", name: "Pond Sensors", setVersion: 1, threshold: 2 });
    expect(f.body.members).toHaveLength(3);
    const list = await j("GET", "/api/v1/fleets");
    expect(list.body.fleets.map((x: { fleet: string }) => x.fleet)).toContain(fleet);
    const job = await j("GET", `/api/v1/jobs/${c.body.job}`);
    expect(job.body.state).toBe("confirmed");
    expect(job.body.links.explorer).toContain("/tx/");
  });

  it("T-S03 only maintainers can upload; the upload is checked as an ESP-IDF image", async () => {
    const img = fakeImage("kiln-demo-sensor", "1.4.1", 1);
    const m = multipart("app.bin", img);
    const anon = await app.inject({
      method: "POST",
      url: `/api/v1/fleets/${fleet}/artifacts`,
      payload: m.body,
      headers: m.headers,
    });
    expect(anon.statusCode).toBe(401);
    const outsider = await h.login(mallory);
    expect(
      (
        await app.inject({
          method: "POST",
          url: `/api/v1/fleets/${fleet}/artifacts`,
          payload: m.body,
          headers: { ...m.headers, cookie: outsider, origin: "https://kiln.test" },
        })
      ).statusCode,
    ).toBe(403);
    const bad = multipart("x.bin", new Uint8Array(500).fill(7));
    const r1 = await app.inject({
      method: "POST",
      url: `/api/v1/fleets/${fleet}/artifacts`,
      payload: bad.body,
      headers: { ...bad.headers, cookie, origin: "https://kiln.test" },
    });
    expect(r1.statusCode).toBe(422);
    expect(JSON.parse(r1.body).error.message).toContain("magic byte 0xE9");
    const s3 = multipart("s3.bin", fakeImage("p", "1", 2, 4000, 9));
    const r2 = await app.inject({
      method: "POST",
      url: `/api/v1/fleets/${fleet}/artifacts`,
      payload: s3.body,
      headers: { ...s3.headers, cookie, origin: "https://kiln.test" },
    });
    expect(r2.statusCode).toBe(422);
    expect(JSON.parse(r2.body).error.message).toBe("This image is for esp32s3; this fleet runs esp32c3.");
    const ok = await app.inject({
      method: "POST",
      url: `/api/v1/fleets/${fleet}/artifacts`,
      payload: m.body,
      headers: { ...m.headers, cookie, origin: "https://kiln.test" },
    });
    expect(ok.statusCode).toBe(200);
    expect(JSON.parse(ok.body)).toMatchObject({
      project: "kiln-demo-sensor",
      version: "1.4.1",
      target: "esp32c3",
      size: 4000,
    });
    expect(JSON.parse(ok.body).sha256).toBe(toHex(sha256(img)));
  });

  let rel1: { data: string; sha: string } = { data: "", sha: "" };
  it("T-S04 drafts a release, proposes it with the first approval and makes it Ready with the second", async () => {
    const img = fakeImage("kiln-demo-sensor", "1.4.1", 1);
    const sha = toHex(sha256(img));
    const bad = await j(
      "POST",
      `/api/v1/fleets/${fleet}/releases/draft`,
      { artifactSha256: sha, counter: 0 },
      cookie,
    );
    expect(bad.status).toBe(400);
    const d = await j(
      "POST",
      `/api/v1/fleets/${fleet}/releases/draft`,
      { artifactSha256: sha, counter: 1, sealed: false },
      cookie,
    );
    expect(d.status).toBe(200);
    expect(d.body.data).toContain("\ncounter: 1\n");
    rel1 = { data: d.body.data, sha };
    const sigAda = await h.sign(ada, d.body.data);
    const a1 = await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
      signer: ada.qor1,
      mldsaSig: sigAda,
    });
    expect(a1.status).toBe(202);
    expect(a1.body.kind).toBe("propose");
    // idempotent: the same approval again maps to the same job
    const again = await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
      signer: ada.qor1,
      mldsaSig: sigAda,
    });
    expect(again.body.job).toBe(a1.body.job);
    await h.settle();
    let det = await j("GET", `/api/v1/fleets/${fleet}/releases/1`);
    expect(det.body.status).toBe("proposed");
    expect(det.body.approvals.filter((x: { state: string }) => x.state === "onchain")).toHaveLength(1);
    // a forged approval and a non-maintainer are refused before anything is relayed
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
          signer: tolu.qor1,
          mldsaSig: await h.sign(mallory, d.body.data),
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
          signer: mallory.qor1,
          mldsaSig: await h.sign(mallory, d.body.data),
        })
      ).status,
    ).toBe(403);
    // already approved
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
          signer: ada.qor1,
          mldsaSig: sigAda,
        })
      ).status,
    ).toBe(409);
    const a2 = await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
      signer: tolu.qor1,
      mldsaSig: await h.sign(tolu, d.body.data),
    });
    expect(a2.body.kind).toBe("approve");
    await h.settle();
    det = await j("GET", `/api/v1/fleets/${fleet}/releases/1`);
    expect(det.body.status).toBe("ready");
    expect(det.body.approvals.filter((x: { state: string }) => x.state === "onchain")).toHaveLength(2);
    expect(det.body.links.ready.explorer).toContain("/tx/");
  });

  describe.skipIf(!built)("device verification of what the service serves (real kiln_core WASM)", () => {
    let dev: KilnDevice;
    const device = "0x" + "d1".repeat(20);
    beforeAll(async () => {
      dev = await KilnDevice.create((await import(wasmPath.href)).default);
    });
    const pk = (b64: string) => new Uint8Array(Buffer.from(b64, "base64"));
    const bootDevice = async () => {
      const g = (await j("GET", `/v1/fleets/${fleet}/genesis`)).body;
      const data = new TextEncoder().encode(g.data);
      dev.reset({
        chain: "qorechain-diana",
        registry: h.registry,
        fleet,
        genesisSha256: toHex(sha256(data)),
      });
      const code = dev.loadGenesis(
        data,
        g.members.map((m: { pubkey: string }) => pk(m.pubkey)),
        pk(g.beaconPubkey),
        g.sigs.map((x: { idx: number; sig: string }): IndexedSig => ({ idx: x.idx, sig: pk(x.sig) })),
      );
      expect(code).toBe("OK");
    };
    const next = async (counter = 0, set = 1) =>
      (
        await j(
          "GET",
          `/v1/device/next?fleet=${fleet}&device=${device}&set=${set}&counter=${counter}&beacon=0&boot=1`,
        )
      ).body;
    const applyBeaconAndOffer = (n: {
      beacon: { data: string; sig: string; revoked: string };
      offer: {
        data: string;
        approvals: { idx: number; sig: string }[];
        download: { url: string; size: number; payloadSha256: string };
      } | null;
    }) => {
      const b = dev.verifyBeacon(
        new TextEncoder().encode(n.beacon.data),
        pk(n.beacon.sig),
        n.beacon.revoked,
        h.now + 5,
      );
      expect(b).toBe("OK");
      return dev.acceptRelease(
        new TextEncoder().encode(n.offer!.data),
        n.offer!.approvals.map((a) => ({ idx: a.idx, sig: pk(a.sig) })),
        h.now + 5,
      );
    };

    it("T-F01 a 2-of-3 release served by the service is accepted by the device and its artifact hash checks out", async () => {
      await bootDevice();
      expect((await h.parts.beacon.issue(fleet)).issued).toBe(true);
      const n = await next();
      expect(n.sets).toEqual([]);
      expect(n.offer.download.payloadSha256).toBe(rel1.sha);
      const v = applyBeaconAndOffer(n);
      expect(v).toMatchObject({ code: "OK", have: 2, need: 2 });
      const art = await app.inject({ method: "GET", url: `/v1/artifacts/${n.offer.download.payloadSha256}` });
      expect(art.statusCode).toBe(200);
      expect(dev.checkImage(new Uint8Array(art.rawPayload))).toBe("OK");
      // a resumable range request returns the exact slice
      const part = await app.inject({
        method: "GET",
        url: `/v1/artifacts/${rel1.sha}`,
        headers: { range: "bytes=100-199" },
      });
      expect(part.statusCode).toBe(206);
      expect(part.headers["content-range"]).toBe("bytes 100-199/4000");
      expect(Buffer.from(part.rawPayload).equals(Buffer.from(art.rawPayload).subarray(100, 200))).toBe(true);
      expect(art.headers["etag"]).toBe(`"${rel1.sha}"`);
    });

    it("T-F02 a release with one approval is offered and refused by the device with E_QUORUM (1 of 2)", async () => {
      const img = fakeImage("kiln-demo-sensor", "1.4.2", 2);
      const m = multipart("app2.bin", img);
      const up = await app.inject({
        method: "POST",
        url: `/api/v1/fleets/${fleet}/artifacts`,
        payload: m.body,
        headers: { ...m.headers, cookie, origin: "https://kiln.test" },
      });
      const d = await j(
        "POST",
        `/api/v1/fleets/${fleet}/releases/draft`,
        { artifactSha256: JSON.parse(up.body).sha256, counter: 2 },
        cookie,
      );
      await j("POST", `/api/v1/fleets/${fleet}/releases/2/approvals`, {
        signer: musa.qor1,
        mldsaSig: await h.sign(musa, d.body.data),
      });
      await h.settle();
      await h.parts.beacon.issue(fleet);
      await bootDevice();
      const n = await next(1);
      expect(n.offer.approvals).toHaveLength(1);
      expect(applyBeaconAndOffer(n)).toMatchObject({ code: "E_QUORUM", have: 1, need: 2 });
    });

    it("T-F03 a revoked release is refused with E_REVOKED even though it has a quorum", async () => {
      const st = await j("POST", `/api/v1/fleets/${fleet}/statements`, {
        kind: "revoke",
        counter: 1,
        reason: "Bad firmware",
      });
      expect(st.status).toBe(200);
      const a = await j("POST", `/api/v1/fleets/${fleet}/releases/1/revoke`, {
        signer: ada.qor1,
        mldsaSig: await h.sign(ada, st.body.data),
        reason: "Bad firmware",
      });
      expect(a.body).toMatchObject({ collected: 1, need: 2 });
      const b = await j("POST", `/api/v1/fleets/${fleet}/releases/1/revoke`, {
        signer: tolu.qor1,
        mldsaSig: await h.sign(tolu, st.body.data),
        reason: "Bad firmware",
      });
      expect(b.body.collected).toBe(2);
      await h.settle();
      expect((await j("GET", `/api/v1/fleets/${fleet}/releases/1`)).body.status).toBe("revoked");
      await h.parts.beacon.issue(fleet);
      await bootDevice();
      const g = await next(0);
      // the beacon carries the revoked list; the device refuses the revoked release although it has a valid quorum
      expect(g.beacon.revoked).toBe("1");
      expect(
        dev.verifyBeacon(
          new TextEncoder().encode(g.beacon.data),
          pk(g.beacon.sig),
          g.beacon.revoked,
          h.now + 5,
        ),
      ).toBe("OK");
      const sigs = [ada, tolu].map((a) => a.name);
      const members = (await j("GET", `/api/v1/fleets/${fleet}`)).body.members as {
        idx: number;
        address: string;
      }[];
      const withSigs: IndexedSig[] = [];
      for (const a of [ada, tolu])
        withSigs.push({
          idx: members.find((m) => m.address === a.address.toLowerCase())!.idx,
          sig: new Uint8Array(Buffer.from(await h.sign(a, rel1.data), "base64")),
        });
      expect(sigs).toHaveLength(2);
      expect(dev.acceptRelease(new TextEncoder().encode(rel1.data), withSigs, h.now + 5).code).toBe(
        "E_REVOKED",
      );
      // and the service no longer offers it
      expect(g.offer === null || g.offer.data !== rel1.data).toBe(true);
      void fromHex;
    });
  });

  it("T-S05 pause needs one maintainer, resume needs the quorum, and the fleet refuses approvals while paused", async () => {
    const p = await j("POST", `/api/v1/fleets/${fleet}/statements`, { kind: "pause" });
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/pause`, {
          signer: musa.qor1,
          mldsaSig: await h.sign(musa, p.body.data),
        })
      ).status,
    ).toBe(202);
    await h.settle();
    expect((await j("GET", `/api/v1/fleets/${fleet}`)).body.paused).toBe(true);
    const d = (await j("GET", `/api/v1/fleets/${fleet}/releases/2`)).body;
    expect(
      (
        await j("POST", `/api/v1/fleets/${fleet}/releases/2/approvals`, {
          signer: tolu.qor1,
          mldsaSig: await h.sign(tolu, d.statement),
        })
      ).status,
    ).toBe(409);
    const r = await j("POST", `/api/v1/fleets/${fleet}/statements`, { kind: "resume" });
    const r1 = await j("POST", `/api/v1/fleets/${fleet}/resume`, {
      signer: ada.qor1,
      mldsaSig: await h.sign(ada, r.body.data),
    });
    expect(r1.body).toMatchObject({ collected: 1, need: 2 });
    const r2 = await j("POST", `/api/v1/fleets/${fleet}/resume`, {
      signer: tolu.qor1,
      mldsaSig: await h.sign(tolu, r.body.data),
    });
    expect(r2.body.job).toBeTypeOf("number");
    await h.settle();
    expect((await j("GET", `/api/v1/fleets/${fleet}`)).body.paused).toBe(false);
  });

  it("T-S06 activity lists every contract event with tx links and paginates", async () => {
    const a = await j("GET", `/api/v1/fleets/${fleet}/activity?limit=3`);
    expect(a.body.events).toHaveLength(3);
    expect(a.body.events[0].links.explorer).toContain("/tx/");
    expect(a.body.next).toBeTypeOf("number");
    const b = await j("GET", `/api/v1/fleets/${fleet}/activity?limit=100&cursor=${a.body.next}`);
    expect(b.body.events.length).toBeGreaterThan(0);
    const kinds = new Set([...a.body.events, ...b.body.events].map((e: { kind: string }) => e.kind));
    for (const k of [
      "FleetCreated",
      "ReleaseProposed",
      "ApprovalRecorded",
      "ReleaseReady",
      "ReleaseRevoked",
      "FleetPaused",
      "FleetResumed",
    ])
      expect(kinds.has(k)).toBe(true);
  });
});
