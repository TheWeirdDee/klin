// Seeded local demo for UI work and Playwright: anvil + the REAL compiled registry (precompile test doubles) + the REAL
// service on :8787. Seeds the "Pond Sensors" fleet (2 of 3), three releases (two ready, one revoked), beacons and a few devices'
// check-ins. Test-only helper endpoint /__test/sign lets the QoreX test double sign as a named maintainer with real ML-DSA-87.
// Run: pnpm --filter @kiln/service exec tsx test/demo-server.ts
import { signMessage, verifyMessage } from "@qorechain/qoresign";
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "@kiln/core";
import { Harness, actor, fakeImage } from "./harness.js";
import { AuthService } from "../src/auth/siwq.js";

const PORT = Number(process.env["DEMO_PORT"] ?? 8787);
const ada = actor("ada"),
  tolu = actor("tolu"),
  musa = actor("musa"),
  mallory = actor("mallory");

async function main() {
  const h = await Harness.start({
    port: 18560,
    now: Math.floor(Date.now() / 1000),
    publicUrl: `http://localhost:${PORT}`,
  });
  for (const a of [ada, tolu, musa, mallory]) await h.register(a);
  // sign-in: real offline verification of the QoreX-style message signature against the registered key (REST lookup is the only double)
  const keyOf = new Map([ada, tolu, musa, mallory].map((a) => [a.qor1, a.pk]));
  (h.services as { auth: AuthService }).auth = new AuthService(
    h.db.db,
    h.services.cfg,
    () => h.now,
    undefined,
    (async (o: { signer: string; data: string; signature: never }) => {
      verifyMessage({
        chainId: "qorechain-diana",
        signer: o.signer,
        data: o.data,
        signature: o.signature,
        pqPublicKey: keyOf.get(o.signer),
      });
      return { possessionProven: true };
    }) as never,
  );
  const app = await h.app();
  // test-only endpoint: sign as a named actor (registers the signature with the verify double, like a real chain would verify it)
  app.post("/__test/sign", async (req) => {
    const { who, data, address } = req.body as { who: string; data: string; address: string };
    const a = { ada, tolu, musa, mallory }[who as "ada"];
    const sigB64 = await h.sign(a, data);
    const classical = signMessage({
      chainId: "qorechain-diana",
      signer: a.qor1,
      data,
      classicalKey: a.classical,
      pqKey: { secretKey: a.sk },
    });
    void address;
    void sigB64;
    return {
      signatureType: "ml-dsa-87-hybrid",
      classical: classical.classical,
      pq: { algorithmId: 1, signature: sigB64 },
    };
  });
  app.get("/__test/actors", async () => ({
    ada: ada.qor1,
    tolu: tolu.qor1,
    musa: musa.qor1,
    mallory: mallory.qor1,
  }));
  await app.listen({ port: PORT, host: "0.0.0.0" });

  const login = async () => {
    const n = h.services.auth.issueNonce(ada.qor1);
    const sig = signMessage({
      chainId: "qorechain-diana",
      signer: ada.qor1,
      data: n.message!,
      classicalKey: ada.classical,
      pqKey: { secretKey: ada.sk },
    });
    return `kiln_session=${(await h.services.auth.verifyMessageSignature(n.message!, sig)).cookie}`;
  };
  const cookie = await login();
  const post = async (url: string, payload: unknown, ck?: string) =>
    JSON.parse(
      (
        await app.inject({
          method: "POST",
          url,
          payload: payload as never,
          headers: ck ? { cookie: ck, origin: `http://localhost:${PORT}` } : {},
        })
      ).body,
    );
  const d = await post(
    "/api/v1/fleets/draft",
    { name: "Pond Sensors", members: [ada.qor1, tolu.qor1, musa.qor1], threshold: 2 },
    cookie,
  );
  for (const a of [ada, tolu, musa])
    await post(`/api/v1/fleets/${d.fleet}/set-signatures`, {
      version: 1,
      signer: a.qor1,
      mldsaSig: await h.sign(a, d.data),
    });
  await post(`/api/v1/fleets/${d.fleet}/create`, {}, cookie);
  await h.settle();
  const upload = async (version: string, seed: number) => {
    const img = fakeImage("kiln-demo-sensor", version, seed, 6000);
    const b = "----seed";
    const body = Buffer.concat([
      Buffer.from(
        `--${b}\r\ncontent-disposition: form-data; name="file"; filename="a.bin"\r\ncontent-type: application/octet-stream\r\n\r\n`,
      ),
      Buffer.from(img),
      Buffer.from(`\r\n--${b}--\r\n`),
    ]);
    const r = await app.inject({
      method: "POST",
      url: `/api/v1/fleets/${d.fleet}/artifacts`,
      payload: body,
      headers: {
        "content-type": `multipart/form-data; boundary=${b}`,
        cookie,
        origin: `http://localhost:${PORT}`,
      },
    });
    return JSON.parse(r.body).sha256 as string;
  };
  for (const [counter, version, seed, who] of [
    [1, "1.4.0", 1, [ada, tolu]],
    [2, "1.4.1", 2, [ada, musa]],
    [3, "1.4.2", 3, [tolu, musa]],
  ] as const) {
    const sha = await upload(version, seed);
    const rel = await post(
      `/api/v1/fleets/${d.fleet}/releases/draft`,
      { artifactSha256: sha, counter },
      cookie,
    );
    for (const a of who)
      await post(`/api/v1/fleets/${d.fleet}/releases/${counter}/approvals`, {
        signer: a.qor1,
        mldsaSig: await h.sign(a, rel.data),
      });
    await h.settle();
  }
  // one release with a single approval, and revoke counter 2
  const sha4 = await upload("1.4.3", 4);
  const rel4 = await post(
    `/api/v1/fleets/${d.fleet}/releases/draft`,
    { artifactSha256: sha4, counter: 4 },
    cookie,
  );
  await post(`/api/v1/fleets/${d.fleet}/releases/4/approvals`, {
    signer: ada.qor1,
    mldsaSig: await h.sign(ada, rel4.data),
  });
  await h.settle();
  const st = await post(`/api/v1/fleets/${d.fleet}/statements`, {
    kind: "revoke",
    counter: 2,
    reason: "Bad sensor calibration",
  });
  for (const a of [ada, tolu])
    await post(`/api/v1/fleets/${d.fleet}/releases/2/revoke`, {
      signer: a.qor1,
      mldsaSig: await h.sign(a, st.data),
      reason: "Bad sensor calibration",
    });
  await h.settle();
  for (let i = 0; i < 3; i++) {
    await h.parts.beacon.issue(d.fleet);
    h.now += 1;
  }
  for (const dev of ["d1", "d2"])
    await app.inject({
      method: "GET",
      url: `/v1/device/next?fleet=${d.fleet}&device=0x${dev.repeat(20)}&set=1&counter=3&beacon=0&boot=1`,
    });
  const pump = setInterval(() => {
    h.now = Math.floor(Date.now() / 1000);
    h.parts.relay.tick().catch(() => {});
    h.parts.indexer.pollOnce().catch(() => {});
  }, 2000);
  console.log(
    JSON.stringify({
      ready: true,
      port: PORT,
      fleet: d.fleet,
      registry: h.registry,
      genesisSha256: toHex(sha256(new TextEncoder().encode(d.data))),
    }),
  );
  process.on("SIGTERM", async () => {
    clearInterval(pump);
    await h.stop();
    process.exit(0);
  });
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
