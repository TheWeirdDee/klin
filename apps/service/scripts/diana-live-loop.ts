// The live loop on QoreChain diana, through the real service and the real registry deployed by diana-deploy.ts.
// Maintainers sign with their registered ML-DSA-87 keys (QoreSign hybrid messages). The device checks are the real kiln_core
// WebAssembly build. Only public values are printed or written. Output: evidence/diana/live-loop.json (appended as it goes).
import { readFileSync, writeFileSync, mkdirSync, existsSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { deriveUnifiedAccount } from "@qorechain/sdk";
import { signMessage, deriveClassicalKey } from "@qorechain/qoresign";
import { KilnDevice, toHex, type IndexedSig } from "@kiln/core";
import { loadConfig, parseEnvFile } from "../src/config.js";
import { start } from "../src/server.js";

const ROOT = resolve(import.meta.dirname, "../../..");
const dep = JSON.parse(readFileSync(`${ROOT}/deployments/diana.json`, "utf8")) as Record<
  string,
  string | number
>;
const env = parseEnvFile(readFileSync(`${ROOT}/.env`, "utf8"));
const dataDir = `${ROOT}/data/diana-live`;
if (existsSync(dataDir)) rmSync(dataDir, { recursive: true });
Object.assign(process.env, env, {
  KILN_REGISTRY_ADDRESS: String(dep["registry"]),
  KILN_REGISTRY_DEPLOY_BLOCK: String(Number(dep["registryBlock"]) - 1),
  KILN_DATA_DIR: dataDir,
  KILN_WRITE_RATE_PER_MIN: "1000",
  KILN_SECRETS_FILE: "/nonexistent",
});
const cfg = loadConfig(process.env);
const CHAIN = cfg.KILN_CHAIN_ID;
const origin = cfg.KILN_PUBLIC_URL;
const evidencePath = `${ROOT}/evidence/diana/live-loop.json`;
mkdirSync(dirname(evidencePath), { recursive: true });
const ev: Record<string, unknown> = {
  chain: CHAIN,
  registry: dep["registry"],
  startedAt: new Date().toISOString(),
  steps: [] as unknown[],
};
const step = (name: string, data: Record<string, unknown>) => {
  (ev["steps"] as unknown[]).push({ at: new Date().toISOString(), name, ...data });
  writeFileSync(evidencePath, JSON.stringify(ev, null, 2) + "\n");
  console.log(`${name}: ${JSON.stringify(data)}`);
};
const explorer = (h: string) => `https://explore.qore.network/tx/${h.startsWith("0x") ? h : h}`;

const people = await Promise.all(
  ["MAINTAINER_1", "MAINTAINER_2", "MAINTAINER_3"].map(async (r) => {
    const m = env[`KILN_${r}_MNEMONIC`]!;
    const acct = await deriveUnifiedAccount(m, 0);
    const classicalKey = deriveClassicalKey({ mnemonic: m, type: "eth_secp256k1" });
    const sign = (data: string) => {
      const s = signMessage({ chainId: CHAIN, signer: acct.cosmos, data, classicalKey, pqKey: acct.pqc });
      if (!s.pq) throw new Error("no ML-DSA part");
      return { mldsaSig: s.pq.signature, full: s };
    };
    return { role: r, qor1: acct.cosmos, sign };
  }),
);
const [m1, m2, m3] = people as [(typeof people)[0], (typeof people)[0], (typeof people)[0]];

const run = await start(cfg, { listen: false });
const app = run.app;
const j = async (method: "GET" | "POST", url: string, payload?: unknown, cookie?: string) => {
  const r = await app.inject({
    method,
    url,
    payload: payload as never,
    headers: cookie ? { cookie, origin } : {},
  });
  const body = r.body ? JSON.parse(r.body) : null;
  if (r.statusCode >= 400)
    throw new Error(
      `${method} ${url} -> ${r.statusCode} ${JSON.stringify(body?.error ?? body).slice(0, 300)}`,
    );
  return body;
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function job(id: number, label: string): Promise<string> {
  for (let i = 0; i < 180; i++) {
    const s = await j("GET", `/api/v1/jobs/${id}`);
    if (s.state === "confirmed") {
      step(`${label}: confirmed`, { tx: s.tx, explorer: s.links?.explorer });
      return s.tx as string;
    }
    if (s.state === "failed") throw new Error(`${label} failed: ${s.errorCode} ${s.error}`);
    await sleep(2000);
  }
  throw new Error(`${label} timed out`);
}
async function until<T>(label: string, f: () => Promise<T | undefined>, tries = 90): Promise<T> {
  for (let i = 0; i < tries; i++) {
    const v = await f();
    if (v !== undefined) return v;
    await sleep(2000);
  }
  throw new Error(`${label} timed out`);
}

try {
  // sign-in: a real QoreSign hybrid message over the SIWQ text, verified against the key registered on diana
  const nonce = run.services.auth.issueNonce(m1.qor1);
  const login = await run.services.auth.verifyMessageSignature(nonce.message!, m1.sign(nonce.message!).full);
  const cookie = `kiln_session=${login.cookie}`;
  step("sign-in", { address: m1.qor1, verified: "ML-DSA-87 key registered with proof of possession" });

  const draft = await j(
    "POST",
    "/api/v1/fleets/draft",
    { name: "Pond Sensors", members: [m1.qor1, m2.qor1, m3.qor1], threshold: 2 },
    cookie,
  );
  const fleet = draft.fleet as string;
  ev["fleet"] = fleet;
  for (const p of [m1, m2, m3])
    await j("POST", `/api/v1/fleets/${fleet}/set-signatures`, {
      version: 1,
      signer: p.qor1,
      mldsaSig: p.sign(draft.data).mldsaSig,
    });
  step("fleet signatures collected", { fleet, threshold: "2 of 3" });
  const created = await j("POST", `/api/v1/fleets/${fleet}/create`, {}, cookie);
  ev["fleetCreatedTx"] = await job(created.job, "fleet created");

  // the real firmware image built for the demo device
  const img = readFileSync(`${ROOT}/firmware/build/kiln-demo-sensor.bin`);
  const b = "----kilnlive";
  const body = Buffer.concat([
    Buffer.from(
      `--${b}\r\ncontent-disposition: form-data; name="file"; filename="kiln-demo-sensor.bin"\r\ncontent-type: application/octet-stream\r\n\r\n`,
    ),
    img,
    Buffer.from(`\r\n--${b}--\r\n`),
  ]);
  const up = await app.inject({
    method: "POST",
    url: `/api/v1/fleets/${fleet}/artifacts`,
    payload: body,
    headers: { "content-type": `multipart/form-data; boundary=${b}`, cookie, origin },
  });
  if (up.statusCode !== 200) throw new Error(`artifact upload: ${up.statusCode} ${up.body.slice(0, 200)}`);
  const art = JSON.parse(up.body) as { sha256: string; version: string; project: string; size: number };
  step("artifact uploaded", {
    project: art.project,
    version: art.version,
    size: art.size,
    sha256: art.sha256,
  });
  const wantSha = createHash("sha256").update(img).digest("hex");
  if (art.sha256 !== wantSha) throw new Error("artifact hash mismatch");

  const rel = await j(
    "POST",
    `/api/v1/fleets/${fleet}/releases/draft`,
    { artifactSha256: art.sha256, counter: 1, sealed: false },
    cookie,
  );
  const a1 = await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
    signer: m1.qor1,
    mldsaSig: m1.sign(rel.data).mldsaSig,
  });
  ev["proposeTx"] = await job(a1.job, "release proposed with approval 1 of 2");
  await until("release proposed", async () =>
    (await j("GET", `/api/v1/fleets/${fleet}/releases/1`)).status === "proposed" ? true : undefined,
  );

  // the device, with one approval: must refuse
  const dev = await KilnDevice.create((await import(resolve(ROOT, "wasm/out/kiln_core.js"))).default);
  const pk = (b64: string) => new Uint8Array(Buffer.from(b64, "base64"));
  const enc = new TextEncoder();
  const boot = async () => {
    const g = await j("GET", `/v1/fleets/${fleet}/genesis`);
    const data = enc.encode(g.data);
    dev.reset({
      chain: CHAIN,
      registry: String(dep["registry"]),
      fleet,
      genesisSha256: toHex(createHash("sha256").update(data).digest()),
    });
    const code = dev.loadGenesis(
      data,
      g.members.map((m: { pubkey: string }) => pk(m.pubkey)),
      pk(g.beaconPubkey),
      g.sigs.map((x: { idx: number; sig: string }): IndexedSig => ({ idx: x.idx, sig: pk(x.sig) })),
    );
    if (code !== "OK") throw new Error(`device refused the genesis: ${code}`);
  };
  const deviceId = "0x" + "d1".repeat(20);
  const offer = async () => {
    await boot();
    await run.parts.beacon.issue(fleet);
    const n = await j(
      "GET",
      `/v1/device/next?fleet=${fleet}&device=${deviceId}&set=1&counter=0&beacon=0&boot=1`,
    );
    const now = Math.floor(Date.now() / 1000);
    const bc = dev.verifyBeacon(enc.encode(n.beacon.data), pk(n.beacon.sig), n.beacon.revoked, now);
    if (bc !== "OK") throw new Error(`device refused the beacon: ${JSON.stringify(bc)}`);
    return {
      n,
      verdict: dev.acceptRelease(
        enc.encode(n.offer.data),
        n.offer.approvals.map((a: { idx: number; sig: string }) => ({ idx: a.idx, sig: pk(a.sig) })),
        now,
      ),
    };
  };
  const first = await offer();
  step("device verdict with 1 of 2 approvals", {
    verdict: first.verdict,
    expected: "E_QUORUM",
    beaconSeq: first.n.beacon.seq,
  });
  if (first.verdict.code !== "E_QUORUM") throw new Error("the device did not refuse a one-approval release");

  const a2 = await j("POST", `/api/v1/fleets/${fleet}/releases/1/approvals`, {
    signer: m2.qor1,
    mldsaSig: m2.sign(rel.data).mldsaSig,
  });
  ev["readyTx"] = await job(a2.job, "second approval recorded, release ready");
  await until("release ready", async () =>
    (await j("GET", `/api/v1/fleets/${fleet}/releases/1`)).status === "ready" ? true : undefined,
  );

  const second = await offer();
  step("device verdict with 2 of 2 approvals", {
    verdict: second.verdict,
    expected: "OK",
    beaconSeq: second.n.beacon.seq,
    beaconData: second.n.beacon.data.split("\n"),
  });
  if (second.verdict.code !== "OK") throw new Error("the device did not accept a quorum release");
  const dl = await app.inject({
    method: "GET",
    url: `/v1/artifacts/${second.n.offer.download.payloadSha256}`,
  });
  step("artifact served and checked by the device", {
    imageCheck: dev.checkImage(new Uint8Array(dl.rawPayload)),
    size: dl.rawPayload.length,
  });
  ev["finishedAt"] = new Date().toISOString();
  ev["ok"] = true;
  writeFileSync(evidencePath, JSON.stringify(ev, null, 2) + "\n");
  console.log("LIVE LOOP COMPLETE");
} catch (e) {
  ev["error"] = e instanceof Error ? e.message : String(e);
  writeFileSync(evidencePath, JSON.stringify(ev, null, 2) + "\n");
  console.error("LIVE LOOP FAILED:", ev["error"]);
  process.exitCode = 1;
} finally {
  await run.stop();
  void explorer;
}
