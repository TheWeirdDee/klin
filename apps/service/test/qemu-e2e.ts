// QEMU end-to-end (T-F01/T-F02/T-F05..): real ESP-IDF firmware in Espressif QEMU against the real service and the real
// registry on a local EVM (precompile doubles). Run: pnpm --filter @kiln/service exec tsx test/qemu-e2e.ts
// It builds two images (1.4.1 factory, 1.4.2 update), creates a 2-of-3 fleet, runs the device, and asserts on its UART log.
import { spawn, execFileSync } from "node:child_process";
import { createWriteStream, readFileSync, writeFileSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "@kiln/core";
import { Harness, actor } from "./harness.js";

const ROOT = new URL("../../../", import.meta.url).pathname;
const PORT = 8787;
const ada = actor("ada"),
  tolu = actor("tolu"),
  musa = actor("musa");
const log: string[] = [];
const waitFor = async (re: RegExp, ms: number, what: string) => {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const hit = log.find((l) => re.test(l));
    if (hit) return hit;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`timeout waiting for: ${what}\n--- UART ---\n${log.slice(-40).join("\n")}`);
};
const build = (version: string, dir: string, env: Record<string, string>) =>
  execFileSync("./scripts/build-firmware.sh", [], {
    cwd: ROOT,
    env: { ...process.env, ...env, KILN_FW_VERSION: version, KILN_BUILD_DIR: dir },
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 1 << 28,
  });

async function main() {
  const h = await Harness.start({
    port: 18547,
    now: Math.floor(Date.now() / 1000),
    publicUrl: `http://10.0.2.2:${PORT}`,
  });
  for (const a of [ada, tolu, musa]) await h.register(a);
  const app = await h.app();
  await app.listen({ port: PORT, host: "0.0.0.0" });
  const cookie = await h.login(ada);
  const j = async (method: "GET" | "POST", url: string, payload?: unknown, ck?: string) => {
    const r = await app.inject({
      method,
      url,
      payload: payload as never,
      headers: ck ? { cookie: ck, origin: `http://10.0.2.2:${PORT}` } : {},
    });
    return { status: r.statusCode, body: r.body ? JSON.parse(r.body) : null };
  };
  // fleet
  const d = (
    await j(
      "POST",
      "/api/v1/fleets/draft",
      { name: "Pond Sensors", members: [ada.qor1, tolu.qor1, musa.qor1], threshold: 2 },
      cookie,
    )
  ).body;
  for (const a of [ada, tolu, musa])
    await j("POST", `/api/v1/fleets/${d.fleet}/set-signatures`, {
      version: 1,
      signer: a.qor1,
      mldsaSig: await h.sign(a, d.data),
    });
  await j("POST", `/api/v1/fleets/${d.fleet}/create`, {}, cookie);
  await h.settle();
  const genesisSha = toHex(sha256(new TextEncoder().encode(d.data)));
  console.log("fleet", d.fleet, "genesis sha256", genesisSha);

  // firmware: 1.4.1 is the factory image (counter 1); 1.4.2 is the update (counter 2)
  const env = {
    KILN_FLEET: d.fleet,
    KILN_REGISTRY: h.registry.toLowerCase(),
    KILN_GENESIS_SHA256: genesisSha,
    KILN_SERVICE_URL: `http://10.0.2.2:${PORT}`,
    KILN_INITIAL_COUNTER: "1",
    KILN_CHECKIN_SEC: "8",
    KILN_BUILD_UNIX_TIME: String(Math.floor(Date.now() / 1000)),
  };
  console.log("building 1.4.1 …");
  build("1.4.1", "build", env);
  console.log("building 1.4.2 …");
  build("1.4.2", "build-142", env);
  const bin = readFileSync(`${ROOT}firmware/build-142/kiln-demo-sensor.bin`);
  const up = `----b`;
  const m = Buffer.concat([
    Buffer.from(
      `--${up}\r\ncontent-disposition: form-data; name="file"; filename="a.bin"\r\ncontent-type: application/octet-stream\r\n\r\n`,
    ),
    bin,
    Buffer.from(`\r\n--${up}--\r\n`),
  ]);
  const art = await app.inject({
    method: "POST",
    url: `/api/v1/fleets/${d.fleet}/artifacts`,
    payload: m,
    headers: {
      "content-type": `multipart/form-data; boundary=${up}`,
      cookie,
      origin: `http://10.0.2.2:${PORT}`,
    },
  });
  const meta = JSON.parse(art.body);
  console.log("uploaded", meta);
  const rel = (
    await j(
      "POST",
      `/api/v1/fleets/${d.fleet}/releases/draft`,
      { artifactSha256: meta.sha256, counter: 2 },
      cookie,
    )
  ).body;
  // only ONE approval first: the device must refuse
  await j("POST", `/api/v1/fleets/${d.fleet}/releases/2/approvals`, {
    signer: tolu.qor1,
    mldsaSig: await h.sign(tolu, rel.data),
  });
  await h.settle();
  await h.parts.beacon.issue(d.fleet);
  // keep the service chain loop alive while the device runs
  const pump = setInterval(() => {
    h.parts.relay.tick().catch(() => {});
    h.parts.indexer.pollOnce().catch(() => {});
    h.parts.beacon.issue(d.fleet).catch(() => {});
  }, 3000);

  mkdirSync(`${ROOT}evidence/qemu`, { recursive: true });
  const out = createWriteStream(`${ROOT}evidence/qemu/e2e-uart.log`);
  const q = spawn("./scripts/idf.sh", [`cd firmware && idf.py -B build qemu 2>&1`], {
    cwd: ROOT,
    env: { ...process.env, KILN_IDF_EXTRA: "--network host" },
  });
  (q.stdout as NodeJS.ReadableStream).on("data", (b: Buffer) => {
    out.write(b);
    for (const line of b.toString().split(/\r?\n/))
      if (line.trim()) {
        log.push(line);
        if (process.env["KILN_QEMU_ECHO"]) console.log(line);
      }
  });
  let ok = false;
  try {
    await waitFor(
      /set=v1 quorum=2\/3 running=1\.4\.1 counter=1|genesis set v1 accepted/,
      180000,
      "device boot and genesis",
    );
    await waitFor(
      /REFUSED E_QUORUM have=1 need=2 — no bytes written/,
      120000,
      "E_QUORUM refusal with 1 of 2 approvals",
    );
    console.log("✓ device refused the 1-of-2 release: E_QUORUM, nothing written");
    // second approval: the device must install
    await j("POST", `/api/v1/fleets/${d.fleet}/releases/2/approvals`, {
      signer: ada.qor1,
      mldsaSig: await h.sign(ada, rel.data),
    });
    await h.settle();
    await waitFor(/quorum OK/, 120000, "quorum OK after the second approval");
    await waitFor(/download \d+\/\d+ bytes sha256 OK/, 120000, "streamed hash OK");
    await waitFor(/INSTALLED 1\.4\.2 counter=2/, 60000, "INSTALLED");
    await waitFor(/self-test OK — marked valid/, 120000, "self-test after reboot");
    await waitFor(
      /set=v1 quorum=2\/3 running=1\.4\.2 counter=2/,
      60000,
      "running the new version with counter 2",
    );
    console.log("✓ install, reboot, self-test, counter advanced");
    ok = true;
  } finally {
    clearInterval(pump);
    q.kill("SIGINT");
    (
      spawn("docker", ["ps", "-q", "--filter", "ancestor=espressif/idf:v6.0.3"])
        .stdout as NodeJS.ReadableStream
    ).on("data", (b: Buffer) => {
      for (const id of b.toString().split(/\s+/).filter(Boolean)) spawn("docker", ["kill", id]);
    });
    out.end();
    await app.close();
    await h.stop();
  }
  writeFileSync(`${ROOT}evidence/qemu/e2e-summary.txt`, `ok=${ok}\n`);
  process.exit(ok ? 0 : 1);
}
void copyFileSync;
void existsSync;
main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
