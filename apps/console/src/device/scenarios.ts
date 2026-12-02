// The six /try scenarios. Each one feeds the real C verifier either live data from the service or a real tampered copy of it.
// No outcome is decided here: the verdict comes from kiln_core.wasm.
import { b64ToBytes, api } from "../lib";
import type { DeviceClient } from "./client";
import { toHex, type DeviceCode } from "@kiln/core";

export interface Approval {
  idx: number;
  address: string;
  sig: string;
}
export interface ReleaseOffer {
  counter: number;
  version: string;
  status: string;
  setVersion: number;
  data: string;
  approvals: Approval[];
  download: { url: string; size: number; payloadSha256: string };
}
export interface BeaconRow {
  seq: number;
  data: string;
  sig: string;
  revoked: string;
  issued: number;
}
export interface Genesis {
  data: string;
  members: { idx: number; pubkey: string }[];
  beaconPubkey: string;
  sigs: { idx: number; sig: string }[];
}
export interface DemoData {
  fleet: string;
  name: string;
  chain: string;
  registry: string;
  threshold: number;
  genesis: Genesis;
  releases: ReleaseOffer[];
  beacons: BeaconRow[];
  memberNames: Record<string, string>;
}

export type ScenarioId = "approved" | "one-signature" | "modified-byte" | "older" | "revoked" | "replay";
export interface Outcome {
  id: ScenarioId;
  installed: boolean;
  code: DeviceCode;
  line: string;
  reason: string;
  explain: string;
  steps: string[];
  ms: number;
}

const enc = new TextEncoder();
const names = (): Record<string, string> => {
  const raw = (import.meta.env["VITE_MEMBER_NAMES"] as string | undefined) ?? "";
  return Object.fromEntries(
    raw
      .split(",")
      .filter(Boolean)
      .map((p) => {
        const [a, n] = p.split(":");
        return [a!.toLowerCase(), n!];
      }),
  );
};

export async function loadDemo(): Promise<DemoData> {
  const list = await api<{ fleets: { fleet: string; name: string; threshold: number }[] }>("/api/v1/fleets");
  const wanted = import.meta.env["VITE_DEMO_FLEET"] as string | undefined;
  const f = list.fleets.find((x) => x.fleet === wanted) ?? list.fleets[0];
  if (!f) throw new Error("no-fleet");
  const [genesis, rels, bea, detail] = await Promise.all([
    api<Genesis>(`/v1/fleets/${f.fleet}/genesis`),
    api<{ releases: ReleaseOffer[] }>(`/v1/fleets/${f.fleet}/releases`),
    api<{ beacons: BeaconRow[] }>(`/v1/fleets/${f.fleet}/beacons`),
    api<{ setDataSha256: string }>(`/api/v1/fleets/${f.fleet}`),
  ]);
  const st = /registry: (0x[0-9a-f]{40})/.exec(genesis.data);
  const chain = /chain: ([a-z0-9-]+)/.exec(genesis.data)?.[1] ?? "qorechain-diana";
  void detail;
  return {
    fleet: f.fleet,
    name: f.name,
    chain,
    registry: st?.[1] ?? "",
    threshold: f.threshold,
    genesis,
    releases: rels.releases,
    beacons: bea.beacons,
    memberNames: names(),
  };
}

export const nowSec = () => Math.floor(Date.now() / 1000);

/** Boots the virtual device from its pinned genesis (hash computed here from the data, as the firmware's build would pin it). */
export async function bootDevice(
  d: DeviceClient,
  demo: DemoData,
): Promise<{ code: DeviceCode; beacon: DeviceCode }> {
  const gdata = enc.encode(demo.genesis.data);
  const hash = await d.sha256(gdata);
  await d.reset({
    chain: demo.chain,
    registry: demo.registry,
    fleet: demo.fleet,
    genesisSha256: toHex(hash),
  });
  const code = await d.loadGenesis(
    gdata,
    demo.genesis.members.map((m) => b64ToBytes(m.pubkey)),
    b64ToBytes(demo.genesis.beaconPubkey),
    demo.genesis.sigs.map((s) => ({ idx: s.idx, sig: b64ToBytes(s.sig) })),
  );
  if (code !== "OK") return { code, beacon: "E_PARSE" };
  const latest = demo.beacons[0];
  const beacon = latest
    ? await d.verifyBeacon(enc.encode(latest.data), b64ToBytes(latest.sig), latest.revoked, nowSec())
    : "E_BEACON_SIG";
  return { code, beacon };
}

const sigs = (a: Approval[]) => a.map((x) => ({ idx: x.idx, sig: b64ToBytes(x.sig) }));
const readyOnes = (demo: DemoData) =>
  demo.releases.filter((r) => r.status === "ready").sort((a, b) => b.counter - a.counter);
const fetchImage = async (r: ReleaseOffer): Promise<Uint8Array> => {
  const res = await fetch(
    r.download.url.startsWith("http") ? new URL(r.download.url).pathname : r.download.url,
    { credentials: "omit" },
  );
  if (!res.ok) throw new Error(`artifact ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
};

const EXPLAIN: Record<string, string> = {
  OK: "The device checked the quorum, the image hash and the counter itself, then installed.",
  E_QUORUM:
    "A single key can't push firmware. The device counted valid signatures from maintainers in its set and found fewer than the quorum, so it wrote nothing.",
  E_HASH:
    "The approval names the exact SHA-256 of the image. One changed byte gives a different hash, so the device refuses it after streaming and never boots it.",
  E_ROLLBACK:
    "The device only moves forward: an older counter is refused even when its signatures are valid.",
  E_REVOKED:
    "The maintainers revoked this release on QoreChain. Devices learn it from the signed fleet status and refuse it even with a valid quorum.",
  E_BEACON_REPLAY:
    "Fleet status carries a sequence number. An older copy of the status can't make the device forget a newer one.",
};

export function describe(
  code: DeviceCode,
  extra?: { have?: number; need?: number; counter?: number; running?: number; version?: string },
): { result: string; reason: string } {
  switch (code) {
    case "OK":
      return {
        result: "INSTALLED",
        reason: `${extra?.version ?? "release"} counter ${extra?.counter ?? ""}`.trim(),
      };
    case "E_QUORUM":
      return { result: "REFUSED", reason: `quorum ${extra?.have ?? 0} of ${extra?.need ?? 2} (E_QUORUM)` };
    case "E_HASH":
      return { result: "REFUSED", reason: "image hash does not match the approved release (E_HASH)" };
    case "E_ROLLBACK":
      return {
        result: "REFUSED",
        reason:
          extra?.counter !== undefined && extra.counter === extra.running
            ? `counter ${extra.counter} is already installed; reset the device to install it again (E_ROLLBACK)`
            : `counter ${extra?.counter ?? "?"} is not newer than ${extra?.running ?? "?"} (E_ROLLBACK)`,
      };
    case "E_REVOKED":
      return {
        result: "REFUSED",
        reason: `release ${extra?.version ?? ""} was revoked by your maintainers (E_REVOKED)`.replace(
          "  ",
          " ",
        ),
      };
    case "E_BEACON_REPLAY":
      return { result: "REFUSED", reason: "fleet status is older than the one I have (E_BEACON_REPLAY)" };
    default:
      return { result: "REFUSED", reason: `${code}` };
  }
}

export function available(demo: DemoData): Record<ScenarioId, string | null> {
  const ready = readyOnes(demo);
  return {
    approved: ready.length ? null : "No approved release exists on this fleet yet.",
    "one-signature": ready.length ? null : "No approved release exists on this fleet yet.",
    "modified-byte": ready.length ? null : "No approved release exists on this fleet yet.",
    older: ready.length >= 2 ? null : "Needs a second, older approved release.",
    revoked: demo.releases.some((r) => r.status === "revoked")
      ? null
      : "No release has been revoked on this fleet yet.",
    replay: demo.beacons.length >= 2 ? null : "Needs at least two fleet statuses.",
  };
}

// One scenario at a time per device: the scenarios change the virtual device's counter for their setup, so two running
// at once would see each other's temporary state.
const busy = new WeakSet<DeviceClient>();
const ATTACKS: ReadonlySet<ScenarioId> = new Set([
  "one-signature",
  "modified-byte",
  "older",
  "revoked",
  "replay",
]);

export async function run(id: ScenarioId, d: DeviceClient, demo: DemoData): Promise<Outcome> {
  if (busy.has(d)) throw new Error("Another check is still running on this device.");
  busy.add(d);
  try {
    const o = await runOne(id, d, demo);
    // An attack the device accepted is a failed security test, never a pass.
    if (ATTACKS.has(id) && (o.installed || o.code === "OK")) {
      return {
        ...o,
        line: `SECURITY TEST FAILED — the device accepted the ${id} attack`,
        reason: "the device accepted an input it must refuse",
        explain: "This attack should have been refused. Please report it: it means the verifier is broken.",
      };
    }
    return o;
  } finally {
    busy.delete(d);
  }
}

async function runOne(id: ScenarioId, d: DeviceClient, demo: DemoData): Promise<Outcome> {
  const t0 = performance.now();
  const steps: string[] = [];
  const state = async () => (await d.state()) as { installedCounter: number };
  const done = async (
    code: DeviceCode,
    extra?: Parameters<typeof describe>[1],
    installed = false,
  ): Promise<Outcome> => {
    const { result, reason } = describe(code, extra);
    return {
      id,
      installed,
      code,
      line: `${result} — ${reason}`,
      reason,
      explain: EXPLAIN[code] ?? "",
      steps,
      ms: Math.round(performance.now() - t0),
    };
  };
  // Test setup for the attack scenarios: each checks one property. If the device already runs the release under test,
  // the counter check would refuse first (E_ROLLBACK) and hide that property, so the virtual device is put just below
  // it for the check. This is a test harness step, not something real firmware does; it is shown in the log, and the
  // device's real counter is restored afterwards even if the download, the worker or the check fails.
  const below = async <T>(counter: number, fn: (before: number) => Promise<T>): Promise<T> => {
    const before = (await state()).installedCounter;
    const lowered = before >= counter;
    if (lowered) {
      await d.setInstalled(counter - 1);
      steps.push(
        `Test setup: device counter set to ${counter - 1} for this check, so the counter doesn't decide it`,
      );
    }
    const restore = () => (lowered ? d.setInstalled(before) : Promise.resolve());
    let result: T;
    try {
      result = await fn(before);
    } catch (e) {
      // Restore, but don't let a restore error (e.g. the worker is gone) hide the original one.
      await restore().catch(() => undefined);
      throw e;
    }
    await restore();
    return result;
  };
  const ready = readyOnes(demo);
  const latest = ready[0];

  if (id === "replay") {
    const [newest, older] = [demo.beacons[0]!, demo.beacons[demo.beacons.length - 1]!];
    steps.push(`Applied fleet status seq ${newest.seq}`);
    const code = await d.verifyBeacon(enc.encode(older.data), b64ToBytes(older.sig), older.revoked, nowSec());
    steps.push(`Replayed fleet status seq ${older.seq}`);
    return done(code);
  }
  if (id === "revoked") {
    const rev = demo.releases.filter((r) => r.status === "revoked").sort((a, b) => b.counter - a.counter)[0]!;
    return below(rev.counter, async () => {
      steps.push(
        `Offered ${rev.version} (counter ${rev.counter}) with its ${rev.approvals.length} approvals`,
      );
      const v = await d.acceptRelease(enc.encode(rev.data), sigs(rev.approvals), nowSec());
      return done(v.code, { version: rev.version, counter: rev.counter });
    });
  }
  if (!latest) return done("E_PARSE");
  if (id === "older") {
    if ((await state()).installedCounter < latest.counter) {
      const v0 = await d.acceptRelease(enc.encode(latest.data), sigs(latest.approvals), nowSec());
      if (v0.code === "OK" && (await d.checkImage(await fetchImage(latest))) === "OK") {
        await d.install();
        steps.push(`Installed ${latest.version} first so the device is current`);
      }
    }
    const older = ready[ready.length - 1]!;
    const running = (await state()).installedCounter;
    steps.push(`Offered ${older.version} (counter ${older.counter}) with a valid quorum`);
    const v = await d.acceptRelease(enc.encode(older.data), sigs(older.approvals), nowSec());
    return done(v.code, { counter: older.counter, running });
  }
  if (id === "one-signature") {
    return below(latest.counter, async (before) => {
      const only = [...latest.approvals].sort((a, b) => b.idx - a.idx)[0]!;
      steps.push(
        `Offered ${latest.version} with only the signature of ${demo.memberNames[only.address.toLowerCase()] ?? only.address.slice(0, 10)}`,
      );
      const v = await d.acceptRelease(enc.encode(latest.data), sigs([only]), nowSec());
      return done(v.code, { have: v.have, need: v.need, counter: latest.counter, running: before });
    });
  }
  if (id === "modified-byte") {
    return below(latest.counter, async () => {
      steps.push(
        `Offered ${latest.version} (counter ${latest.counter}) with ${latest.approvals.length} approvals`,
      );
      const v = await d.acceptRelease(enc.encode(latest.data), sigs(latest.approvals), nowSec());
      if (v.code !== "OK") return done(v.code, { counter: latest.counter, have: v.have, need: v.need });
      steps.push(`Quorum verified in ${Math.max(1, Math.round(d.lastMs))} ms (browser WebAssembly)`);
      const img = (await fetchImage(latest)).slice();
      steps.push(`Downloaded ${img.length} bytes of the real image`);
      const mid = Math.floor(img.length / 2);
      img[mid] = (img[mid] ?? 0) ^ 1;
      steps.push("Changed one byte");
      // The tampered image is only hashed, never installed: the counter is restored whatever the verdict.
      return done(await d.checkImage(img));
    });
  }
  // approved: the real flow, no test setup.
  const running = (await state()).installedCounter;
  steps.push(
    `Offered ${latest.version} (counter ${latest.counter}) with ${latest.approvals.length} approvals`,
  );
  const v = await d.acceptRelease(enc.encode(latest.data), sigs(latest.approvals), nowSec());
  if (v.code !== "OK") return done(v.code, { counter: latest.counter, running, have: v.have, need: v.need });
  steps.push(`Quorum verified in ${Math.max(1, Math.round(d.lastMs))} ms (browser WebAssembly)`);
  const img = await fetchImage(latest);
  steps.push(`Downloaded ${img.length} bytes of the real image`);
  const h = await d.checkImage(img);
  if (h !== "OK") return done(h);
  const c = await d.install();
  steps.push("Hash matched; counter advanced");
  return done("OK", { version: latest.version, counter: c }, true);
}
