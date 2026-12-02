// Read endpoints, health, evidence, activity, SSE, job status.
import { and, desc, eq, lt } from "drizzle-orm";
import { existsSync, readFileSync } from "node:fs";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  releases,
  approvals,
  devices,
  events,
  fleets,
  keyHealth,
  receipts,
  checkins,
  sets,
} from "../db/schema.js";
import type { Services } from "../app.js";
import { sseFrame } from "../sse/hub.js";
import { HttpError, jsonSafe, parse } from "./util.js";
import { currentSet, fleetOr404 } from "./helpers.js";
import { txLinks } from "@kiln/chain";

const statusOf = (r: { status: string; setVersion: number }, fleetSet: number) =>
  r.status === "proposed" && r.setVersion !== fleetSet ? "stale" : r.status;

export function registerReads(app: FastifyInstance, s: Services): void {
  app.get("/healthz", async () => {
    const w = s.chain.window();
    const bal = await s.chain.relayerBalanceUqor().catch(() => null);
    const all = s.db.select().from(fleets).where(eq(fleets.state, "onchain")).all();
    const ages = all.map((f) => s.beacon.ageSec(f.fleet)).filter((x): x is number => x !== null);
    return {
      ok: true,
      indexerLagBlocks: s.chain.indexerLagBlocks(),
      beaconAgeSec: ages.length ? Math.max(...ages) : null,
      beaconsOnHold: s.beacon.held,
      window: { live: w?.live ?? false, remainingTxs: Number(w?.remainingTxs ?? 0n) },
      relayerBalanceUqor: bal === null ? null : bal.toString(),
      uptimeSec: s.now() - s.startedAt,
    };
  });

  app.get("/api/v1/fleets", async () => {
    const rows = s.db
      .select()
      .from(fleets)
      .where(eq(fleets.state, "onchain"))
      .orderBy(desc(fleets.createdAt))
      .all();
    return {
      fleets: rows.map((f) => {
        const latest = s.db
          .select()
          .from(releases)
          .where(and(eq(releases.fleet, f.fleet), eq(releases.status, "ready")))
          .orderBy(desc(releases.counter))
          .get();
        const devs = s.db
          .select()
          .from(devices)
          .where(and(eq(devices.fleet, f.fleet), eq(devices.status, "enrolled")))
          .all().length;
        return {
          fleet: f.fleet,
          name: f.name,
          threshold: f.threshold,
          setVersion: f.setVersion,
          members: currentSet(s, f.fleet, f.setVersion).members.length,
          devices: devs,
          paused: !!f.paused,
          latestVersion: latest?.version ?? null,
          latestCounter: latest?.counter ?? null,
        };
      }),
    };
  });

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet", async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const { set, members } = currentSet(s, f.fleet, f.setVersion);
    const rels = s.db.select().from(releases).where(eq(releases.fleet, f.fleet)).all();
    const devs = s.db.select().from(devices).where(eq(devices.fleet, f.fleet)).all();
    const byVersion: Record<string, number> = {};
    for (const d of devs)
      if (d.status === "enrolled" && d.runningVersion)
        byVersion[d.runningVersion] = (byVersion[d.runningVersion] ?? 0) + 1;
    return jsonSafe({
      fleet: f.fleet,
      name: f.name,
      state: f.state,
      setVersion: f.setVersion,
      threshold: f.threshold,
      paused: !!f.paused,
      pauseSeq: f.pauseSeq,
      epoch: f.epoch,
      createdTx: f.createdTx,
      createdLinks: f.createdTx ? txLinks(f.createdTx) : null,
      members: members.map((m) => ({
        idx: m.idx,
        address: m.address,
        keySha256: m.keySha256,
        health: healthOf(s, m.address),
      })),
      setDataSha256: set?.dataSha256,
      beaconKeySha256: set?.beaconKeySha256,
      releases: rels
        .map((r) => ({ counter: r.counter, version: r.version, status: statusOf(r, f.setVersion) }))
        .sort((a, b) => b.counter - a.counter)
        .slice(0, 10),
      deviceCount: devs.filter((d) => d.status === "enrolled").length,
      devicesByVersion: byVersion,
    });
  });

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/maintainers", async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const history = s.db
      .select()
      .from(sets)
      .where(and(eq(sets.fleet, f.fleet), eq(sets.onchain, 1)))
      .orderBy(desc(sets.version))
      .all();
    return jsonSafe({
      current: f.setVersion,
      threshold: f.threshold,
      paused: !!f.paused,
      members: currentSet(s, f.fleet, f.setVersion).members.map((m) => ({
        idx: m.idx,
        address: m.address,
        keySha256: m.keySha256,
        health: healthOf(s, m.address),
      })),
      history: history.map((h) => ({
        version: h.version,
        threshold: h.threshold,
        dataSha256: h.dataSha256,
        tx: h.tx,
        links: h.tx ? txLinks(h.tx) : null,
        members: currentSet(s, f.fleet, h.version).members.map((m) => m.address),
      })),
    });
  });

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/releases", async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const rows = s.db
      .select()
      .from(releases)
      .where(eq(releases.fleet, f.fleet))
      .orderBy(desc(releases.counter))
      .all();
    const devs = s.db
      .select()
      .from(devices)
      .where(and(eq(devices.fleet, f.fleet), eq(devices.status, "enrolled")))
      .all();
    return jsonSafe({
      threshold: f.threshold,
      setVersion: f.setVersion,
      releases: rows
        .filter((r) => r.status !== "draft")
        .map((r) => {
          const ap = s.db
            .select()
            .from(approvals)
            .where(
              and(
                eq(approvals.fleet, f.fleet),
                eq(approvals.counter, r.counter),
                eq(approvals.setVersion, r.setVersion),
              ),
            )
            .all()
            .filter((a) => a.state !== "refused");
          return {
            counter: r.counter,
            version: r.version,
            project: r.project,
            status: statusOf(r, f.setVersion),
            approvals: ap.filter((a) => a.state === "onchain").length,
            pending: ap.filter((a) => a.state !== "onchain").length,
            installedOn: devs.filter(
              (d) => d.lastCounter >= r.counter && (d.lastResult ?? "").startsWith("installed"),
            ).length,
            devices: devs.length,
            sealed: r.payload === "sealed",
          };
        }),
    });
  });

  app.get<{ Params: { fleet: string; counter: string } }>(
    "/api/v1/fleets/:fleet/releases/:counter",
    async (req) => {
      const f = fleetOr404(s, req.params.fleet);
      const counter = Number(req.params.counter);
      const r = s.db
        .select()
        .from(releases)
        .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, counter)))
        .get();
      if (!r) throw new HttpError(404, "RELEASE_NOT_FOUND", "No such release.");
      const { members } = currentSet(s, f.fleet, r.setVersion);
      const ap = s.db
        .select()
        .from(approvals)
        .where(
          and(
            eq(approvals.fleet, f.fleet),
            eq(approvals.counter, counter),
            eq(approvals.setVersion, r.setVersion),
          ),
        )
        .all();
      const devs = s.db.select().from(devices).where(eq(devices.fleet, f.fleet)).all();
      const rc = s.db
        .select()
        .from(receipts)
        .where(and(eq(receipts.fleet, f.fleet), eq(receipts.counter, counter)))
        .all();
      return jsonSafe({
        counter,
        version: r.version,
        project: r.project,
        status: statusOf(r, f.setVersion),
        setVersion: r.setVersion,
        currentSetVersion: f.setVersion,
        threshold: currentSet(s, f.fleet, r.setVersion).set?.threshold ?? f.threshold,
        statement: r.data,
        statementSha256: undefined,
        imageSha256: r.imageSha256,
        imageSize: r.imageSize,
        payload: r.payload,
        payloadSha256: r.payloadSha256,
        epoch: r.epoch,
        proposedTx: r.proposedTx,
        readyTx: r.readyTx,
        revokedTx: r.revokedTx,
        revokeReason: r.revokeReason,
        links: {
          proposed: r.proposedTx ? txLinks(r.proposedTx) : null,
          ready: r.readyTx ? txLinks(r.readyTx) : null,
          revoked: r.revokedTx ? txLinks(r.revokedTx) : null,
        },
        approvals: members.map((m) => {
          const a = ap.find((x) => x.memberIdx === m.idx);
          return {
            idx: m.idx,
            address: m.address,
            state: a ? a.state : "none",
            tx: a?.tx ?? null,
            error: a?.error ?? null,
            createdAt: a?.createdAt ?? null,
            links: a?.tx ? txLinks(a.tx) : null,
            health: healthOf(s, m.address),
          };
        }),
        rollout: devs
          .filter((d) => d.status === "enrolled")
          .map((d) => {
            const r2 = rc.filter((x) => x.device === d.address).sort((a, b) => b.bootSeq - a.bootSeq)[0];
            return {
              device: d.address,
              lastCheckin: d.lastCheckin,
              lastCounter: d.lastCounter,
              receipt: r2
                ? {
                    result: r2.result,
                    code: r2.code,
                    state: r2.state,
                    tx: r2.tx,
                    links: r2.tx ? txLinks(r2.tx) : null,
                  }
                : null,
            };
          }),
      });
    },
  );

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/devices", async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const rows = s.db.select().from(devices).where(eq(devices.fleet, f.fleet)).all();
    return jsonSafe({
      devices: rows.map((d) => {
        const r = s.db
          .select()
          .from(receipts)
          .where(and(eq(receipts.fleet, f.fleet), eq(receipts.device, d.address)))
          .orderBy(desc(receipts.bootSeq))
          .get();
        return {
          address: d.address,
          status: d.status,
          runningVersion: d.runningVersion,
          counter: d.lastCounter,
          lastCheckin: d.lastCheckin,
          receipt: r ? { state: r.state, result: r.result, code: r.code, tx: r.tx } : null,
        };
      }),
    });
  });

  app.get<{ Params: { fleet: string; device: string } }>(
    "/api/v1/fleets/:fleet/devices/:device",
    async (req) => {
      const f = fleetOr404(s, req.params.fleet);
      const d = s.db
        .select()
        .from(devices)
        .where(and(eq(devices.fleet, f.fleet), eq(devices.address, req.params.device.toLowerCase())))
        .get();
      if (!d) throw new HttpError(404, "DEVICE_NOT_FOUND", "No such device.");
      const rc = s.db
        .select()
        .from(receipts)
        .where(and(eq(receipts.fleet, f.fleet), eq(receipts.device, d.address)))
        .orderBy(desc(receipts.bootSeq))
        .limit(50)
        .all();
      const ck = s.db
        .select()
        .from(checkins)
        .where(and(eq(checkins.fleet, f.fleet), eq(checkins.device, d.address)))
        .orderBy(desc(checkins.id))
        .limit(50)
        .all();
      return jsonSafe({
        address: d.address,
        status: d.status,
        deviceKeySha256: d.deviceKeySha256,
        kemKeySha256: d.kemKeySha256,
        enrollSeq: d.enrollSeq,
        runningVersion: d.runningVersion,
        counter: d.lastCounter,
        lastCheckin: d.lastCheckin,
        receipts: rc.map((r) => ({
          bootSeq: r.bootSeq,
          result: r.result,
          code: r.code,
          counter: r.counter,
          state: r.state,
          tx: r.tx,
          error: r.error,
          links: r.tx ? txLinks(r.tx) : null,
          statement: r.data,
        })),
        checkins: ck.map((c) => ({
          at: c.at,
          reportedCounter: c.reportedCounter,
          setVersion: c.setVersion,
          beaconSeq: c.beaconSeq,
          offeredCounter: c.offeredCounter,
        })),
      });
    },
  );

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/activity", async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const q = parse(
      z.object({
        cursor: z.coerce.number().int().positive().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(25),
        kind: z.string().max(40).optional(),
      }),
      req.query,
    );
    const base = q.cursor
      ? and(eq(events.fleet, f.fleet), lt(events.id, q.cursor))
      : eq(events.fleet, f.fleet);
    const rows = s.db
      .select()
      .from(events)
      .where(q.kind ? and(base, eq(events.kind, q.kind)) : base)
      .orderBy(desc(events.id))
      .limit(q.limit + 1)
      .all();
    const page = rows.slice(0, q.limit);
    return jsonSafe({
      events: page.map((e) => ({
        id: e.id,
        kind: e.kind,
        tx: e.tx,
        block: e.block,
        at: e.at,
        links: e.tx ? txLinks(e.tx) : null,
        payload: JSON.parse(e.payload),
      })),
      next: rows.length > q.limit ? page[page.length - 1]!.id : null,
    });
  });

  app.get<{ Params: { id: string } }>("/api/v1/jobs/:id", async (req) => {
    const j = s.relay.get(Number(req.params.id));
    if (!j) throw new HttpError(404, "JOB_NOT_FOUND", "No such job.");
    return jsonSafe({
      id: j.id,
      kind: j.kind,
      state: j.state,
      tx: j.tx,
      links: j.tx ? txLinks(j.tx) : null,
      error: j.error,
      errorCode: j.errorCode,
      attempts: j.attempts,
    });
  });

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/stream", async (req, reply) => {
    const f = fleetOr404(s, req.params.fleet);
    reply.hijack();
    const res = reply.raw;
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
      "access-control-allow-origin": req.headers.origin ?? "*",
      "access-control-allow-credentials": "true",
    });
    res.write(": connected\n\n");
    const off = s.hub.subscribe(f.fleet, (e) => res.write(sseFrame(e)));
    const ping = setInterval(() => res.write(": ping\n\n"), 20000);
    res.on("close", () => {
      off();
      clearInterval(ping);
    });
  });

  const loadEvidence = (): Record<string, unknown> | null => {
    if (!existsSync(s.evidencePath)) return null;
    try {
      return JSON.parse(readFileSync(s.evidencePath, "utf8"));
    } catch {
      return null;
    }
  };
  app.get(
    "/api/v1/evidence",
    async () => loadEvidence() ?? { measured: false, message: "No evidence run yet." },
  );
  app.get("/api/v1/evidence/summary", async () => {
    const e = loadEvidence() as { summary?: Record<string, unknown> } | null;
    const live = {
      approvalsOnChain: s.db.select().from(approvals).where(eq(approvals.state, "onchain")).all().length,
      receiptsOnChain: s.db.select().from(receipts).where(eq(receipts.state, "onchain")).all().length,
      devicesWithReceipts: new Set(
        s.db
          .select()
          .from(receipts)
          .where(eq(receipts.state, "onchain"))
          .all()
          .map((r) => `${r.fleet}/${r.device}`),
      ).size,
    };
    return { measured: !!e, evidence: e?.summary ?? null, live };
  });
}

function healthOf(s: Services, address: string): "ok" | "drift" | "no-key" | "unchecked" {
  const h = s.db.select().from(keyHealth).where(eq(keyHealth.address, address)).get();
  if (!h) return "unchecked";
  if (!h.registered) return "no-key";
  return h.drift ? "drift" : "ok";
}
