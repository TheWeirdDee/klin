// Device-facing API (/v1) and device enrolment / removal.
import { randomBytes } from "node:crypto";
import { and, desc, eq, ne } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { messagePqSignBytes, pqVerify } from "@qorechain/qoresign";
import { sha256 } from "@noble/hashes/sha2.js";
import { parseStatement, renderStatement, toHex, CODES } from "@kiln/core";
import type { Services } from "../app.js";
import {
  actionSignatures,
  approvals,
  beacons,
  checkins,
  devices,
  fleets,
  receipts,
  releases,
  setMembers,
  setSignatures,
  sets,
} from "../db/schema.js";
import { ArtifactError, parseRange } from "../artifacts/store.js";
import { b64Sig, HttpError, addr0x, jsonSafe, parse, FLEET_RE } from "./util.js";
import { call, collect, fleetHex, hexSig } from "./actions.js";
import { currentSet, fleetOr404, onchainFleet } from "./helpers.js";

const b64 = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64");
const ENROLL_DEVICE_IDX = 255; // marks the device's own signature in action_signatures

export function registerDevices(app: FastifyInstance, s: Services): void {
  const devLimit = { config: { rateLimit: { max: 600, timeWindow: "1 minute" } } };
  const write = { config: { rateLimit: { max: s.cfg.KILN_WRITE_RATE_PER_MIN, timeWindow: "1 minute" } } };

  app.get<{ Params: { fleet: string } }>("/v1/fleets/:fleet/genesis", devLimit, async (req) => {
    const f = onchainFleet(s, req.params.fleet);
    const { set, members } = currentSet(s, f.fleet, 1);
    if (!set) throw new HttpError(404, "NO_GENESIS", "Genesis set not indexed yet.");
    const sigs = s.db
      .select()
      .from(setSignatures)
      .where(
        and(
          eq(setSignatures.fleet, f.fleet),
          eq(setSignatures.version, 1),
          eq(setSignatures.role, "genesis"),
        ),
      )
      .all();
    return {
      data: set.data,
      members: members.map((m) => ({ idx: m.idx, pubkey: b64(m.pubkey) })),
      beaconPubkey: set.beaconPubkey ? b64(set.beaconPubkey) : null,
      sigs: sigs
        .map((x) => ({ idx: members.find((m) => m.address === x.signer)?.idx ?? -1, sig: b64(x.mldsaSig) }))
        .filter((x) => x.idx >= 0),
    };
  });

  app.get<{ Querystring: Record<string, string> }>("/v1/device/next", devLimit, async (req) => {
    const q = parse(
      z.object({
        fleet: z.string().regex(FLEET_RE),
        device: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
        set: z.coerce.number().int().min(0),
        counter: z.coerce.number().int().min(0),
        beacon: z.coerce.number().int().min(0).default(0),
        boot: z.coerce.number().int().min(0).default(0),
      }),
      req.query,
    );
    const f = onchainFleet(s, q.fleet);
    const device = q.device.toLowerCase();
    const running = q.counter
      ? s.db
          .select()
          .from(releases)
          .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, q.counter)))
          .get()
      : undefined;
    s.db
      .insert(checkins)
      .values({
        fleet: f.fleet,
        device,
        at: s.now(),
        reportedCounter: q.counter,
        setVersion: q.set,
        beaconSeq: q.beacon,
        offeredCounter: null,
        userAgent: String(req.headers["user-agent"] ?? "").slice(0, 120),
      })
      .run();
    s.db
      .insert(devices)
      .values({
        fleet: f.fleet,
        address: device,
        status: "seen",
        lastCheckin: s.now(),
        lastCounter: q.counter,
        runningVersion: running?.version ?? null,
      })
      .onConflictDoUpdate({
        target: [devices.fleet, devices.address],
        set: {
          lastCheckin: s.now(),
          lastCounter: q.counter,
          ...(running ? { runningVersion: running.version } : {}),
        },
      })
      .run();

    // set transitions the device is missing, in order
    const out: unknown[] = [];
    for (let v = q.set + 1; v <= f.setVersion; v++) {
      if (v === 1) continue; // genesis comes from the provisioned config, never from the service
      const { set, members } = currentSet(s, f.fleet, v);
      if (!set) continue;
      const prev = currentSet(s, f.fleet, v - 1);
      const sigs = s.db
        .select()
        .from(setSignatures)
        .where(and(eq(setSignatures.fleet, f.fleet), eq(setSignatures.version, v)))
        .all();
      out.push({
        data: set.data,
        members: members.map((m) => ({ idx: m.idx, pubkey: b64(m.pubkey) })),
        beaconPubkey: set.beaconPubkey ? b64(set.beaconPubkey) : null,
        sigsOld: sigs
          .filter((x) => x.role === "old")
          .map((x) => ({
            idx: prev.members.find((m) => m.address === x.signer)?.idx ?? -1,
            sig: b64(x.mldsaSig),
          }))
          .filter((x) => x.idx >= 0),
        sigsNew: sigs
          .filter((x) => x.role === "new")
          .map((x) => ({ idx: members.find((m) => m.address === x.signer)?.idx ?? -1, sig: b64(x.mldsaSig) }))
          .filter((x) => x.idx >= 0),
      });
    }
    const beacon = s.beacon.latest(f.fleet, f.setVersion);

    // offer: the highest Ready release above the device's counter, else the highest proposed one (so a short quorum is visibly refused)
    const cand = s.db
      .select()
      .from(releases)
      .where(
        and(
          eq(releases.fleet, f.fleet),
          eq(releases.setVersion, f.setVersion),
          ne(releases.status, "draft"),
          ne(releases.status, "revoked"),
        ),
      )
      .orderBy(desc(releases.counter))
      .all()
      .filter((r) => r.counter > q.counter);
    const pick = cand.find((r) => r.status === "ready") ?? cand[0];
    let offer: unknown = null;
    if (pick) {
      const members = currentSet(s, f.fleet, f.setVersion).members;
      const ap = s.db
        .select()
        .from(approvals)
        .where(
          and(
            eq(approvals.fleet, f.fleet),
            eq(approvals.counter, pick.counter),
            eq(approvals.setVersion, f.setVersion),
          ),
        )
        .all()
        .filter((a) => a.state !== "refused");
      offer = {
        data: pick.data,
        approvals: ap
          .map((a) => ({ idx: a.memberIdx, sig: b64(a.mldsaSig) }))
          .filter((a) => members.some((m) => m.idx === a.idx)),
        download: {
          url: `${s.cfg.KILN_PUBLIC_URL.replace(/\/$/, "")}/v1/artifacts/${pick.payloadSha256}`,
          size: pick.payload === "sealed" ? pick.imageSize + 44 : pick.imageSize,
          payloadSha256: pick.payloadSha256,
        },
      };
      s.db
        .update(checkins)
        .set({ offeredCounter: pick.counter })
        .where(and(eq(checkins.fleet, f.fleet), eq(checkins.device, device), eq(checkins.at, s.now())))
        .run();
    }
    return {
      sets: out,
      beacon: beacon ? { data: beacon.data, sig: b64(beacon.sig), revoked: beacon.revokedList } : null,
      offer,
    };
  });

  // Offer-format data for any release that was proposed on chain (public: the signatures are on chain too). Used by /try.
  const offerOf = (f: { fleet: string; setVersion: number }, r: typeof releases.$inferSelect) => {
    const members = currentSet(s, f.fleet, r.setVersion).members;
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
      status: r.status,
      setVersion: r.setVersion,
      data: r.data,
      approvals: ap
        .map((a) => ({ idx: a.memberIdx, address: a.address, sig: b64(a.mldsaSig) }))
        .filter((a) => members.some((m) => m.idx === a.idx)),
      download: {
        url: `${s.cfg.KILN_PUBLIC_URL.replace(/\/$/, "")}/v1/artifacts/${r.payloadSha256}`,
        size: r.payload === "sealed" ? r.imageSize + 44 : r.imageSize,
        payloadSha256: r.payloadSha256,
      },
    };
  };
  app.get<{ Params: { fleet: string; counter: string } }>(
    "/v1/fleets/:fleet/releases/:counter/offer",
    devLimit,
    async (req) => {
      const f = onchainFleet(s, req.params.fleet);
      const r = s.db
        .select()
        .from(releases)
        .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, Number(req.params.counter))))
        .get();
      if (!r || r.status === "draft")
        throw new HttpError(404, "RELEASE_NOT_FOUND", "No such release on chain.");
      return offerOf(f, r);
    },
  );
  app.get<{ Params: { fleet: string } }>("/v1/fleets/:fleet/releases", devLimit, async (req) => {
    const f = onchainFleet(s, req.params.fleet);
    return {
      releases: s.db
        .select()
        .from(releases)
        .where(and(eq(releases.fleet, f.fleet), ne(releases.status, "draft")))
        .orderBy(desc(releases.counter))
        .all()
        .map((r) => offerOf(f, r)),
    };
  });
  app.get<{ Params: { fleet: string } }>("/v1/fleets/:fleet/beacons", devLimit, async (req) => {
    const f = onchainFleet(s, req.params.fleet);
    const rows = s.db
      .select()
      .from(beacons)
      .where(eq(beacons.fleet, f.fleet))
      .orderBy(desc(beacons.beaconSeq))
      .limit(20)
      .all();
    return {
      beacons: rows.map((b) => ({
        seq: b.beaconSeq,
        data: b.data,
        sig: b64(b.sig),
        revoked: b.revokedList,
        issued: b.issued,
      })),
    };
  });

  app.get<{ Params: { sha256: string } }>("/v1/artifacts/:sha256", devLimit, async (req, reply) => {
    const sha = req.params.sha256;
    if (!/^[0-9a-f]{64}$/.test(sha)) throw new HttpError(400, "BAD_HASH", "Invalid artifact hash.");
    // private artifact access: only images that belong to a release that was proposed on chain (or to a signed-in maintainer's draft)
    const rel = s.db.select().from(releases).where(eq(releases.payloadSha256, sha)).all();
    const published = rel.some((r) => r.status !== "draft");
    let mine = false;
    if (!published && req.sessionAddress) {
      for (const r of rel) {
        const idx = currentSet(s, r.fleet, r.setVersion).members.some(
          (m) => m.address === addr0x(req.sessionAddress!),
        );
        if (idx) mine = true;
      }
    }
    if (!s.artifacts.has(sha) || (!published && !mine))
      throw new HttpError(404, "NOT_FOUND", "No such artifact.");
    const size = s.artifacts.size(sha);
    const range = parseRange(req.headers.range, size);
    reply
      .header("etag", `"${sha}"`)
      .header("cache-control", "public, max-age=31536000, immutable")
      .header("accept-ranges", "bytes")
      .header("content-type", "application/octet-stream");
    if (range === "invalid") {
      reply.header("content-range", `bytes */${size}`);
      throw new HttpError(416, "BAD_RANGE", "Range not satisfiable.");
    }
    if (range) {
      reply
        .status(206)
        .header("content-range", `bytes ${range.start}-${range.end}/${size}`)
        .header("content-length", range.end - range.start + 1);
      return reply.send(s.artifacts.read(sha, range));
    }
    reply.header("content-length", size);
    return reply.send(s.artifacts.read(sha));
  });

  app.post("/v1/receipts", devLimit, async (req, reply) => {
    const b = parse(
      z.object({
        fleet: z.string().regex(FLEET_RE),
        device: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
        data: z.string().max(4096),
        sig: b64Sig,
      }),
      req.body,
    );
    const f = onchainFleet(s, b.fleet);
    let st;
    try {
      st = parseStatement(b.data);
    } catch {
      throw new HttpError(400, "E_RECEIPT_INVALID", "Receipt is not a canonical kiln/install/v1 statement.");
    }
    if (
      st.type !== "install" ||
      st.chain !== s.cfg.KILN_CHAIN_ID ||
      st.registry !== s.cfg.registry ||
      st.fleet !== f.fleet ||
      st.name !== f.name ||
      st.device !== b.device.toLowerCase()
    )
      throw new HttpError(
        400,
        "E_RECEIPT_INVALID",
        "Receipt is for another chain, registry, fleet or device.",
      );
    const dev = s.db
      .select()
      .from(devices)
      .where(and(eq(devices.fleet, f.fleet), eq(devices.address, st.device)))
      .get();
    if (!dev || dev.status !== "enrolled") {
      reply.status(202);
      return {
        state: "not-enrolled",
        message: "This device is not enrolled; the receipt was not recorded on chain.",
      };
    }
    let pk = dev.pubkey;
    if (!pk || pk.length !== 2592) {
      const k = await s.chain.keyStatus(st.device);
      pk = Buffer.from(k.pubkey.slice(2), "hex");
      if (toHex(sha256(pk)) !== dev.deviceKeySha256)
        throw new HttpError(409, "KEY_DRIFT", "The device's on-chain key does not match its enrolled key.");
      s.db
        .update(devices)
        .set({ pubkey: pk })
        .where(and(eq(devices.fleet, f.fleet), eq(devices.address, st.device)))
        .run();
    }
    const sig = Buffer.from(b.sig, "base64");
    if (!pqVerify(pk, messagePqSignBytes(s.cfg.KILN_CHAIN_ID, b.data), sig))
      throw new HttpError(
        400,
        "E_RECEIPT_INVALID",
        "Receipt signature does not match the device's registered key.",
      );
    const existing = s.db
      .select()
      .from(receipts)
      .where(
        and(eq(receipts.fleet, f.fleet), eq(receipts.device, st.device), eq(receipts.bootSeq, st.bootSeq)),
      )
      .get();
    if (existing) {
      reply.status(202);
      return { state: existing.state, duplicate: true };
    }
    const last = s.db
      .select()
      .from(receipts)
      .where(and(eq(receipts.fleet, f.fleet), eq(receipts.device, st.device)))
      .orderBy(desc(receipts.bootSeq))
      .get();
    if (last && st.bootSeq <= last.bootSeq)
      throw new HttpError(
        409,
        "BOOT_SEQ_NOT_NEWER",
        `Receipt boot sequence ${st.bootSeq} is not newer than ${last.bootSeq}.`,
      );
    s.db
      .insert(receipts)
      .values({
        fleet: f.fleet,
        device: st.device,
        bootSeq: st.bootSeq,
        data: b.data,
        mldsaSig: sig,
        result: st.result,
        code: st.code,
        counter: st.counter,
        state: "queued",
      })
      .run();
    if (st.result === "installed")
      s.db
        .update(devices)
        .set({ lastCounter: st.counter, lastResult: "installed:OK", runningVersion: st.version })
        .where(and(eq(devices.fleet, f.fleet), eq(devices.address, st.device)))
        .run();
    const code = CODES.indexOf(st.code);
    const input = {
      device: st.device as `0x${string}`,
      setVersion: st.setVersion,
      counter: st.counter,
      version: st.version,
      imageSha256: ("0x" + st.imageSha256) as `0x${string}`,
      result: ["installed", "refused", "rolled-back", "running-revoked"].indexOf(st.result),
      code,
      bootSeq: st.bootSeq,
    };
    const { job } = s.relay.enqueue({
      kind: "receipt",
      fleet: f.fleet,
      calldata: call("recordInstall", [fleetHex(f.fleet), input, hexSig(sig)]),
      idem: `receipt:${f.fleet}:${st.device}:${st.bootSeq}`,
      meta: { fleet: f.fleet, device: st.device, bootSeq: st.bootSeq },
    });
    s.db
      .update(receipts)
      .set({ state: "pending" })
      .where(
        and(eq(receipts.fleet, f.fleet), eq(receipts.device, st.device), eq(receipts.bootSeq, st.bootSeq)),
      )
      .run();
    reply.status(202);
    return { state: "queued", job: job.id };
  });

  app.post("/v1/provision/challenge", devLimit, async (req) => {
    parse(z.object({ fleet: z.string().regex(FLEET_RE), device: z.string().max(80) }), req.body);
    return { entropyHex: randomBytes(32).toString("hex") };
  });

  // ---- enrolment: the device signs the enrolment statement, one maintainer approves, then it is relayed
  app.post<{ Params: { fleet: string; device: string } }>(
    "/api/v1/fleets/:fleet/devices/:device/enroll",
    write,
    async (req, reply) => {
      const f = onchainFleet(s, req.params.fleet);
      const device = addr0x(req.params.device);
      const b = parse(
        z.object({
          deviceKeySha256: z.string().regex(/^[0-9a-f]{64}$/),
          kemKeySha256: z.string().regex(/^[0-9a-f]{64}$/),
          enrollSeq: z.number().int().positive(),
          deviceSig: b64Sig.optional(),
          signer: z.string().max(80).optional(),
          mldsaSig: b64Sig.optional(),
        }),
        req.body,
      );
      const data = renderStatement({
        type: "device-enroll",
        chain: s.cfg.KILN_CHAIN_ID,
        registry: s.cfg.registry,
        fleet: f.fleet,
        name: f.name,
        setVersion: f.setVersion,
        device,
        deviceKey: b.deviceKeySha256,
        kemKey: b.kemKeySha256,
        enrollSeq: b.enrollSeq,
      });
      s.db
        .insert(devices)
        .values({
          fleet: f.fleet,
          address: device,
          deviceKeySha256: b.deviceKeySha256,
          kemKeySha256: b.kemKeySha256,
          enrollSeq: b.enrollSeq,
          status: "enrolling",
          cardJson: JSON.stringify({ data }),
        })
        .onConflictDoUpdate({
          target: [devices.fleet, devices.address],
          set: {
            deviceKeySha256: b.deviceKeySha256,
            kemKeySha256: b.kemKeySha256,
            status: "enrolling",
            cardJson: JSON.stringify({ data }),
          },
        })
        .run();
      if (b.deviceSig) {
        const k = await s.chain.keyStatus(device);
        const pk = Buffer.from(k.pubkey.slice(2), "hex");
        if (!k.registered || !k.proven || k.algId !== 1 || toHex(sha256(pk)) !== b.deviceKeySha256)
          throw new HttpError(
            409,
            "DEVICE_KEY",
            "The device's key is not registered on QoreChain with proof of possession, or does not match.",
          );
        if (!pqVerify(pk, messagePqSignBytes(s.cfg.KILN_CHAIN_ID, data), Buffer.from(b.deviceSig, "base64")))
          throw new HttpError(
            400,
            "BAD_SIGNATURE",
            "The device's signature does not cover the enrolment statement.",
          );
        s.db
          .insert(actionSignatures)
          .values({
            fleet: f.fleet,
            kind: "enroll",
            subject: device,
            setVersion: f.setVersion,
            memberIdx: ENROLL_DEVICE_IDX,
            address: device,
            mldsaSig: Buffer.from(b.deviceSig, "base64"),
            data,
            createdAt: s.now(),
          })
          .onConflictDoNothing()
          .run();
        s.db
          .update(devices)
          .set({ pubkey: pk })
          .where(and(eq(devices.fleet, f.fleet), eq(devices.address, device)))
          .run();
      }
      let collected = 0;
      if (b.signer && b.mldsaSig)
        collected = collect(s, {
          fleet: f.fleet,
          kind: "enroll",
          subject: device,
          setVersion: f.setVersion,
          data,
          signer: b.signer,
          sigB64: b.mldsaSig,
        }).sigs.filter((x) => x.idx !== ENROLL_DEVICE_IDX).length;
      const all = s.db
        .select()
        .from(actionSignatures)
        .where(
          and(
            eq(actionSignatures.fleet, f.fleet),
            eq(actionSignatures.kind, "enroll"),
            eq(actionSignatures.subject, device),
            eq(actionSignatures.setVersion, f.setVersion),
          ),
        )
        .all()
        .filter((x) => x.data === data);
      const dsig = all.find((x) => x.memberIdx === ENROLL_DEVICE_IDX),
        msig = all.find((x) => x.memberIdx !== ENROLL_DEVICE_IDX);
      if (!dsig || !msig) {
        reply.status(202);
        return { data, waitingFor: [!dsig ? "device" : null, !msig ? "maintainer" : null].filter(Boolean) };
      }
      const { job } = s.relay.enqueue({
        kind: "enroll",
        fleet: f.fleet,
        calldata: call("enrollDevice", [
          fleetHex(f.fleet),
          device,
          ("0x" + b.deviceKeySha256) as `0x${string}`,
          ("0x" + b.kemKeySha256) as `0x${string}`,
          b.enrollSeq,
          hexSig(dsig.mldsaSig),
          msig.memberIdx,
          hexSig(msig.mldsaSig),
        ]),
        idem: `enroll:${f.fleet}:${device}:${b.enrollSeq}`,
        meta: { fleet: f.fleet, device },
      });
      void collected;
      reply.status(202);
      return { data, job: job.id, state: job.state };
    },
  );

  app.post<{ Params: { fleet: string; device: string } }>(
    "/api/v1/fleets/:fleet/devices/:device/remove",
    write,
    async (req, reply) => {
      const f = onchainFleet(s, req.params.fleet);
      const device = addr0x(req.params.device);
      const b = parse(z.object({ signer: z.string().max(80), mldsaSig: b64Sig }), req.body);
      const d = s.db
        .select()
        .from(devices)
        .where(and(eq(devices.fleet, f.fleet), eq(devices.address, device)))
        .get();
      if (!d || d.status !== "enrolled")
        throw new HttpError(404, "DEVICE_NOT_ENROLLED", "This device is not enrolled.");
      const data = renderStatement({
        type: "device-remove",
        chain: s.cfg.KILN_CHAIN_ID,
        registry: s.cfg.registry,
        fleet: f.fleet,
        name: f.name,
        setVersion: f.setVersion,
        device,
        newEpoch: f.epoch + 1,
      });
      const c = collect(s, {
        fleet: f.fleet,
        kind: "remove",
        subject: `${device}:${f.epoch + 1}`,
        setVersion: f.setVersion,
        data,
        signer: b.signer,
        sigB64: b.mldsaSig,
      });
      if (c.count < f.threshold) {
        reply.status(202);
        return { collected: c.count, need: f.threshold };
      }
      const { job } = s.relay.enqueue({
        kind: "remove",
        fleet: f.fleet,
        calldata: call("removeDevice", [
          fleetHex(f.fleet),
          device,
          f.epoch + 1,
          c.sigs.map((x) => x.idx),
          c.sigs.map((x) => hexSig(x.sig)),
        ]),
        idem: `remove:${f.fleet}:${device}:${f.epoch + 1}`,
        meta: { fleet: f.fleet, device },
      });
      reply.status(202);
      return { collected: c.count, need: f.threshold, job: job.id, state: job.state };
    },
  );
  void fleetOr404;
  void fleets;
  void setMembers;
  void sets;
  void jsonSafe;
  void ArtifactError;
}
