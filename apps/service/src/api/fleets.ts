// Fleet creation, maintainer-set changes, pause/resume.
import { randomBytes } from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import { sha256 } from "@noble/hashes/sha2.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { renderStatement, toHex } from "@kiln/core";
import { txLinks } from "@kiln/chain";
import type { Services } from "../app.js";
import { actionSignatures, fleets, setMembers, setSignatures, sets } from "../db/schema.js";
import { beaconKeyHash, beaconKey } from "../keys/derive.js";
import { b64Sig, HttpError, addr0x, parse, FLEET_RE, jsonSafe } from "./util.js";
import { call, collect, fleetHex, hexSig, verifySig } from "./actions.js";
import { currentSet, fleetOr404, latestSet, onchainFleet, requireMaintainer } from "./helpers.js";

type KeyState = "ok" | "no-key" | "no-proof" | "wrong-algorithm";
async function keyState(s: Services, a0x: string): Promise<{ state: KeyState; pubkey: Buffer }> {
  const k = await s.chain.keyStatus(a0x);
  if (!k.registered) return { state: "no-key", pubkey: Buffer.alloc(0) };
  if (k.algId !== 1) return { state: "wrong-algorithm", pubkey: Buffer.alloc(0) };
  if (!k.proven) return { state: "no-proof", pubkey: Buffer.alloc(0) };
  return { state: "ok", pubkey: Buffer.from(k.pubkey.slice(2), "hex") };
}

const NAME = z
  .string()
  .regex(/^[A-Za-z0-9 ._-]{1,48}$/, "Letters, numbers, spaces, dots, dashes; up to 48.")
  .refine((v) => v === v.trim(), "No leading or trailing spaces");
const Members = z.array(z.string().max(80)).min(2).max(7);

/** Normalises, sorts ascending (unsigned 160-bit) and de-duplicates member addresses. */
function normaliseMembers(list: string[]): string[] {
  const set = new Set(list.map(addr0x));
  if (set.size !== list.length)
    throw new HttpError(400, "DUPLICATE_MEMBER", "Each maintainer can appear once.");
  return [...set].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
}

async function buildSetDraft(
  s: Services,
  p: {
    fleet: string;
    name: string;
    version: number;
    threshold: number;
    members: string[];
    beaconHash: string;
    previous: string;
  },
) {
  const states = await Promise.all(p.members.map((m) => keyState(s, m)));
  const report = p.members.map((address, i) => ({ address, status: states[i]!.state }));
  if (states.some((x) => x.state !== "ok"))
    throw new HttpError(
      422,
      "MEMBER_KEYS",
      "Some maintainers do not have a usable post-quantum key on QoreChain.",
      { members: report },
    );
  const data = renderStatement({
    type: "fleet-set",
    chain: s.cfg.KILN_CHAIN_ID,
    registry: s.cfg.registry,
    fleet: p.fleet,
    name: p.name,
    setVersion: p.version,
    threshold: p.threshold,
    members: p.members.map((address, i) => ({ address, keySha256: toHex(sha256(states[i]!.pubkey)) })),
    beacon: p.beaconHash,
    previous: p.previous,
  });
  return { data, states, report };
}

export function registerFleetWrites(app: FastifyInstance, s: Services): void {
  const write = { config: { rateLimit: { max: s.cfg.KILN_WRITE_RATE_PER_MIN, timeWindow: "1 minute" } } };

  // ---- F1: draft a fleet
  app.post("/api/v1/fleets/draft", write, async (req) => {
    if (!req.sessionAddress)
      throw new HttpError(401, "SESSION_EXPIRED", "Your session ended. Sign in again with QoreX.");
    const b = parse(
      z.object({ name: NAME, members: Members, threshold: z.number().int().min(2).max(7) }),
      req.body,
    );
    const members = normaliseMembers(b.members);
    if (b.threshold > members.length)
      throw new HttpError(400, "BAD_THRESHOLD", "The quorum can't be larger than the number of maintainers.");
    let fleet = "";
    do {
      fleet = randomBytes(8).toString("hex");
    } while (s.db.select().from(fleets).where(eq(fleets.fleet, fleet)).get());
    const bh = beaconKeyHash(s.cfg.KILN_BEACON_SEED_HEX, fleet);
    const { data, states } = await buildSetDraft(s, {
      fleet,
      name: b.name,
      version: 1,
      threshold: b.threshold,
      members,
      beaconHash: bh,
      previous: "0".repeat(64),
    });
    s.db
      .insert(fleets)
      .values({
        fleet,
        name: b.name,
        setVersion: 1,
        threshold: b.threshold,
        createdAt: s.now(),
        state: "draft",
        createdBy: addr0x(req.sessionAddress),
      })
      .run();
    s.db
      .insert(sets)
      .values({
        fleet,
        version: 1,
        threshold: b.threshold,
        data,
        dataSha256: toHex(sha256(Buffer.from(data))),
        beaconKeySha256: bh,
        beaconPubkey: Buffer.from(beaconKey(s.cfg.KILN_BEACON_SEED_HEX, fleet).publicKey),
        onchain: 0,
      })
      .run();
    members.forEach((address, i) =>
      s.db
        .insert(setMembers)
        .values({
          fleet,
          version: 1,
          idx: i,
          address,
          keySha256: toHex(sha256(states[i]!.pubkey)),
          pubkey: states[i]!.pubkey,
        })
        .run(),
    );
    return {
      fleet,
      version: 1,
      data,
      shareUrl: `${s.cfg.KILN_PUBLIC_URL.replace(/\/$/, "")}/fleets/new?fleet=${fleet}`,
      members: members.map((address) => ({ address, status: "ok" })),
    };
  });

  // ---- pending statement + who has signed (public: this is what the share link shows)
  app.get<{ Params: { fleet: string }; Querystring: { version?: string } }>(
    "/api/v1/fleets/:fleet/draft",
    async (req) => {
      const f = fleetOr404(s, req.params.fleet);
      const pending = s.db
        .select()
        .from(sets)
        .where(and(eq(sets.fleet, f.fleet), eq(sets.onchain, 0)))
        .orderBy(desc(sets.version))
        .get();
      if (!pending) throw new HttpError(404, "NO_PENDING_SET", "There is nothing waiting for signatures.");
      const version = pending.version;
      const members = s.db
        .select()
        .from(setMembers)
        .where(and(eq(setMembers.fleet, f.fleet), eq(setMembers.version, version)))
        .all()
        .sort((a, b) => a.idx - b.idx);
      const sigs = s.db
        .select()
        .from(setSignatures)
        .where(and(eq(setSignatures.fleet, f.fleet), eq(setSignatures.version, version)))
        .all();
      const cur = version > 1 ? currentSet(s, f.fleet, f.setVersion) : null;
      return jsonSafe({
        fleet: f.fleet,
        name: f.name,
        version,
        state: f.state,
        threshold: pending.threshold,
        data: pending.data,
        kind: version === 1 ? "genesis" : "update",
        need:
          version === 1 ? { genesis: members.length } : { old: cur!.set!.threshold, new: pending.threshold },
        members: members.map((m) => ({
          idx: m.idx,
          address: m.address,
          signed: sigs.filter((x) => x.signer === m.address).map((x) => x.role),
        })),
        oldMembers:
          cur?.members.map((m) => ({
            idx: m.idx,
            address: m.address,
            signed: sigs.filter((x) => x.signer === m.address && x.role === "old").length > 0,
          })) ?? null,
      });
    },
  );

  // ---- a maintainer's signature on the pending set statement
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/set-signatures", write, async (req) => {
    const f = fleetOr404(s, req.params.fleet);
    const b = parse(
      z.object({
        version: z.number().int().positive(),
        signer: z.string().max(80),
        mldsaSig: b64Sig,
        classical: z.unknown().optional(),
      }),
      req.body,
    );
    const set = s.db
      .select()
      .from(sets)
      .where(and(eq(sets.fleet, f.fleet), eq(sets.version, b.version)))
      .get();
    if (!set || set.onchain)
      throw new HttpError(409, "NOT_PENDING", "That maintainer set is not waiting for signatures.");
    const signer = addr0x(b.signer);
    const roles: ("genesis" | "old" | "new")[] = [];
    const newMembers = currentSet(s, f.fleet, b.version).members;
    const newIdx = newMembers.find((m) => m.address === signer);
    if (b.version === 1) {
      if (newIdx) roles.push("genesis");
    } else {
      if (newIdx) roles.push("new");
      const cur = currentSet(s, f.fleet, f.setVersion).members.find((m) => m.address === signer);
      if (cur) roles.push("old");
    }
    if (!roles.length)
      throw new HttpError(
        403,
        "NOT_A_MAINTAINER",
        "This signature is from an account that is not in the maintainer set.",
      );
    for (const role of roles) {
      const m =
        role === "old"
          ? currentSet(s, f.fleet, f.setVersion).members.find((x) => x.address === signer)!
          : newIdx!;
      if (!verifySig(s.cfg.KILN_CHAIN_ID, set.data, b.mldsaSig, m.pubkey))
        throw new HttpError(
          400,
          "BAD_SIGNATURE",
          "Signature invalid — ask them to sign again. It must cover the exact statement text.",
        );
      s.db
        .insert(setSignatures)
        .values({
          fleet: f.fleet,
          version: b.version,
          signer,
          role,
          mldsaSig: Buffer.from(b.mldsaSig, "base64"),
          classicalJson: b.classical ? JSON.stringify(b.classical) : null,
          verifiedAt: s.now(),
        })
        .onConflictDoNothing()
        .run();
    }
    return { ok: true, roles, ...progress(s, f.fleet, b.version, set.threshold, f.setVersion) };
  });

  // ---- create the fleet on QoreChain (all n genesis signatures)
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/create", write, async (req, reply) => {
    const f = fleetOr404(s, req.params.fleet);
    if (!req.sessionAddress)
      throw new HttpError(401, "SESSION_EXPIRED", "Your session ended. Sign in again with QoreX.");
    if (f.createdBy && f.createdBy !== addr0x(req.sessionAddress))
      throw new HttpError(403, "NOT_THE_OPERATOR", "Only the operator who drafted the fleet can create it.");
    if (f.state === "onchain")
      throw new HttpError(409, "ALREADY_CREATED", "This fleet already exists on QoreChain.");
    const { set, members } = currentSet(s, f.fleet, 1);
    if (!set) throw new HttpError(404, "NO_DRAFT", "No draft for this fleet.");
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
    const ordered = members.map((m) => sigs.find((x) => x.signer === m.address));
    if (ordered.some((x) => !x))
      throw new HttpError(
        409,
        "WAITING_FOR_SIGNATURES",
        `Every maintainer must sign the first set (${sigs.length} of ${members.length} so far).`,
      );
    const data = call("createFleet", [
      fleetHex(f.fleet),
      f.name,
      set.threshold,
      members.map((m) => m.address),
      members.map((m) => ("0x" + m.keySha256) as `0x${string}`),
      ("0x" + set.beaconKeySha256) as `0x${string}`,
      ordered.map((x) => hexSig(x!.mldsaSig)),
    ]);
    const { job } = s.relay.enqueue({
      kind: "create",
      fleet: f.fleet,
      calldata: data,
      idem: `create:${f.fleet}`,
      meta: { fleet: f.fleet },
    });
    reply.status(202);
    return { job: job.id, state: job.state };
  });

  // ---- statements to sign (exact text), for pause / resume / revoke / enrol / remove
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/statements", async (req) => {
    const f = onchainFleet(s, req.params.fleet);
    const b = parse(
      z.discriminatedUnion("kind", [
        z.object({ kind: z.literal("pause") }),
        z.object({ kind: z.literal("resume") }),
        z.object({
          kind: z.literal("revoke"),
          counter: z.number().int().positive(),
          reason: z.string().regex(/^[A-Za-z0-9 .,:;()_-]{1,120}$/),
        }),
        z.object({ kind: z.literal("remove"), device: z.string().max(80) }),
      ]),
      req.body,
    );
    const base = {
      chain: s.cfg.KILN_CHAIN_ID,
      registry: s.cfg.registry,
      fleet: f.fleet,
      name: f.name,
      setVersion: f.setVersion,
    };
    if (b.kind === "pause")
      return { data: renderStatement({ type: "pause", ...base, state: "paused", pauseSeq: f.pauseSeq + 1 }) };
    if (b.kind === "resume")
      return { data: renderStatement({ type: "pause", ...base, state: "active", pauseSeq: f.pauseSeq + 1 }) };
    if (b.kind === "revoke")
      return { data: renderStatement({ type: "revoke", ...base, counter: b.counter, reason: b.reason }) };
    return {
      data: renderStatement({
        type: "device-remove",
        ...base,
        device: addr0x(b.device),
        newEpoch: f.epoch + 1,
      }),
    };
  });

  // ---- pause (any one maintainer) and resume (quorum)
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/pause", write, async (req, reply) => {
    const f = onchainFleet(s, req.params.fleet);
    const b = parse(z.object({ signer: z.string().max(80), mldsaSig: b64Sig }), req.body);
    if (f.paused) throw new HttpError(409, "ALREADY_PAUSED", "The fleet is already paused.");
    const data = renderStatement({
      type: "pause",
      chain: s.cfg.KILN_CHAIN_ID,
      registry: s.cfg.registry,
      fleet: f.fleet,
      name: f.name,
      setVersion: f.setVersion,
      state: "paused",
      pauseSeq: f.pauseSeq + 1,
    });
    const c = collect(s, {
      fleet: f.fleet,
      kind: "pause",
      subject: String(f.pauseSeq + 1),
      setVersion: f.setVersion,
      data,
      signer: b.signer,
      sigB64: b.mldsaSig,
    });
    const mine = c.sigs.find((x) => x.idx === c.idx)!;
    const { job } = s.relay.enqueue({
      kind: "pause",
      fleet: f.fleet,
      calldata: call("pauseFleet", [fleetHex(f.fleet), f.pauseSeq + 1, c.idx, hexSig(mine.sig)]),
      idem: `pause:${f.fleet}:${f.pauseSeq + 1}`,
      meta: { fleet: f.fleet },
    });
    reply.status(202);
    return { job: job.id, state: job.state };
  });
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/resume", write, async (req, reply) => {
    const f = onchainFleet(s, req.params.fleet);
    const b = parse(z.object({ signer: z.string().max(80), mldsaSig: b64Sig }), req.body);
    if (!f.paused) throw new HttpError(409, "NOT_PAUSED", "The fleet is not paused.");
    const data = renderStatement({
      type: "pause",
      chain: s.cfg.KILN_CHAIN_ID,
      registry: s.cfg.registry,
      fleet: f.fleet,
      name: f.name,
      setVersion: f.setVersion,
      state: "active",
      pauseSeq: f.pauseSeq + 1,
    });
    const c = collect(s, {
      fleet: f.fleet,
      kind: "resume",
      subject: String(f.pauseSeq + 1),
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
      kind: "resume",
      fleet: f.fleet,
      calldata: call("resumeFleet", [
        fleetHex(f.fleet),
        f.pauseSeq + 1,
        c.sigs.map((x) => x.idx),
        c.sigs.map((x) => hexSig(x.sig)),
      ]),
      idem: `resume:${f.fleet}:${f.pauseSeq + 1}`,
      meta: { fleet: f.fleet },
    });
    reply.status(202);
    return { collected: c.count, need: f.threshold, job: job.id, state: job.state };
  });

  // ---- maintainer set changes (F9/F10): draft, collect old + new quorum, relay
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/set-drafts", write, async (req) => {
    const ctx = requireMaintainer(s, req, req.params.fleet);
    const b = parse(
      z.object({
        members: Members,
        threshold: z.number().int().min(2).max(7),
        rotateBeaconKey: z.boolean().default(false),
      }),
      req.body,
    );
    const members = normaliseMembers(b.members);
    if (b.threshold > members.length)
      throw new HttpError(400, "BAD_THRESHOLD", "The quorum can't be larger than the number of maintainers.");
    const f = ctx.fleet;
    const cur = currentSet(s, f.fleet, f.setVersion).set!;
    let beaconHash = cur.beaconKeySha256;
    let beaconPk: Buffer | null = cur.beaconPubkey ?? null;
    if (b.rotateBeaconKey) {
      for (let g = 1; g < 8; g++) {
        const h = beaconKeyHash(s.cfg.KILN_BEACON_SEED_HEX, f.fleet, g);
        if (h !== cur.beaconKeySha256) {
          beaconHash = h;
          beaconPk = Buffer.from(beaconKey(s.cfg.KILN_BEACON_SEED_HEX, f.fleet, g).publicKey);
          break;
        }
      }
    }
    const version = f.setVersion + 1;
    const { data, states } = await buildSetDraft(s, {
      fleet: f.fleet,
      name: f.name,
      version,
      threshold: b.threshold,
      members,
      beaconHash,
      previous: cur.dataSha256,
    });
    s.db
      .delete(setSignatures)
      .where(and(eq(setSignatures.fleet, f.fleet), eq(setSignatures.version, version)))
      .run();
    s.db
      .delete(setMembers)
      .where(and(eq(setMembers.fleet, f.fleet), eq(setMembers.version, version)))
      .run();
    s.db
      .delete(sets)
      .where(and(eq(sets.fleet, f.fleet), eq(sets.version, version)))
      .run();
    s.db
      .insert(sets)
      .values({
        fleet: f.fleet,
        version,
        threshold: b.threshold,
        data,
        dataSha256: toHex(sha256(Buffer.from(data))),
        beaconKeySha256: beaconHash,
        beaconPubkey: beaconPk,
        onchain: 0,
      })
      .run();
    members.forEach((address, i) =>
      s.db
        .insert(setMembers)
        .values({
          fleet: f.fleet,
          version,
          idx: i,
          address,
          keySha256: toHex(sha256(states[i]!.pubkey)),
          pubkey: states[i]!.pubkey,
        })
        .run(),
    );
    return {
      fleet: f.fleet,
      version,
      data,
      need: { old: cur.threshold, new: b.threshold },
      shareUrl: `${s.cfg.KILN_PUBLIC_URL.replace(/\/$/, "")}/f/${f.fleet}/maintainers/change`,
    };
  });

  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/set-updates", write, async (req, reply) => {
    const ctx = requireMaintainer(s, req, req.params.fleet);
    const f = ctx.fleet;
    const version = f.setVersion + 1;
    const next = currentSet(s, f.fleet, version);
    if (!next.set || next.set.onchain)
      throw new HttpError(409, "NO_PENDING_SET", "Draft a set change first.");
    const cur = currentSet(s, f.fleet, f.setVersion);
    const sigs = s.db
      .select()
      .from(setSignatures)
      .where(and(eq(setSignatures.fleet, f.fleet), eq(setSignatures.version, version)))
      .all();
    const old = sigs
      .filter((x) => x.role === "old")
      .map((x) => ({ idx: cur.members.find((m) => m.address === x.signer)!.idx, sig: x.mldsaSig }))
      .sort((a, b) => a.idx - b.idx);
    const nw = sigs
      .filter((x) => x.role === "new")
      .map((x) => ({ idx: next.members.find((m) => m.address === x.signer)!.idx, sig: x.mldsaSig }))
      .sort((a, b) => a.idx - b.idx);
    if (old.length < cur.set!.threshold || nw.length < next.set.threshold)
      throw new HttpError(
        409,
        "WAITING_FOR_SIGNATURES",
        `Needs ${cur.set!.threshold} signatures from the current set (have ${old.length}) and ${next.set.threshold} from the new set (have ${nw.length}).`,
      );
    const data = call("updateSet", [
      fleetHex(f.fleet),
      next.set.threshold,
      next.members.map((m) => m.address),
      next.members.map((m) => ("0x" + m.keySha256) as `0x${string}`),
      ("0x" + next.set.beaconKeySha256) as `0x${string}`,
      old.map((x) => x.idx),
      old.map((x) => hexSig(x.sig)),
      nw.map((x) => x.idx),
      nw.map((x) => hexSig(x.sig)),
    ]);
    const { job } = s.relay.enqueue({
      kind: "set-update",
      fleet: f.fleet,
      calldata: data,
      idem: `set:${f.fleet}:${version}`,
      meta: { fleet: f.fleet, version },
    });
    reply.status(202);
    return { job: job.id, state: job.state };
  });

  app.get<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/genesis-link", async (req) => ({
    links: { fleet: txLinks(fleetOr404(s, req.params.fleet).createdTx ?? "") },
  }));
  void FLEET_RE;
  void latestSet;
  void actionSignatures;
}

function progress(s: Services, fleet: string, version: number, threshold: number, curVersion: number) {
  const sigs = s.db
    .select()
    .from(setSignatures)
    .where(and(eq(setSignatures.fleet, fleet), eq(setSignatures.version, version)))
    .all();
  if (version === 1) {
    const n = currentSet(s, fleet, 1).members.length;
    const got = sigs.filter((x) => x.role === "genesis").length;
    return { progress: { genesis: got, need: n }, complete: got === n };
  }
  const old = sigs.filter((x) => x.role === "old").length,
    nw = sigs.filter((x) => x.role === "new").length;
  const needOld = currentSet(s, fleet, curVersion).set!.threshold;
  return {
    progress: { old, needOld, new: nw, needNew: threshold },
    complete: old >= needOld && nw >= threshold,
  };
}
