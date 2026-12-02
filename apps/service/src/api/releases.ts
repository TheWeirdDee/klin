// Releases: artifact upload, draft, approvals (propose / approve), revocation.
import { and, desc, eq } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { parseEspImage, renderStatement } from "@kiln/core";
import type { Services } from "../app.js";
import { approvals, artifacts, releases, relayJobs, setMembers } from "../db/schema.js";
import { ArtifactError } from "../artifacts/store.js";
import { b64Sig, HttpError, parse } from "./util.js";
import { call, collect, fleetHex, hexSig, verifySig } from "./actions.js";
import { currentSet, memberIndex, onchainFleet, requireMaintainer } from "./helpers.js";
import { readFileSync } from "node:fs";

const hex0x = (h: string) => ("0x" + h) as `0x${string}`;

export function registerReleases(app: FastifyInstance, s: Services): void {
  const write = { config: { rateLimit: { max: s.cfg.KILN_WRITE_RATE_PER_MIN, timeWindow: "1 minute" } } };

  // ---- upload an app image (maintainer session)
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/artifacts", write, async (req) => {
    const { fleet } = requireMaintainer(s, req, req.params.fleet);
    const file = await req.file();
    if (!file) throw new HttpError(400, "NO_FILE", "Attach the app .bin as multipart form data.");
    try {
      const r = await s.artifacts.put(file.file, "plain");
      if (file.file.truncated) throw new ArtifactError("TOO_LARGE", "Image is larger than 4 MiB.");
      const info = r.info!;
      if (info.target !== "esp32c3")
        throw new HttpError(
          422,
          "WRONG_TARGET",
          `This image is for ${info.target}; this fleet runs esp32c3.`,
        );
      s.db
        .insert(artifacts)
        .values({
          sha256: r.sha256,
          size: r.size,
          kind: "plain",
          project: info.projectName,
          version: info.version,
          idfVer: info.idfVersion,
          chipId: info.chipId,
          uploadedBy: req.sessionAddress!,
          createdAt: s.now(),
        })
        .onConflictDoNothing()
        .run();
      return {
        sha256: r.sha256,
        size: r.size,
        project: info.projectName,
        version: info.version,
        idfVersion: info.idfVersion,
        target: info.target,
        fleet: fleet.fleet,
      };
    } catch (e) {
      if (e instanceof ArtifactError)
        throw new HttpError(e.code === "TOO_LARGE" ? 413 : 422, e.code, e.message);
      throw e;
    }
  });

  // ---- draft a release statement for an uploaded artifact
  app.post<{ Params: { fleet: string } }>("/api/v1/fleets/:fleet/releases/draft", write, async (req) => {
    const { fleet: f } = requireMaintainer(s, req, req.params.fleet);
    const b = parse(
      z.object({
        artifactSha256: z.string().regex(/^[0-9a-f]{64}$/),
        counter: z.number().int().positive(),
        sealed: z.boolean().default(false),
      }),
      req.body,
    );
    const art = s.db.select().from(artifacts).where(eq(artifacts.sha256, b.artifactSha256)).get();
    if (!art || !s.artifacts.has(b.artifactSha256))
      throw new HttpError(404, "ARTIFACT_NOT_FOUND", "Upload the image first.");
    if (b.counter <= f.latestReadyCounter)
      throw new HttpError(422, "COUNTER_NOT_NEWER", `Counter must be higher than ${f.latestReadyCounter}.`);
    const existing = s.db
      .select()
      .from(releases)
      .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, b.counter)))
      .get();
    if (
      existing &&
      existing.status !== "draft" &&
      !(existing.status === "proposed" && existing.setVersion !== f.setVersion)
    )
      throw new HttpError(
        409,
        "COUNTER_USED",
        `Counter ${b.counter} is already used by ${existing.version}.`,
      );
    if (b.sealed)
      throw new HttpError(
        409,
        "SEAL_UNAVAILABLE",
        "Sealed releases need enrolled devices with registered encryption keys.",
      );
    const info = parseEspImage(new Uint8Array(readFileSync(s.artifacts.pathOf(b.artifactSha256))));
    let data: string;
    try {
      data = renderStatement({
        type: "release",
        chain: s.cfg.KILN_CHAIN_ID,
        registry: s.cfg.registry,
        fleet: f.fleet,
        name: f.name,
        setVersion: f.setVersion,
        project: info.projectName,
        version: info.version,
        counter: b.counter,
        target: "esp32c3",
        imageSha256: info.sha256,
        imageSize: info.size,
        payload: "plain",
        payloadSha256: info.sha256,
        epoch: 0,
      });
    } catch (e) {
      throw new HttpError(
        422,
        "BAD_RELEASE_FIELDS",
        `The image's project name or version can't be used in a release statement: ${(e as Error).message}`,
      );
    }
    s.db
      .insert(releases)
      .values({
        fleet: f.fleet,
        counter: b.counter,
        setVersion: f.setVersion,
        project: info.projectName,
        version: info.version,
        imageSha256: info.sha256,
        imageSize: info.size,
        payload: "plain",
        payloadSha256: info.sha256,
        epoch: 0,
        status: "draft",
        data,
      })
      .onConflictDoUpdate({
        target: [releases.fleet, releases.counter],
        set: {
          setVersion: f.setVersion,
          project: info.projectName,
          version: info.version,
          imageSha256: info.sha256,
          imageSize: info.size,
          payload: "plain",
          payloadSha256: info.sha256,
          epoch: 0,
          status: "draft",
          data,
        },
      })
      .run();
    return {
      fleet: f.fleet,
      counter: b.counter,
      data,
      setVersion: f.setVersion,
      version: info.version,
      project: info.projectName,
    };
  });

  // ---- an approval: the first one proposes the release on chain, later ones approve it
  app.post<{ Params: { fleet: string; counter: string } }>(
    "/api/v1/fleets/:fleet/releases/:counter/approvals",
    write,
    async (req, reply) => {
      const f = onchainFleet(s, req.params.fleet);
      const counter = Number(req.params.counter);
      const b = parse(
        z.object({ signer: z.string().max(80), mldsaSig: b64Sig, classical: z.unknown().optional() }),
        req.body,
      );
      const rel = s.db
        .select()
        .from(releases)
        .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, counter)))
        .get();
      if (!rel) throw new HttpError(404, "RELEASE_NOT_FOUND", "No such release.");
      if (rel.status === "revoked") throw new HttpError(409, "REVOKED", "This release was revoked.");
      if (f.paused)
        throw new HttpError(
          409,
          "PAUSED",
          "The fleet is paused. Devices stop installing until your maintainers resume it.",
        );
      if (rel.setVersion !== f.setVersion)
        throw new HttpError(
          409,
          "STALE_SET",
          `The maintainer set changed. Re-approve under set v${f.setVersion}.`,
        );
      if (counter <= f.latestReadyCounter && rel.status !== "ready")
        throw new HttpError(
          409,
          "SUPERSEDED",
          `A newer release (counter ${f.latestReadyCounter}) is already ready.`,
        );
      const { members } = currentSet(s, f.fleet, f.setVersion);
      const idx = memberIndex(members, b.signer);
      if (idx < 0)
        throw new HttpError(
          403,
          "NOT_A_MAINTAINER",
          "This signature is from an account that is not a maintainer of the fleet.",
        );
      const m = members[idx]!;
      if (!verifySig(s.cfg.KILN_CHAIN_ID, rel.data, b.mldsaSig, m.pubkey))
        throw new HttpError(
          400,
          "BAD_SIGNATURE",
          "Signature invalid — ask them to sign again. It must cover the exact statement text.",
        );
      // key drift is checked at this authorization boundary too (the contract checks it again at execution)
      const live = await s.chain.keyStatus(m.address).catch(() => null);
      if (live) {
        const { sha256 } = await import("@noble/hashes/sha2.js");
        const { toHex } = await import("@kiln/core");
        if (!live.registered)
          throw new HttpError(
            409,
            "KEY_NOT_REGISTERED",
            "Your QoreX account has no post-quantum key on QoreChain.",
          );
        if (toHex(sha256(Buffer.from(live.pubkey.slice(2), "hex"))) !== m.keySha256)
          throw new HttpError(
            409,
            "KEY_DRIFT",
            "Key changed on QoreChain — not approved by your quorum yet. Their approvals are refused until you update the maintainer set.",
          );
      }
      const existing = s.db
        .select()
        .from(approvals)
        .where(
          and(
            eq(approvals.fleet, f.fleet),
            eq(approvals.counter, counter),
            eq(approvals.memberIdx, idx),
            eq(approvals.setVersion, f.setVersion),
          ),
        )
        .get();
      if (existing && existing.state === "onchain")
        throw new HttpError(409, "ALREADY_APPROVED", `Already approved by ${m.address}.`);
      const sigBuf = Buffer.from(b.mldsaSig, "base64");
      if (rel.status === "ready") {
        // after Ready: stored for the record, not relayed
        s.db
          .insert(approvals)
          .values({
            fleet: f.fleet,
            counter,
            memberIdx: idx,
            setVersion: f.setVersion,
            address: m.address,
            mldsaSig: sigBuf,
            classicalJson: b.classical ? JSON.stringify(b.classical) : null,
            state: "pending",
            createdAt: s.now(),
            error: "recorded after Ready; not relayed",
          })
          .onConflictDoNothing()
          .run();
        reply.status(202);
        return {
          state: "recorded",
          message: "This release is already ready. Your approval was stored for the record.",
        };
      }
      // idempotent re-submission: the same member's approval already has a job in flight or done
      if (
        existing &&
        (existing.state === "relayed" || existing.state === "pending") &&
        existing.mldsaSig.equals(sigBuf)
      ) {
        const prior = [
          `approve:${f.fleet}:${counter}:${f.setVersion}:${idx}`,
          `propose:${f.fleet}:${counter}:${f.setVersion}`,
        ]
          .map((k) => s.db.select().from(relayJobs).where(eq(relayJobs.idem, k)).get())
          .find(
            (j) =>
              j &&
              j.state !== "failed" &&
              j.state !== "reverted" &&
              (!j.meta || JSON.parse(j.meta).memberIdx === idx),
          );
        if (prior) {
          reply.status(202);
          return { job: prior.id, state: prior.state, kind: prior.kind };
        }
      }
      s.db
        .insert(approvals)
        .values({
          fleet: f.fleet,
          counter,
          memberIdx: idx,
          setVersion: f.setVersion,
          address: m.address,
          mldsaSig: sigBuf,
          classicalJson: b.classical ? JSON.stringify(b.classical) : null,
          state: "pending",
          createdAt: s.now(),
        })
        .onConflictDoUpdate({
          target: [approvals.fleet, approvals.counter, approvals.memberIdx, approvals.setVersion],
          set: { mldsaSig: sigBuf, state: "pending", error: null },
        })
        .run();
      const proposeIdem = `propose:${f.fleet}:${counter}:${f.setVersion}`;
      const proposeJob = s.db.select().from(relayJobs).where(eq(relayJobs.idem, proposeIdem)).get();
      const proposed =
        rel.status === "proposed" ||
        (!!proposeJob && proposeJob.state !== "failed" && proposeJob.state !== "reverted");
      const meta = { fleet: f.fleet, counter, memberIdx: idx, setVersion: f.setVersion };
      const enq = proposed
        ? s.relay.enqueue({
            kind: "approve",
            fleet: f.fleet,
            calldata: call("approveRelease", [fleetHex(f.fleet), counter, idx, hexSig(sigBuf)]),
            idem: `approve:${f.fleet}:${counter}:${f.setVersion}:${idx}`,
            meta,
          })
        : s.relay.enqueue({
            kind: "propose",
            fleet: f.fleet,
            calldata: call("proposeRelease", [
              fleetHex(f.fleet),
              {
                setVersion: rel.setVersion,
                counter,
                project: rel.project,
                version: rel.version,
                imageSha256: hex0x(rel.imageSha256),
                imageSize: rel.imageSize,
                isSealed: rel.payload === "sealed",
                payloadSha256: hex0x(rel.payloadSha256),
                epoch: rel.epoch,
              },
              idx,
              hexSig(sigBuf),
            ]),
            idem: proposeIdem,
            meta,
          });
      s.db
        .update(approvals)
        .set({ state: "relayed" })
        .where(
          and(
            eq(approvals.fleet, f.fleet),
            eq(approvals.counter, counter),
            eq(approvals.memberIdx, idx),
            eq(approvals.setVersion, f.setVersion),
          ),
        )
        .run();
      reply.status(202);
      return { job: enq.job.id, state: enq.job.state, kind: enq.job.kind };
    },
  );

  // ---- revoke: needs k signatures over the revoke statement
  app.post<{ Params: { fleet: string; counter: string } }>(
    "/api/v1/fleets/:fleet/releases/:counter/revoke",
    write,
    async (req, reply) => {
      const f = onchainFleet(s, req.params.fleet);
      const counter = Number(req.params.counter);
      const b = parse(
        z.object({
          signer: z.string().max(80),
          mldsaSig: b64Sig,
          reason: z
            .string()
            .regex(
              /^[A-Za-z0-9 .,:;()_-]{1,120}$/,
              "Letters, numbers and . , : ; ( ) _ - only; up to 120 characters.",
            ),
        }),
        req.body,
      );
      const rel = s.db
        .select()
        .from(releases)
        .where(and(eq(releases.fleet, f.fleet), eq(releases.counter, counter)))
        .get();
      if (!rel || rel.status === "draft")
        throw new HttpError(404, "RELEASE_NOT_FOUND", "That release was never proposed on QoreChain.");
      if (rel.status === "revoked")
        throw new HttpError(409, "ALREADY_REVOKED", "This release was already revoked.");
      const data = renderStatement({
        type: "revoke",
        chain: s.cfg.KILN_CHAIN_ID,
        registry: s.cfg.registry,
        fleet: f.fleet,
        name: f.name,
        setVersion: f.setVersion,
        counter,
        reason: b.reason,
      });
      const c = collect(s, {
        fleet: f.fleet,
        kind: "revoke",
        subject: String(counter),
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
        kind: "revoke",
        fleet: f.fleet,
        calldata: call("revokeRelease", [
          fleetHex(f.fleet),
          counter,
          b.reason,
          c.sigs.map((x) => x.idx),
          c.sigs.map((x) => hexSig(x.sig)),
        ]),
        idem: `revoke:${f.fleet}:${counter}`,
        meta: { fleet: f.fleet, counter },
      });
      reply.status(202);
      return { collected: c.count, need: f.threshold, job: job.id, state: job.state };
    },
  );
  void desc;
  void setMembers;
}
