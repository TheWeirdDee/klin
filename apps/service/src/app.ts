import Fastify, { type FastifyBaseLogger, type FastifyInstance, type FastifyRequest } from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import { consoleHandler } from "./console-static.js";
import rateLimit from "@fastify/rate-limit";
import multipart from "@fastify/multipart";
import type { Logger } from "pino";
import type { Hex } from "viem";
import type { WindowRecord } from "@kiln/chain";
import type { Config } from "./config.js";
import type { Db } from "./db/index.js";
import type { SseHub } from "./sse/hub.js";
import type { ArtifactStore } from "./artifacts/store.js";
import { AuthService } from "./auth/siwq.js";
import type { EnqueueInput, JobRow } from "./relay/queue.js";
import type { IssueResult } from "./beacon/signer.js";
import { HttpError, sendError } from "./api/util.js";
import { registerAuth } from "./api/auth.js";
import { registerReads } from "./api/reads.js";
import { registerFleetWrites } from "./api/fleets.js";
import { registerReleases } from "./api/releases.js";
import { registerDevices } from "./api/devices.js";

export interface Services {
  cfg: Config;
  db: Db;
  hub: SseHub;
  artifacts: ArtifactStore;
  auth: AuthService;
  log: Logger;
  relay: { enqueue(i: EnqueueInput): { job: JobRow; created: boolean }; get(id: number): JobRow | undefined };
  beacon: {
    latest(
      fleet: string,
      setVersion?: number,
    ): { data: string; sig: Buffer; revokedList: string; beaconSeq: number; issued: number } | undefined;
    issue(fleet: string, reason?: string): Promise<IssueResult>;
    ageSec(fleet: string): number | null;
    held: boolean;
  };
  chain: {
    keyStatus(
      address0x: string,
    ): Promise<{ registered: boolean; algId: number; pubkey: Hex; proven: boolean }>;
    window(): WindowRecord | null;
    relayerBalanceUqor(): Promise<bigint | null>;
    indexerLagBlocks(): number;
  };
  now(): number;
  evidencePath: string;
  startedAt: number;
}

declare module "fastify" {
  interface FastifyRequest {
    sessionAddress?: string;
    sessionId?: string;
  }
}

export async function buildApp(s: Services): Promise<FastifyInstance> {
  const app = Fastify({
    loggerInstance: s.log as unknown as FastifyBaseLogger,
    bodyLimit: 64 * 1024,
    trustProxy: true,
    disableRequestLogging: false,
  });
  const origin = new URL(s.cfg.KILN_PUBLIC_URL).origin;
  await app.register(cors, {
    origin: (o, cb) => cb(null, !o || o === origin || /^http:\/\/localhost:\d+$/.test(o)),
    credentials: true,
    methods: ["GET", "POST", "OPTIONS"],
  });
  await app.register(cookie);
  await app.register(rateLimit, {
    max: 300,
    timeWindow: "1 minute",
    allowList: (req: FastifyRequest) => req.url === "/healthz" || s.cfg.KILN_RATE_ALLOWLIST.includes(req.ip),
  });
  await app.register(multipart, { limits: { fileSize: 4 * 1024 * 1024 + 1, files: 1, fields: 4, parts: 6 } });

  app.addHook("onRequest", async (req, reply) => {
    reply.header("x-content-type-options", "nosniff");
    reply.header("referrer-policy", "no-referrer");
    reply.header("cache-control", "no-store");
    const sess = s.auth.session(req.cookies["kiln_session"]);
    if (sess) {
      req.sessionAddress = sess.address;
      req.sessionId = sess.id;
    }
    // CSRF: state-changing requests that carry a session cookie must come from our origin (SameSite=Strict is the first layer)
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method) && req.cookies["kiln_session"]) {
      const o = req.headers.origin;
      if (o && o !== origin && !/^http:\/\/localhost:\d+$/.test(o))
        throw new HttpError(403, "BAD_ORIGIN", "Cross-origin request refused.");
      if (!o && req.headers["sec-fetch-site"] === "cross-site")
        throw new HttpError(403, "BAD_ORIGIN", "Cross-site request refused.");
    }
  });
  app.setErrorHandler((err, _req, reply) => sendError(reply, err));
  const serveConsole = s.cfg.KILN_CONSOLE_DIR ? consoleHandler(s.cfg.KILN_CONSOLE_DIR) : undefined;
  app.setNotFoundHandler((req, reply) => {
    if (serveConsole?.(req, reply)) return reply;
    return reply.status(404).send({ error: { code: "NOT_FOUND", message: "No such route." } });
  });

  registerAuth(app, s);
  registerReads(app, s);
  registerFleetWrites(app, s);
  registerReleases(app, s);
  registerDevices(app, s);
  return app;
}
