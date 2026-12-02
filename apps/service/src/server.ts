// Composition root: wires the services and starts the HTTP server.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import pino from "pino";
import type { Address, Hex } from "viem";
import { fetchBalanceUqor, onChainKeyStatus } from "@kiln/chain";
import { loadConfig, type Config } from "./config.js";
import { openDb, type DbHandle } from "./db/index.js";
import { makeChainCtx, type ChainCtx } from "./chain/context.js";
import { SseHub } from "./sse/hub.js";
import { ArtifactStore } from "./artifacts/store.js";
import { AuthService } from "./auth/siwq.js";
import { WindowManager } from "./window/manager.js";
import { RelayQueue } from "./relay/queue.js";
import { Indexer } from "./indexer/indexer.js";
import { BeaconSigner } from "./beacon/signer.js";
import { KeyHealth } from "./keys/health.js";
import { buildApp, type Services } from "./app.js";

export interface Running {
  app: Awaited<ReturnType<typeof buildApp>>;
  stop(): Promise<void>;
  services: Services;
  parts: {
    relay: RelayQueue;
    indexer: Indexer;
    beacon: BeaconSigner;
    keys: KeyHealth;
    win: WindowManager;
    db: DbHandle;
    ctx: ChainCtx;
  };
}

export async function start(cfg: Config = loadConfig(), opts: { listen?: boolean } = {}): Promise<Running> {
  const log = pino({
    level: cfg.KILN_LOG_LEVEL,
    redact: ["req.headers.cookie", "req.headers.authorization"],
  });
  mkdirSync(cfg.KILN_DATA_DIR, { recursive: true });
  const dbh = openDb(join(cfg.KILN_DATA_DIR, "kiln.sqlite"));
  const ctx = await makeChainCtx(cfg);
  const hub = new SseHub();
  const win = new WindowManager(ctx, dbh.db, hub);
  const relay = new RelayQueue(ctx, dbh.db, win, hub, log);
  const indexer = new Indexer(ctx, dbh.db, hub, log);
  const beacon = new BeaconSigner(ctx, dbh.db, hub, log);
  const keys = new KeyHealth(ctx, dbh.db, hub, log);
  relay.onDone((job) => {
    if (job.state !== "confirmed") Indexer.jobFailed(dbh.db, job);
  });
  // an on-chain change that devices must learn about gets a fresh beacon immediately
  indexer.onChange((fleet, kind) => {
    if (
      [
        "release_ready",
        "revoked",
        "paused",
        "resumed",
        "device_removed",
        "set_updated",
        "fleet_created",
        "approval",
      ].includes(kind)
    )
      void beacon.issue(fleet, kind).catch((e) => log.warn({ err: e.message }, "beacon issue failed"));
  });
  const services: Services = {
    cfg,
    db: dbh.db,
    hub,
    artifacts: new ArtifactStore(join(cfg.KILN_DATA_DIR, "artifacts")),
    auth: new AuthService(dbh.db, cfg),
    log,
    relay,
    beacon,
    chain: {
      keyStatus: (a) => onChainKeyStatus(ctx.clients[0]!, a as Address),
      window: () => win.last,
      relayerBalanceUqor: () => fetchBalanceUqor(ctx.rest, ctx.relayer.cosmos),
      indexerLagBlocks: () => indexer.lagBlocks,
    },
    now: () => Math.floor(Date.now() / 1000),
    evidencePath: cfg.KILN_EVIDENCE_PATH ?? join(process.cwd(), "evidence", "evidence.json"),
    startedAt: Math.floor(Date.now() / 1000),
  };
  const app = await buildApp(services);
  if (cfg.KILN_DISABLE_BACKGROUND !== "1") {
    relay.start();
    indexer.start();
    beacon.start();
    keys.start();
  }
  if (opts.listen !== false) await app.listen({ port: cfg.KILN_PORT, host: cfg.KILN_HOST });
  log.info(
    { registry: cfg.registry, chain: cfg.KILN_CHAIN_ID, relayer: ctx.relayer.cosmos },
    "kiln service started",
  );
  return {
    app,
    services,
    parts: { relay, indexer, beacon, keys, win, db: dbh, ctx },
    stop: async () => {
      relay.stop();
      indexer.stop();
      beacon.stop();
      keys.stop();
      await app.close();
      dbh.close();
    },
  };
}

if (process.argv[1] && import.meta.url === new URL(process.argv[1], "file:").href) {
  start().catch((e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  });
}
void ({} as Hex);
