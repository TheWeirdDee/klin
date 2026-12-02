// Beacon signer (spec 16.3 `beacon/`, K-11). Signs kiln/beacon/v1 only when both node sets return identical registry
// state at the same block. The beacon key signs freshness only; it can never authorise an install.
import { and, desc, eq } from "drizzle-orm";
import { sha256 } from "@noble/hashes/sha2.js";
import { pqSign } from "@qorechain/qoresign";
import { renderStatement, revokedListText, signedMessage, statementBytes, toHex } from "@kiln/core";
import type { Logger } from "pino";
import type { Db } from "../db/index.js";
import { beacons, fleets, releases } from "../db/schema.js";
import type { ChainCtx } from "../chain/context.js";
import type { SseHub } from "../sse/hub.js";
import { beaconKey } from "../keys/derive.js";

export type IssueResult = { issued: true; seq: number; block: number } | { issued: false; reason: string };

export class BeaconSigner {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  lastIssuedAt = 0;
  held = false;
  constructor(
    private ctx: ChainCtx,
    private db: Db,
    private hub: SseHub,
    private log: Logger,
    private now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  /** Beacon key generation whose public key hash is pinned by the current set (0 = default; later generations follow rotations). */
  private keyFor(fleet: string, pinned: string) {
    for (let gen = 0; gen < 8; gen++) {
      const k = beaconKey(this.ctx.cfg.KILN_BEACON_SEED_HEX + "", fleet, gen);
      if (toHex(sha256(k.publicKey)) === pinned.replace(/^0x/, "")) return k;
    }
    return null;
  }

  async issue(fleet: string, reason = "interval"): Promise<IssueResult> {
    const f = this.db.select().from(fleets).where(eq(fleets.fleet, fleet)).get();
    if (!f || f.state !== "onchain") return { issued: false, reason: "fleet not on chain" };
    const fleetHex = ("0x" + fleet) as `0x${string}`;
    const known = this.db
      .select()
      .from(releases)
      .where(eq(releases.fleet, fleet))
      .all()
      .map((r) => r.counter)
      .sort((a, b) => b - a);
    const heads = await Promise.all(this.ctx.clients.map((c) => c.getBlockNumber()));
    const block = heads.reduce((a, b) => (a < b ? a : b)) - 1n; // a block both node sets have
    const states = await Promise.all(
      this.ctx.clients.map(async (c) => {
        const reg = new (this.ctx.registry.constructor as typeof import("@kiln/chain").Registry)(
          this.ctx.registry.address,
          c,
        );
        const fl = await reg.getFleet(fleetHex, block);
        const set = await reg.getSet(fleetHex, fl.setVersion, block);
        const revoked = await reg.getRevoked(fleetHex, block);
        // latest-counter: the highest counter the registry has recorded for this fleet (any status), read at the pinned block
        let maxCounter = fl.latestReadyCounter;
        for (const c of known) {
          if (c <= maxCounter) break;
          if ((await reg.getRelease(fleetHex, c, block)).status !== 0) {
            maxCounter = c;
            break;
          }
        }
        return { fl, set, revoked, maxCounter };
      }),
    );
    const norm = (s: (typeof states)[number]) =>
      JSON.stringify({
        v: s.fl.setVersion,
        l: s.maxCounter,
        p: s.fl.paused,
        e: s.fl.epoch,
        r: [...s.revoked].sort((a, b) => a - b),
        b: s.set.beaconKeyHash,
      });
    if (states.some((s) => norm(s) !== norm(states[0]!))) {
      this.held = true;
      this.log.warn(
        { event: "beacon_divergence", fleet, block: block.toString() },
        "node sets disagree: beacons on hold",
      );
      this.hub.publish(fleet, "beacon_hold", {
        block: Number(block),
        message: "QoreChain nodes disagree — beacons on hold",
      });
      return { issued: false, reason: "node sets disagree" };
    }
    this.held = false;
    const s = states[0]!;
    const key = this.keyFor(fleet, s.set.beaconKeyHash);
    if (!key) return { issued: false, reason: "the set pins a beacon key this service does not hold" };
    const list = revokedListText(s.revoked);
    const issued = this.now();
    const last = this.db
      .select()
      .from(beacons)
      .where(eq(beacons.fleet, fleet))
      .orderBy(desc(beacons.beaconSeq))
      .get();
    const seq = (last?.beaconSeq ?? 0) + 1;
    const text = renderStatement({
      type: "beacon",
      chain: this.ctx.cfg.KILN_CHAIN_ID,
      registry: this.ctx.cfg.registry,
      fleet,
      name: f.name,
      setVersion: s.fl.setVersion,
      beaconSeq: BigInt(seq),
      latestCounter: s.maxCounter,
      revokedSha256: toHex(sha256(statementBytes(list))),
      paused: s.fl.paused,
      epoch: s.fl.epoch,
      registryBlock: block,
      issued: BigInt(issued),
      expires: BigInt(issued + this.ctx.cfg.KILN_BEACON_TTL_SEC),
    });
    const sig = pqSign(key.secretKey, signedMessage(this.ctx.cfg.KILN_CHAIN_ID, text));
    // seq is reserved and persisted in the same synchronous step that creates the signature
    this.db
      .insert(beacons)
      .values({
        fleet,
        beaconSeq: seq,
        data: text,
        sig: Buffer.from(sig),
        revokedList: list,
        registryBlock: Number(block),
        issued,
      })
      .run();
    this.lastIssuedAt = issued;
    this.hub.publish(fleet, "beacon", { seq, reason, block: Number(block) });
    return { issued: true, seq, block: Number(block) };
  }

  latest(fleet: string, setVersion?: number) {
    const rows = this.db
      .select()
      .from(beacons)
      .where(eq(beacons.fleet, fleet))
      .orderBy(desc(beacons.beaconSeq))
      .all();
    return setVersion === undefined
      ? rows[0]
      : rows.find((r) => r.data.includes(`\nset-version: ${setVersion}\n`));
  }
  ageSec(fleet: string): number | null {
    const l = this.latest(fleet);
    return l ? this.now() - l.issued : null;
  }

  async issueAll(reason: string): Promise<void> {
    for (const f of this.db
      .select()
      .from(fleets)
      .where(and(eq(fleets.state, "onchain")))
      .all()) {
      try {
        await this.issue(f.fleet, reason);
      } catch (e) {
        this.log.warn({ err: (e as Error).message, fleet: f.fleet }, "beacon issue failed");
      }
    }
  }
  start(): void {
    if (this.running) return;
    this.running = true;
    const loop = async () => {
      if (!this.running) return;
      await this.issueAll("interval");
      this.timer = setTimeout(loop, this.ctx.cfg.KILN_BEACON_INTERVAL_SEC * 1000);
    };
    this.timer = setTimeout(loop, 1000);
  }
  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
  }
}
