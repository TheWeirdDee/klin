// Serial relay of registry calls through the scoped window (spec 16.3 `relay/`).
// One in-flight transaction at a time (the relayer nonce is a single sequence). A transaction is signed and persisted
// before it is broadcast, so after a crash the same raw transaction is re-broadcast (never a new one) and in-flight
// jobs are reconciled against the chain before anything is retried.
import { and, asc, eq, inArray } from "drizzle-orm";
import { keccak256, type Hex } from "viem";
import { sha256 } from "@noble/hashes/sha2.js";
import { explainRevert, windowMaxValueUqor } from "@kiln/chain";
import { toHex } from "@kiln/core";
import type { Logger } from "pino";
import type { Db } from "../db/index.js";
import { relayJobs } from "../db/schema.js";
import type { ChainCtx } from "../chain/context.js";
import { WindowManager, WINDOW_GAS_LIMIT } from "../window/manager.js";
import type { SseHub } from "../sse/hub.js";

export type JobRow = typeof relayJobs.$inferSelect;
export interface EnqueueInput {
  kind: string;
  fleet?: string;
  calldata: Hex;
  idem?: string;
  meta?: unknown;
}
export type JobListener = (job: JobRow) => void;

const TERMINAL = ["confirmed", "reverted", "failed"];
const hexToBytes = (h: Hex) => Buffer.from(h.slice(2), "hex");

export class RelayQueue {
  private running = false;
  private timer: NodeJS.Timeout | null = null;
  private busy = false;
  private listeners: JobListener[] = [];
  constructor(
    private ctx: ChainCtx,
    private db: Db,
    private win: WindowManager,
    private hub: SseHub,
    private log: Logger,
    private now: () => number = () => Date.now(),
  ) {}

  onDone(fn: JobListener): void {
    this.listeners.push(fn);
  }

  enqueue(input: EnqueueInput): { job: JobRow; created: boolean } {
    const idem = input.idem ?? toHex(sha256(hexToBytes(input.calldata)));
    const existing = this.db.select().from(relayJobs).where(eq(relayJobs.idem, idem)).get();
    if (existing) {
      if (existing.state === "failed" || existing.state === "reverted") {
        // explicit re-submission after a failure: requeue (the earlier transaction, if any, is already resolved)
        this.db
          .update(relayJobs)
          .set({
            state: "queued",
            error: null,
            errorCode: null,
            tx: null,
            rawTx: null,
            nonce: null,
            updatedAt: this.now(),
          })
          .where(eq(relayJobs.id, existing.id))
          .run();
        return { job: this.get(existing.id)!, created: false };
      }
      return { job: existing, created: false };
    }
    const t = this.now();
    const row = this.db
      .insert(relayJobs)
      .values({
        kind: input.kind,
        fleet: input.fleet ?? null,
        idem,
        calldata: hexToBytes(input.calldata),
        state: "queued",
        attempts: 0,
        meta: input.meta === undefined ? null : JSON.stringify(input.meta),
        createdAt: t,
        updatedAt: t,
      })
      .returning()
      .get();
    return { job: row, created: true };
  }

  get(id: number): JobRow | undefined {
    return this.db.select().from(relayJobs).where(eq(relayJobs.id, id)).get();
  }
  inFlight(): JobRow[] {
    return this.db
      .select()
      .from(relayJobs)
      .where(inArray(relayJobs.state, ["signed", "sent"]))
      .all();
  }
  queued(): JobRow[] {
    return this.db
      .select()
      .from(relayJobs)
      .where(eq(relayJobs.state, "queued"))
      .orderBy(asc(relayJobs.id))
      .all();
  }

  private set(id: number, patch: Partial<typeof relayJobs.$inferInsert>): JobRow {
    this.db
      .update(relayJobs)
      .set({ ...patch, updatedAt: this.now() })
      .where(eq(relayJobs.id, id))
      .run();
    const j = this.get(id)!;
    if (TERMINAL.includes(j.state)) {
      this.hub.publish(j.fleet, "job", {
        id: j.id,
        kind: j.kind,
        state: j.state,
        tx: j.tx,
        error: j.error,
        errorCode: j.errorCode,
      });
      for (const l of this.listeners) {
        try {
          l(j);
        } catch (e) {
          this.log.error({ err: e }, "job listener failed");
        }
      }
    }
    return j;
  }

  /** One scheduling step. Returns true if it did something. */
  async tick(): Promise<boolean> {
    if (this.busy) return false;
    this.busy = true;
    try {
      const flying = this.inFlight();
      if (flying.length) {
        for (const j of flying) await this.reconcile(j);
        return true;
      }
      const next = this.queued()[0];
      if (!next) return false;
      await this.send(next);
      return true;
    } catch (e) {
      this.log.error({ err: e }, "relay tick failed");
      return false;
    } finally {
      this.busy = false;
    }
  }

  private async send(job: JobRow): Promise<void> {
    const data = ("0x" + Buffer.from(job.calldata).toString("hex")) as Hex;
    const primary = this.ctx.clients[0]!;
    const account = this.ctx.relayerEvm;
    const to = this.ctx.cfg.registry as Hex;
    // 1. simulate: a revert is decoded and returned without sending anything
    try {
      await primary.call({ account: account.address, to, data });
    } catch (e) {
      const x = explainRevert(e);
      this.set(job.id, { state: "failed", error: x.message, errorCode: x.code, attempts: job.attempts + 1 });
      return;
    }
    // 2. gas, fees
    let gas: bigint;
    try {
      gas = ((await primary.estimateGas({ account: account.address, to, data })) * 12n) / 10n;
    } catch (e) {
      const x = explainRevert(e);
      this.set(job.id, { state: "failed", error: x.message, errorCode: x.code, attempts: job.attempts + 1 });
      return;
    }
    const block = await primary.getBlock();
    const base = block.baseFeePerGas ?? (await primary.getGasPrice());
    const maxFeePerGas = (base * 125n) / 100n + 1n;
    const maxPriorityFeePerGas = 1n;
    const cost = WindowManager.txCostUqor(gas, maxFeePerGas);
    // 3. scoped window, 4. nonce (read after the window is open: opening advances the sequence)
    for (let attempt = 0; attempt < 2; attempt++) {
      await this.win.ensure(cost, maxFeePerGas);
      const nonce = await primary.getTransactionCount({ address: account.address, blockTag: "pending" });
      const raw = await account.signTransaction({
        chainId: this.ctx.cfg.KILN_EVM_CHAIN_ID,
        type: "eip1559",
        to,
        data,
        nonce,
        gas,
        maxFeePerGas,
        maxPriorityFeePerGas,
        value: 0n,
      });
      const hash = keccak256(raw);
      // persist before broadcasting: after a crash the same raw transaction is re-broadcast
      this.set(job.id, { state: "signed", rawTx: raw, tx: hash, nonce, attempts: job.attempts + 1 });
      try {
        await this.broadcast(raw);
        this.set(job.id, { state: "sent" });
        return;
      } catch (e) {
        const rej = WindowManager.classify(e);
        this.log.warn({ rejection: rej, job: job.id }, "relay broadcast refused");
        if (WindowManager.retryable(rej) && attempt === 0) {
          this.set(job.id, { state: "queued", rawTx: null, tx: null, nonce: null });
          await this.win.open(maxFeePerGas, cost); // reopen once and retry
          continue;
        }
        const msg =
          rej === "no-pqc-key" || rej === "invalid"
            ? `relayer window problem: ${rej}`
            : ((e as Error).message.split("\n")[0] ?? "broadcast failed");
        this.set(job.id, {
          state: "failed",
          error: msg,
          errorCode: rej ? `WINDOW_${rej.toUpperCase()}` : "BROADCAST",
        });
        return;
      }
    }
  }

  private async broadcast(raw: Hex): Promise<void> {
    let last: unknown;
    for (const c of this.ctx.clients) {
      try {
        await c.sendRawTransaction({ serializedTransaction: raw });
        return;
      } catch (e) {
        const m = (e as Error).message;
        if (/already known|already exists|known transaction/i.test(m)) return; // idempotent re-broadcast
        last = e;
        if (WindowManager.classify(e)) throw e; // a window refusal is an answer, not a node problem
      }
    }
    throw last;
  }

  /** Resolve in-flight jobs against the chain. Never creates a new transaction. */
  private async reconcile(job: JobRow): Promise<void> {
    if (!job.tx) {
      this.set(job.id, {
        state: "failed",
        error: "in-flight job without a transaction hash",
        errorCode: "INCONSISTENT",
      });
      return;
    }
    const hash = job.tx as Hex;
    for (const c of this.ctx.clients) {
      try {
        const rc = await c.getTransactionReceipt({ hash });
        const latest = await c.getBlockNumber();
        if (latest < rc.blockNumber + 1n) return; // wait for one more block (2 confirmations)
        if (rc.status === "success") {
          this.set(job.id, { state: "confirmed" });
          return;
        }
        let code = "REVERTED",
          msg = "The transaction reverted on chain.";
        try {
          await c.call({
            account: this.ctx.relayerEvm.address,
            to: this.ctx.cfg.registry as Hex,
            data: ("0x" + Buffer.from(job.calldata).toString("hex")) as Hex,
            blockNumber: rc.blockNumber - 1n,
          });
        } catch (e) {
          const x = explainRevert(e);
          code = x.code;
          msg = x.message;
        }
        this.set(job.id, { state: "reverted", error: msg, errorCode: code });
        return;
      } catch (e) {
        if (!/not found|could not be found/i.test((e as Error).message))
          this.log.debug({ err: (e as Error).message }, "receipt lookup failed");
      }
    }
    // no receipt on either node
    if (job.state === "signed" && job.rawTx) {
      try {
        await this.broadcast(job.rawTx as Hex);
        this.set(job.id, { state: "sent" });
      } catch (e) {
        this.log.warn({ err: (e as Error).message }, "re-broadcast failed");
      }
      return;
    }
    const age = this.now() - job.updatedAt;
    if (age > 180_000 && job.nonce !== null) {
      const chainNonce = await this.ctx.clients[0]!.getTransactionCount({
        address: this.ctx.relayerEvm.address,
        blockTag: "latest",
      });
      if (chainNonce > job.nonce)
        this.set(job.id, {
          state: "failed",
          error: "The transaction was dropped or replaced; it is not on chain.",
          errorCode: "DROPPED",
        });
      else if (job.rawTx) {
        try {
          await this.broadcast(job.rawTx as Hex);
          this.set(job.id, {});
        } catch {
          /* retry next tick */
        }
      }
    }
  }

  start(intervalMs = 1500): void {
    if (this.running) return;
    this.running = true;
    const loop = async () => {
      if (!this.running) return;
      await this.tick();
      this.timer = setTimeout(loop, intervalMs);
    };
    this.timer = setTimeout(loop, 0);
  }
  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
  }
  stats(): Record<string, number> {
    const rows = this.db.select().from(relayJobs).all();
    const out: Record<string, number> = {};
    for (const r of rows) out[r.state] = (out[r.state] ?? 0) + 1;
    return out;
  }
}
// re-exported for tests
export { windowMaxValueUqor, WINDOW_GAS_LIMIT };
void and;
