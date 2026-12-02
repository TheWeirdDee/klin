// Scoped EVM window manager for the relayer (spec 16.3 `window/`, K-15).
import { classifyEvmWindowRejection } from "@qorechain/sdk";
import {
  fetchWindow,
  needsNewWindow,
  windowMaxValueUqor,
  weiToUqorRoundUp,
  type WindowRecord,
} from "@kiln/chain";
import type { Db } from "../db/index.js";
import { windows } from "../db/schema.js";
import type { ChainCtx } from "../chain/context.js";
import type { SseHub } from "../sse/hub.js";

export class WindowScopeError extends Error {}
export type Rejection = ReturnType<typeof classifyEvmWindowRejection>;

/** Largest gas limit a window is sized for; a bigger transaction forces a larger window. */
export const WINDOW_GAS_LIMIT = 1_500_000n;

export class WindowManager {
  last: WindowRecord | null = null;
  constructor(
    private ctx: ChainCtx,
    private db: Db,
    private hub: SseHub,
    private now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async refresh(): Promise<WindowRecord> {
    this.last = await fetchWindow(this.ctx.rest, this.ctx.relayer.cosmos);
    return this.last;
  }

  /** K-15 AC1: before each batch the window must be scoped to exactly the registry. */
  assertScoped(w: WindowRecord): void {
    const want = this.ctx.cfg.registry.toLowerCase();
    if (w.nativeOnly || w.allowedTargets.length !== 1 || w.allowedTargets[0] !== want) {
      throw new WindowScopeError(
        `relayer window is not scoped to the registry (allowed_targets=${w.allowedTargets.join(",") || "none"})`,
      );
    }
  }

  /** Ensures a live, correctly scoped window that can pay for a transaction costing up to `txMaxCostUqor`. */
  async ensure(txMaxCostUqor: bigint, maxFeePerGasWei: bigint): Promise<WindowRecord> {
    let w = await this.refresh();
    const scopedOk =
      w.live &&
      !w.nativeOnly &&
      w.allowedTargets.length === 1 &&
      w.allowedTargets[0] === this.ctx.cfg.registry.toLowerCase();
    if (!scopedOk || needsNewWindow(w, txMaxCostUqor)) {
      await this.open(maxFeePerGasWei, txMaxCostUqor);
      w = await this.refresh();
    }
    this.assertScoped(w);
    return w;
  }

  async open(maxFeePerGasWei: bigint, minTxCostUqor = 0n): Promise<void> {
    const cfg = this.ctx.cfg;
    let maxValue = windowMaxValueUqor(cfg.KILN_WINDOW_MAX_TXS, WINDOW_GAS_LIMIT, maxFeePerGasWei);
    const needed = (minTxCostUqor * BigInt(cfg.KILN_WINDOW_MAX_TXS) * 12n) / 10n;
    if (needed > maxValue) maxValue = needed;
    const res = await this.ctx.relayer.openWindow({
      blocks: cfg.KILN_WINDOW_BLOCKS,
      maxTxs: cfg.KILN_WINDOW_MAX_TXS,
      maxValueUqor: maxValue,
      allowedTargets: [cfg.registry.toLowerCase()],
    });
    this.db
      .insert(windows)
      .values({
        openedTx: res.hash,
        openedHeight: Number(res.height),
        expiryHeight: Number(res.height) + cfg.KILN_WINDOW_BLOCKS,
        maxTxs: cfg.KILN_WINDOW_MAX_TXS,
        maxValue: maxValue.toString(),
        allowedTargets: cfg.registry.toLowerCase(),
        closed: 0,
      })
      .run();
    this.hub.publish(null, "window", {
      opened: res.hash,
      blocks: cfg.KILN_WINDOW_BLOCKS,
      maxTxs: cfg.KILN_WINDOW_MAX_TXS,
      maxValue: maxValue.toString(),
    });
  }

  /** Classifies a refused EVM send. no-window / exhausted: reopen once and retry; no-pqc-key / invalid: stop. */
  static classify(err: unknown): Rejection {
    return classifyEvmWindowRejection(err);
  }
  static retryable(r: Rejection): boolean {
    return r === "no-window" || r === "exhausted";
  }
  static txCostUqor(gasLimit: bigint, maxFeePerGasWei: bigint): bigint {
    return weiToUqorRoundUp(gasLimit * maxFeePerGasWei);
  }
}
