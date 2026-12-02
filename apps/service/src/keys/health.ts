// Key health (spec 16.3 `keys/`, K-10): compares every maintainer's on-chain key with the hash pinned in the current set.
import { and, eq } from "drizzle-orm";
import { sha256 } from "@noble/hashes/sha2.js";
import { onChainKeyStatus } from "@kiln/chain";
import { toHex } from "@kiln/core";
import type { Address } from "viem";
import type { Logger } from "pino";
import type { Db } from "../db/index.js";
import { fleets, keyHealth, setMembers } from "../db/schema.js";
import type { ChainCtx } from "../chain/context.js";
import type { SseHub } from "../sse/hub.js";

export class KeyHealth {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  constructor(
    private ctx: ChainCtx,
    private db: Db,
    private hub: SseHub,
    private log: Logger,
    private now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async checkAll(): Promise<number> {
    let drifted = 0;
    for (const f of this.db.select().from(fleets).where(eq(fleets.state, "onchain")).all()) {
      const members = this.db
        .select()
        .from(setMembers)
        .where(and(eq(setMembers.fleet, f.fleet), eq(setMembers.version, f.setVersion)))
        .all();
      for (const m of members) {
        try {
          const st = await onChainKeyStatus(this.ctx.clients[0]!, m.address as Address);
          const chainHash = st.registered ? toHex(sha256(Buffer.from(st.pubkey.slice(2), "hex"))) : null;
          const drift = st.registered && chainHash !== m.keySha256 ? 1 : 0;
          const prev = this.db.select().from(keyHealth).where(eq(keyHealth.address, m.address)).get();
          this.db
            .insert(keyHealth)
            .values({
              address: m.address,
              pinnedSha256: m.keySha256,
              chainSha256: chainHash,
              registered: st.registered ? 1 : 0,
              proven: st.proven ? 1 : 0,
              drift,
              checkedAt: this.now(),
            })
            .onConflictDoUpdate({
              target: keyHealth.address,
              set: {
                pinnedSha256: m.keySha256,
                chainSha256: chainHash,
                registered: st.registered ? 1 : 0,
                proven: st.proven ? 1 : 0,
                drift,
                checkedAt: this.now(),
              },
            })
            .run();
          if (drift) {
            drifted++;
            if (!prev || !prev.drift || prev.chainSha256 !== chainHash)
              this.hub.publish(f.fleet, "key_drift", {
                address: m.address,
                pinned: m.keySha256,
                onChain: chainHash,
              });
          }
        } catch (e) {
          this.log.debug({ err: (e as Error).message }, "key status read failed");
        }
      }
    }
    return drifted;
  }
  health(address: string) {
    return this.db.select().from(keyHealth).where(eq(keyHealth.address, address.toLowerCase())).get();
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const loop = async () => {
      if (!this.running) return;
      await this.checkAll().catch((e) => this.log.warn({ err: (e as Error).message }, "key health failed"));
      this.timer = setTimeout(loop, this.ctx.cfg.KILN_KEY_CHECK_INTERVAL_SEC * 1000);
    };
    this.timer = setTimeout(loop, 2000);
  }
  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
  }
}
