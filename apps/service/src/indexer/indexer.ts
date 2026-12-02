// Reads KilnRegistry events from the deploy block and derives service tables from them (spec 16.3 `indexer/`).
// Cursor in chain_cursor; the last 20 blocks are re-read on every poll (reorg safety); duplicates are ignored.
// Signatures are recovered from transaction calldata, so the whole state can be rebuilt from the chain alone.
import { and, eq, isNull } from "drizzle-orm";
import { decodeFunctionData, parseEventLogs, type Hex, type Log } from "viem";
import { sha256 } from "@noble/hashes/sha2.js";
import { fetchPqAccount, registryAbi } from "@kiln/chain";
import { renderStatement, toHex, type Statement } from "@kiln/core";
import type { Logger } from "pino";
import type { Db } from "../db/index.js";
import {
  approvals,
  devices,
  events,
  fleets,
  receipts,
  releases,
  setMembers,
  sets,
  chainCursor,
  pauses,
  relayJobs,
} from "../db/schema.js";
import type { ChainCtx } from "../chain/context.js";
import { beaconKey, beaconKeyHash } from "../keys/derive.js";
import type { SseHub } from "../sse/hub.js";

const REORG_BLOCKS = 20n;
const PAGE = 1000n;
const hex = (h: string) => h.replace(/^0x/, "").toLowerCase();
const bytes32 = (h: string) => hex(h);
const CODES = [
  "OK",
  "E_PARSE",
  "E_DOMAIN",
  "E_TARGET",
  "E_SET_VERSION",
  "E_SET_CHAIN",
  "E_GENESIS",
  "E_BEACON_SIG",
  "E_BEACON_REPLAY",
  "E_BEACON_EXPIRED",
  "E_PAUSED",
  "E_ROLLBACK",
  "E_NOT_LATEST",
  "E_REVOKED",
  "E_QUORUM",
  "E_SIGNER",
  "E_SEAL_NO_KEY",
  "E_SIZE",
  "E_HASH",
  "E_NET",
  "E_FLASH",
  "E_SELFTEST",
  "E_RECEIPT_INVALID",
];
const RESULTS = ["installed", "refused", "rolled-back", "running-revoked"];

export type ChangeKind =
  | "fleet_created"
  | "approval"
  | "release_ready"
  | "revoked"
  | "paused"
  | "resumed"
  | "set_updated"
  | "device_enrolled"
  | "device_removed"
  | "receipt";
export type ChangeListener = (fleet: string, kind: ChangeKind) => void;

export class Indexer {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private listeners: ChangeListener[] = [];
  lagBlocks = 0;
  constructor(
    private ctx: ChainCtx,
    private db: Db,
    private hub: SseHub,
    private log: Logger,
    private now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  onChange(fn: ChangeListener): void {
    this.listeners.push(fn);
  }
  cursor(): number | undefined {
    return this.db.select().from(chainCursor).where(eq(chainCursor.name, "registry")).get()?.block;
  }

  /** Polls once; returns the number of events applied. */
  async pollOnce(): Promise<number> {
    const client = this.ctx.clients[0]!;
    const latest = await client.getBlockNumber();
    const cur = this.cursor();
    const deploy = BigInt(this.ctx.cfg.KILN_REGISTRY_DEPLOY_BLOCK);
    let from = cur === undefined ? deploy : BigInt(cur) - REORG_BLOCKS;
    if (from < deploy) from = deploy;
    this.lagBlocks = Number(latest - (cur === undefined ? deploy : BigInt(cur)));
    let applied = 0;
    while (from <= latest) {
      const to = from + PAGE - 1n < latest ? from + PAGE - 1n : latest;
      const logs = await client.getLogs({
        address: this.ctx.cfg.registry as Hex,
        fromBlock: from,
        toBlock: to,
      });
      const parsed = parseEventLogs({ abi: registryAbi, logs: logs as Log[] });
      for (const l of parsed) {
        if (await this.apply(l as unknown as ParsedLog)) applied++;
      }
      this.db
        .insert(chainCursor)
        .values({ name: "registry", block: Number(to) })
        .onConflictDoUpdate({ target: chainCursor.name, set: { block: Number(to) } })
        .run();
      from = to + 1n;
    }
    this.lagBlocks = 0;
    return applied;
  }

  private emit(fleet: string, kind: ChangeKind, payload: unknown): void {
    this.hub.publish(fleet, kind, payload);
    for (const l of this.listeners) {
      try {
        l(fleet, kind);
      } catch (e) {
        this.log.error({ err: e }, "change listener failed");
      }
    }
  }

  private async apply(l: ParsedLog): Promise<boolean> {
    const args = (l.args ?? {}) as Record<string, unknown>;
    const fleet = hex(String(args["fleet"] ?? "")).slice(0, 16);
    const tx = l.transactionHash as string;
    const ins = this.db
      .insert(events)
      .values({
        fleet: fleet || null,
        kind: l.eventName,
        payload: JSON.stringify(args, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
        tx,
        logIndex: Number(l.logIndex),
        block: Number(l.blockNumber),
        at: this.now(),
      })
      .onConflictDoNothing()
      .returning()
      .get();
    const fresh = ins !== undefined;
    // state derivation is idempotent, so replays of already-seen events are harmless
    switch (l.eventName) {
      case "FleetCreated":
        await this.onFleetCreated(fleet, args, tx);
        break;
      case "SetUpdated":
        await this.onSetUpdated(fleet, args, tx);
        break;
      case "ReleaseProposed":
        await this.onProposed(fleet, args, tx);
        break;
      case "ApprovalRecorded":
        await this.onApproval(fleet, args, tx);
        break;
      case "ReleaseReady":
        this.db
          .update(releases)
          .set({ status: "ready", readyTx: tx })
          .where(and(eq(releases.fleet, fleet), eq(releases.counter, Number(args["counter"]))))
          .run();
        this.db
          .update(fleets)
          .set({ latestReadyCounter: Number(args["counter"]) })
          .where(eq(fleets.fleet, fleet))
          .run();
        break;
      case "ReleaseRevoked":
        this.db
          .update(releases)
          .set({ status: "revoked", revokedTx: tx, revokeReason: String(args["reason"]) })
          .where(and(eq(releases.fleet, fleet), eq(releases.counter, Number(args["counter"]))))
          .run();
        break;
      case "FleetPaused":
        this.db
          .update(fleets)
          .set({ paused: 1, pauseSeq: Number(args["pauseSeq"]) })
          .where(eq(fleets.fleet, fleet))
          .run();
        this.db
          .insert(pauses)
          .values({
            fleet,
            pauseSeq: Number(args["pauseSeq"]),
            state: "paused",
            signers: String(args["member"]),
            tx,
          })
          .onConflictDoNothing()
          .run();
        break;
      case "FleetResumed":
        this.db
          .update(fleets)
          .set({ paused: 0, pauseSeq: Number(args["pauseSeq"]) })
          .where(eq(fleets.fleet, fleet))
          .run();
        this.db
          .insert(pauses)
          .values({ fleet, pauseSeq: Number(args["pauseSeq"]), state: "active", signers: "quorum", tx })
          .onConflictDoNothing()
          .run();
        break;
      case "DeviceEnrolled":
        this.onEnrolled(fleet, args);
        break;
      case "DeviceRemoved":
        this.db
          .update(devices)
          .set({ status: "removed" })
          .where(and(eq(devices.fleet, fleet), eq(devices.address, String(args["device"]).toLowerCase())))
          .run();
        this.db
          .update(fleets)
          .set({ epoch: Number(args["newEpoch"]) })
          .where(eq(fleets.fleet, fleet))
          .run();
        break;
      case "InstallRecorded":
        await this.onInstall(fleet, args, tx);
        break;
      default:
        return false;
    }
    if (fresh)
      this.emit(fleet, KIND[l.eventName] ?? "approval", { event: l.eventName, tx, args: jsonSafe(args) });
    return fresh;
  }

  private fleetRow(fleet: string) {
    return this.db.select().from(fleets).where(eq(fleets.fleet, fleet)).get();
  }

  private async memberKeys(addresses: string[], keyHashes: string[]): Promise<Buffer[]> {
    const out: Buffer[] = [];
    for (let i = 0; i < addresses.length; i++) {
      let pk = Buffer.alloc(0);
      try {
        const rec = await fetchPqAccount(this.ctx.rest, await this.toQor(addresses[i]!));
        if (rec.found && rec.publicKeyBase64) {
          const b = Buffer.from(rec.publicKeyBase64, "base64");
          if (toHex(sha256(b)) === bytes32(keyHashes[i]!)) pk = b; // only keep a key that matches the pinned hash
        }
      } catch (e) {
        this.log.debug({ err: (e as Error).message }, "member key fetch failed; backfill later");
      }
      out.push(pk);
    }
    return out;
  }
  private async toQor(evm: string): Promise<string> {
    const { qoreAddresses } = await import("@qorechain/sdk");
    return qoreAddresses({ evm }).cosmos;
  }

  private setStatement(
    fleet: string,
    name: string,
    version: number,
    threshold: number,
    members: string[],
    keyHashes: string[],
    beacon: string,
    previous: string,
  ): string {
    const st: Statement = {
      type: "fleet-set",
      chain: this.ctx.cfg.KILN_CHAIN_ID,
      registry: this.ctx.cfg.registry,
      fleet,
      name,
      setVersion: version,
      threshold,
      members: members.map((a, i) => ({ address: a.toLowerCase(), keySha256: bytes32(keyHashes[i]!) })),
      beacon: bytes32(beacon),
      previous: bytes32(previous),
    };
    return renderStatement(st);
  }

  private async storeSet(
    fleet: string,
    name: string,
    version: number,
    threshold: number,
    members: string[],
    keyHashes: string[],
    beacon: string,
    previous: string,
    dataHash: string,
    tx: string,
  ): Promise<void> {
    const data = this.setStatement(fleet, name, version, threshold, members, keyHashes, beacon, previous);
    const existing = this.db
      .select()
      .from(sets)
      .where(and(eq(sets.fleet, fleet), eq(sets.version, version)))
      .get();
    const old = this.db
      .select()
      .from(setMembers)
      .where(and(eq(setMembers.fleet, fleet), eq(setMembers.version, version)))
      .all();
    const keys =
      old.length === members.length && old.every((m) => m.pubkey.length > 0)
        ? old.map((m) => m.pubkey)
        : await this.memberKeys(members, keyHashes);
    // The beacon public key is not on chain (only its hash is). Re-derive it from the beacon seed so a database rebuilt
    // from the chain alone can still hand devices the key their pinned set names; it is kept only if the hash matches.
    const beaconPk = existing?.beaconPubkey ?? this.recoverBeaconPubkey(fleet, beacon);
    this.db
      .insert(sets)
      .values({
        fleet,
        version,
        threshold,
        data,
        dataSha256: bytes32(dataHash),
        beaconKeySha256: bytes32(beacon),
        beaconPubkey: beaconPk,
        tx,
        onchain: 1,
      })
      .onConflictDoUpdate({
        target: [sets.fleet, sets.version],
        set: {
          threshold,
          data,
          dataSha256: bytes32(dataHash),
          beaconKeySha256: bytes32(beacon),
          beaconPubkey: beaconPk,
          tx,
          onchain: 1,
        },
      })
      .run();
    members.forEach((a, i) => {
      this.db
        .insert(setMembers)
        .values({
          fleet,
          version,
          idx: i,
          address: a.toLowerCase(),
          keySha256: bytes32(keyHashes[i]!),
          pubkey: keys[i]!,
        })
        .onConflictDoUpdate({
          target: [setMembers.fleet, setMembers.version, setMembers.idx],
          set: { address: a.toLowerCase(), keySha256: bytes32(keyHashes[i]!), pubkey: keys[i]! },
        })
        .run();
    });
  }

  /** Beacon key for `fleet` whose SHA-256 equals the pinned `beaconHash`, from the seed's key generations; else null. */
  private recoverBeaconPubkey(fleet: string, beaconHash: string): Buffer | null {
    const want = beaconHash.replace(/^0x/, "").toLowerCase();
    for (let g = 0; g < 8; g++) {
      if (beaconKeyHash(this.ctx.cfg.KILN_BEACON_SEED_HEX, fleet, g) === want) {
        return Buffer.from(beaconKey(this.ctx.cfg.KILN_BEACON_SEED_HEX, fleet, g).publicKey);
      }
    }
    this.log.warn({ fleet }, "no beacon key generation matches the pinned beacon hash");
    return null;
  }

  /** Recovers genesis / transition signatures from the transaction input so a re-index needs only the chain. */
  private async recoverSetSignatures(fleet: string, version: number, tx: string) {
    const call = await this.txCall(tx);
    if (!call) return;
    const { setSignatures } = await import("../db/schema.js");
    const put = (signer: string, role: "genesis" | "old" | "new", sig: string) =>
      this.db
        .insert(setSignatures)
        .values({
          fleet,
          version,
          signer: signer.toLowerCase(),
          role,
          mldsaSig: Buffer.from(sig.slice(2), "hex"),
          verifiedAt: this.now(),
        })
        .onConflictDoNothing()
        .run();
    const members = (v: number) =>
      this.db
        .select()
        .from(setMembers)
        .where(and(eq(setMembers.fleet, fleet), eq(setMembers.version, v)))
        .all();
    if (call.name === "createFleet") {
      const mem = call.args[3] as string[];
      (call.args[6] as string[]).forEach((sig, i) => put(mem[i]!, "genesis", sig));
    } else if (call.name === "updateSet") {
      const newMem = call.args[2] as string[];
      const oldMem = members(version - 1);
      (call.args[5] as number[]).forEach((idx, i) => {
        const m = oldMem.find((x) => x.idx === Number(idx));
        if (m) put(m.address, "old", (call.args[6] as string[])[i]!);
      });
      (call.args[7] as number[]).forEach((idx, i) =>
        put(newMem[Number(idx)]!, "new", (call.args[8] as string[])[i]!),
      );
    }
  }

  private async onFleetCreated(fleet: string, a: Record<string, unknown>, tx: string) {
    const name = String(a["name"]);
    await this.storeSet(
      fleet,
      name,
      1,
      Number(a["threshold"]),
      a["members"] as string[],
      a["keyHashes"] as string[],
      String(a["beaconKeyHash"]),
      "0x" + "0".repeat(64),
      String(a["dataHash"]),
      tx,
    );
    await this.recoverSetSignatures(fleet, 1, tx);
    this.db
      .insert(fleets)
      .values({
        fleet,
        name,
        setVersion: 1,
        threshold: Number(a["threshold"]),
        epoch: 1,
        createdTx: tx,
        createdAt: this.now(),
        state: "onchain",
      })
      .onConflictDoUpdate({
        target: fleets.fleet,
        set: { name, setVersion: 1, threshold: Number(a["threshold"]), createdTx: tx, state: "onchain" },
      })
      .run();
  }
  private async onSetUpdated(fleet: string, a: Record<string, unknown>, tx: string) {
    const f = this.fleetRow(fleet);
    if (!f) return;
    const version = Number(a["setVersion"]);
    await this.storeSet(
      fleet,
      f.name,
      version,
      Number(a["threshold"]),
      a["members"] as string[],
      a["keyHashes"] as string[],
      String(a["beaconKeyHash"]),
      String(a["previous"]),
      String(a["dataHash"]),
      tx,
    );
    await this.recoverSetSignatures(fleet, version, tx);
    this.db
      .update(fleets)
      .set({ setVersion: version, threshold: Number(a["threshold"]) })
      .where(eq(fleets.fleet, fleet))
      .run();
  }

  private releaseData(
    fleet: string,
    name: string,
    a: {
      setVersion: number;
      project: string;
      version: string;
      counter: number;
      imageSha256: string;
      imageSize: number;
      sealed: boolean;
      payloadSha256: string;
      epoch: number;
    },
  ): string {
    return renderStatement({
      type: "release",
      chain: this.ctx.cfg.KILN_CHAIN_ID,
      registry: this.ctx.cfg.registry,
      fleet,
      name,
      setVersion: a.setVersion,
      project: a.project,
      version: a.version,
      counter: a.counter,
      target: "esp32c3",
      imageSha256: bytes32(a.imageSha256),
      imageSize: a.imageSize,
      payload: a.sealed ? "sealed" : "plain",
      payloadSha256: bytes32(a.payloadSha256),
      epoch: a.epoch,
    });
  }

  private async onProposed(fleet: string, a: Record<string, unknown>, tx: string) {
    const f = this.fleetRow(fleet);
    if (!f) return;
    const counter = Number(a["counter"]);
    const r = {
      setVersion: Number(a["setVersion"]),
      project: String(a["project"]),
      version: String(a["version"]),
      counter,
      imageSha256: String(a["imageSha256"]),
      imageSize: Number(a["imageSize"]),
      sealed: Boolean(a["isSealed"]),
      payloadSha256: String(a["payloadSha256"]),
      epoch: Number(a["epoch"]),
    };
    const data = this.releaseData(fleet, f.name, r);
    this.db
      .insert(releases)
      .values({
        fleet,
        counter,
        setVersion: r.setVersion,
        project: r.project,
        version: r.version,
        imageSha256: bytes32(r.imageSha256),
        imageSize: r.imageSize,
        payload: r.sealed ? "sealed" : "plain",
        payloadSha256: bytes32(r.payloadSha256),
        epoch: r.epoch,
        status: "proposed",
        data,
        proposedTx: tx,
      })
      .onConflictDoUpdate({
        target: [releases.fleet, releases.counter],
        set: {
          setVersion: r.setVersion,
          project: r.project,
          version: r.version,
          imageSha256: bytes32(r.imageSha256),
          imageSize: r.imageSize,
          payload: r.sealed ? "sealed" : "plain",
          payloadSha256: bytes32(r.payloadSha256),
          epoch: r.epoch,
          status: "proposed",
          data,
          proposedTx: tx,
        },
      })
      .run();
  }

  private async txCall(tx: string): Promise<{ name: string; args: readonly unknown[] } | undefined> {
    try {
      const t = await this.ctx.clients[0]!.getTransaction({ hash: tx as Hex });
      const d = decodeFunctionData({ abi: registryAbi, data: t.input });
      return { name: d.functionName, args: (d.args ?? []) as readonly unknown[] };
    } catch (e) {
      this.log.debug({ err: (e as Error).message }, "tx decode failed");
      return undefined;
    }
  }

  private async onApproval(fleet: string, a: Record<string, unknown>, tx: string) {
    const counter = Number(a["counter"]);
    const member = String(a["member"]).toLowerCase();
    const rel = this.db
      .select()
      .from(releases)
      .where(and(eq(releases.fleet, fleet), eq(releases.counter, counter)))
      .get();
    const setVersion = rel?.setVersion ?? this.fleetRow(fleet)?.setVersion ?? 1;
    const mem = this.db
      .select()
      .from(setMembers)
      .where(
        and(eq(setMembers.fleet, fleet), eq(setMembers.version, setVersion), eq(setMembers.address, member)),
      )
      .get();
    const idx = mem?.idx ?? 0;
    const existing = this.db
      .select()
      .from(approvals)
      .where(
        and(
          eq(approvals.fleet, fleet),
          eq(approvals.counter, counter),
          eq(approvals.memberIdx, idx),
          eq(approvals.setVersion, setVersion),
        ),
      )
      .get();
    let sig: Buffer | undefined = existing?.mldsaSig;
    if (!sig || sig.length !== 4627) {
      const call = await this.txCall(tx);
      const s =
        call &&
        (call.name === "proposeRelease"
          ? call.args[3]
          : call.name === "approveRelease"
            ? call.args[3]
            : undefined);
      if (typeof s === "string") sig = Buffer.from(s.slice(2), "hex");
    }
    if (!sig) return;
    this.db
      .insert(approvals)
      .values({
        fleet,
        counter,
        memberIdx: idx,
        setVersion,
        address: member,
        mldsaSig: sig,
        state: "onchain",
        tx,
        createdAt: this.now(),
      })
      .onConflictDoUpdate({
        target: [approvals.fleet, approvals.counter, approvals.memberIdx, approvals.setVersion],
        set: { state: "onchain", tx, error: null, mldsaSig: sig },
      })
      .run();
  }

  private onEnrolled(fleet: string, a: Record<string, unknown>) {
    const address = String(a["device"]).toLowerCase();
    this.db
      .insert(devices)
      .values({
        fleet,
        address,
        deviceKeySha256: bytes32(String(a["deviceKeyHash"])),
        kemKeySha256: bytes32(String(a["kemKeyHash"])),
        enrollSeq: Number(a["enrollSeq"]),
        status: "enrolled",
      })
      .onConflictDoUpdate({
        target: [devices.fleet, devices.address],
        set: {
          deviceKeySha256: bytes32(String(a["deviceKeyHash"])),
          kemKeySha256: bytes32(String(a["kemKeyHash"])),
          enrollSeq: Number(a["enrollSeq"]),
          status: "enrolled",
        },
      })
      .run();
    this.db.update(fleets).set({}).where(eq(fleets.fleet, fleet)).run();
  }

  private async onInstall(fleet: string, a: Record<string, unknown>, tx: string) {
    const device = String(a["device"]).toLowerCase();
    const bootSeq = Number(a["bootSeq"]);
    const code = CODES[Number(a["code"])] ?? "E_UNKNOWN";
    const result = RESULTS[Number(a["result"])] ?? "unknown";
    const row = this.db
      .select()
      .from(receipts)
      .where(and(eq(receipts.fleet, fleet), eq(receipts.device, device), eq(receipts.bootSeq, bootSeq)))
      .get();
    if (row)
      this.db
        .update(receipts)
        .set({ state: "onchain", tx, error: null })
        .where(and(eq(receipts.fleet, fleet), eq(receipts.device, device), eq(receipts.bootSeq, bootSeq)))
        .run();
    this.db
      .update(devices)
      .set({ lastCounter: Number(a["counter"]), lastResult: `${result}:${code}` })
      .where(and(eq(devices.fleet, fleet), eq(devices.address, device)))
      .run();
  }

  /** Marks relay-related failures on approvals / receipts (called when a job fails or reverts). */
  static jobFailed(db: Db, job: typeof relayJobs.$inferSelect): void {
    if (!job.meta) return;
    let m: {
      fleet?: string;
      counter?: number;
      memberIdx?: number;
      setVersion?: number;
      device?: string;
      bootSeq?: number;
    } = {};
    try {
      m = JSON.parse(job.meta);
    } catch {
      return;
    }
    if (job.kind === "propose" || job.kind === "approve") {
      if (
        m.fleet !== undefined &&
        m.counter !== undefined &&
        m.memberIdx !== undefined &&
        m.setVersion !== undefined
      )
        db.update(approvals)
          .set({ state: "refused", error: job.error })
          .where(
            and(
              eq(approvals.fleet, m.fleet),
              eq(approvals.counter, m.counter),
              eq(approvals.memberIdx, m.memberIdx),
              eq(approvals.setVersion, m.setVersion),
            ),
          )
          .run();
    }
    if (job.kind === "receipt" && m.fleet && m.device && m.bootSeq !== undefined)
      db.update(receipts)
        .set({ state: "refused", error: job.error })
        .where(
          and(eq(receipts.fleet, m.fleet), eq(receipts.device, m.device), eq(receipts.bootSeq, m.bootSeq)),
        )
        .run();
  }

  /** Fills beacon public keys missing from sets indexed before keys were re-derived (see recoverBeaconPubkey). */
  backfillBeaconKeys(): number {
    const rows = this.db.select().from(sets).where(isNull(sets.beaconPubkey)).all();
    let n = 0;
    for (const r of rows) {
      const pk = this.recoverBeaconPubkey(r.fleet, r.beaconKeySha256);
      if (!pk) continue;
      this.db
        .update(sets)
        .set({ beaconPubkey: pk })
        .where(and(eq(sets.fleet, r.fleet), eq(sets.version, r.version)))
        .run();
      n++;
    }
    if (n) this.log.info({ sets: n }, "backfilled beacon public keys");
    return n;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.backfillBeaconKeys();
    const loop = async () => {
      if (!this.running) return;
      try {
        await this.pollOnce();
      } catch (e) {
        this.log.warn({ err: (e as Error).message }, "indexer poll failed");
      }
      this.timer = setTimeout(loop, this.ctx.cfg.KILN_POLL_MS);
    };
    this.timer = setTimeout(loop, 0);
  }
  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
  }
}

interface ParsedLog {
  eventName: string;
  args: unknown;
  transactionHash: string;
  logIndex: number | bigint;
  blockNumber: bigint;
}
const KIND: Record<string, ChangeKind> = {
  FleetCreated: "fleet_created",
  SetUpdated: "set_updated",
  ReleaseProposed: "approval",
  ApprovalRecorded: "approval",
  ReleaseReady: "release_ready",
  ReleaseRevoked: "revoked",
  FleetPaused: "paused",
  FleetResumed: "resumed",
  DeviceEnrolled: "device_enrolled",
  DeviceRemoved: "device_removed",
  InstallRecorded: "receipt",
};
const jsonSafe = (o: unknown): unknown =>
  JSON.parse(JSON.stringify(o, (_, v) => (typeof v === "bigint" ? v.toString() : v)));
