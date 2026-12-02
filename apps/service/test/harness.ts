// Integration harness: anvil (local EVM, chain id 9800) + the REAL compiled KilnRegistry + precompile TEST DOUBLES from
// contracts/test/doubles. Only what a local EVM cannot provide is stubbed: the native-lane window manager and REST account
// lookups (both marked here as doubles). Real ML-DSA-87 signatures are produced with QoreSign and registered with the verify
// double, so the contract's rendered statement bytes must match what was signed.
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  http,
  parseAbi,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { sha256 } from "@noble/hashes/sha2.js";
import pino from "pino";
import {
  pqKeyFromSeed,
  pqSign,
  messagePqSignBytes,
  deriveClassicalKey,
  addressFromPublicKey,
  type ClassicalKey,
} from "@qorechain/qoresign";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { RestPool, Registry } from "@kiln/chain";
import { toHex, statementBytes } from "@kiln/core";
import { ConfigSchema, type Config } from "../src/config.js";
import { openDb, type DbHandle } from "../src/db/index.js";
import { SseHub } from "../src/sse/hub.js";
import { ArtifactStore } from "../src/artifacts/store.js";
import { AuthService } from "../src/auth/siwq.js";
import { RelayQueue } from "../src/relay/queue.js";
import { Indexer } from "../src/indexer/indexer.js";
import { BeaconSigner } from "../src/beacon/signer.js";
import { KeyHealth } from "../src/keys/health.js";
import { buildApp, type Services } from "../src/app.js";
import type { ChainCtx } from "../src/chain/context.js";
import type { WindowManager } from "../src/window/manager.js";

const out = (p: string) =>
  JSON.parse(readFileSync(new URL(`../../../contracts/out/${p}`, import.meta.url), "utf8"));
export const LIB_ADDR = "0x4b494c4e53544d54000000000000000000000001" as Address;
const PRECOMPILE_VERIFY = "0x0000000000000000000000000000000000000a01" as Address;
const PRECOMPILE_STATUS = "0x0000000000000000000000000000000000000a02" as Address;
const ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex; // anvil's well-known account #0

export interface Actor {
  name: string;
  address: Address;
  qor1: string;
  pk: Uint8Array;
  sk: Uint8Array;
  keyHash: string;
  classical: ClassicalKey;
  mnemonic: string;
}
export const actor = (name: string): Actor => {
  // a real eth-native account (so QoreX-style classical + ML-DSA message signatures verify offline) with its own ML-DSA key
  const mnemonic = entropyToMnemonic(sha256(statementBytes(`svc-test-mnemonic/${name}`)), wordlist);
  const classical = deriveClassicalKey({ mnemonic, type: "eth_secp256k1" });
  const a = addressFromPublicKey(classical.publicKey, "eth_secp256k1");
  const kp = pqKeyFromSeed(sha256(statementBytes(`svc-test/${name}`)));
  return {
    name,
    address: a.hex.toLowerCase() as Address,
    qor1: a.bech32,
    pk: kp.publicKey,
    sk: kp.secretKey,
    keyHash: toHex(sha256(kp.publicKey)),
    classical,
    mnemonic,
  };
};

export class Harness {
  anvil!: ChildProcess;
  url = "";
  client!: PublicClient;
  wallet!: ReturnType<typeof createWalletClient>;
  registry!: Address;
  dir = "";
  db!: DbHandle;
  services!: Services;
  parts!: { relay: RelayQueue; indexer: Indexer; beacon: BeaconSigner; keys: KeyHealth; ctx: ChainCtx };
  actors = new Map<string, Actor>();
  now = 1796227200;
  publicUrl = "https://kiln.test";
  private restTable = new Map<string, string>(); // qor1 -> base64 pubkey

  static async start(
    opts: { port: number; now?: number; publicUrl?: string } = { port: 18545 },
  ): Promise<Harness> {
    const h = new Harness();
    if (opts.publicUrl) h.publicUrl = opts.publicUrl;
    if (opts.now) h.now = opts.now;
    await h.boot(opts.port);
    return h;
  }

  private async boot(port: number): Promise<void> {
    this.url = `http://127.0.0.1:${port}`;
    this.anvil = spawn("anvil", ["--port", String(port), "--chain-id", "9800", "--silent"], {
      stdio: "ignore",
    });
    const chain = defineChain({
      id: 9800,
      name: "anvil",
      nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [this.url] } },
    });
    this.client = createPublicClient({ chain, cacheTime: 0, transport: http(this.url) }) as PublicClient;
    for (let i = 0; i < 50; i++) {
      try {
        await this.client.getBlockNumber();
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    const acct = privateKeyToAccount(ANVIL_KEY);
    this.wallet = createWalletClient({ account: acct, chain, transport: http(this.url) });
    // doubles at the precompile addresses, statement library at its fixed address
    const rpc = (method: string, params: unknown[]) => this.client.request({ method, params } as never);
    await rpc("anvil_setCode", [
      PRECOMPILE_VERIFY,
      out("PqcDoubles.sol/PqcVerifyDouble.json").deployedBytecode.object,
    ]);
    await rpc("anvil_setCode", [
      PRECOMPILE_STATUS,
      out("PqcDoubles.sol/PqcKeyStatusDouble.json").deployedBytecode.object,
    ]);
    await rpc("anvil_setCode", [
      LIB_ADDR,
      out("KilnStatements.sol/KilnStatements.json").deployedBytecode.object,
    ]);
    const reg = out("KilnRegistry.sol/KilnRegistry.json");
    const linked = reg.bytecode.object.replace(/__\$[0-9a-f]{34}\$__/g, LIB_ADDR.slice(2).toLowerCase());
    const abi = reg.abi;
    const hash = await this.wallet.deployContract({
      abi,
      bytecode: linked as Hex,
      args: ["qorechain-diana"],
      account: acct,
      chain,
    });
    const rc = await this.client.waitForTransactionReceipt({ hash });
    this.registry = rc.contractAddress!;
    this.dir = mkdtempSync(join(tmpdir(), "kiln-svc-"));
    this.db = openDb(":memory:");
    const cfg = ConfigSchema.parse({
      KILN_REST_URLS: "http://rest.test",
      KILN_EVM_RPC_URLS: this.url,
      KILN_REGISTRY_ADDRESS: this.registry,
      KILN_REGISTRY_DEPLOY_BLOCK: "0",
      KILN_RELAYER_MNEMONIC: "x".repeat(30),
      KILN_BEACON_SEED_HEX: "11".repeat(32),
      KILN_EPOCH_MASTER_SEED_HEX: "22".repeat(32),
      KILN_PUBLIC_URL: this.publicUrl,
      KILN_SESSION_SECRET: "s".repeat(40),
      KILN_DATA_DIR: this.dir,
      KILN_WRITE_RATE_PER_MIN: "1000",
      KILN_DISABLE_BACKGROUND: "1",
    }) as unknown as Config;
    (cfg as { registry: Address }).registry = this.registry.toLowerCase() as Address;
    const fakeFetch = (async (url: string) => {
      const m = /\/qorechain\/pqc\/v1\/account\/(qor1\w+)/.exec(url);
      if (m && this.restTable.has(m[1]!))
        return new Response(
          JSON.stringify({
            found: true,
            public_key: this.restTable.get(m[1]!),
            algorithm_id: 1,
            possession_proven: true,
          }),
          { status: 200 },
        );
      return new Response(JSON.stringify({ found: false }), { status: 200 });
    }) as unknown as typeof fetch;
    const ctx: ChainCtx = {
      cfg,
      rest: new RestPool(["http://rest.test"], 2000, fakeFetch),
      clients: [this.client],
      registry: new Registry(this.registry, this.client),
      relayer: { cosmos: "qor1test", evm: acct.address } as never,
      relayerEvm: acct as never,
    };
    const log = pino({ level: process.env["KILN_TEST_LOG"] ?? "silent" });
    const hub = new SseHub();
    // TEST DOUBLE: the native-lane window manager (a local EVM has no window module)
    class TestWindow {
      last = {
        live: true,
        remainingTxs: 99n,
        remainingBlocks: 999n,
        remainingValue: 10n ** 18n,
        allowedTargets: [cfg.registry],
        nativeOnly: false,
      };
      async ensure() {
        return this.last;
      }
      async open() {}
      async refresh() {
        return this.last;
      }
    }
    const win = new TestWindow() as unknown as WindowManager;
    const relay = new RelayQueue(ctx, this.db.db, win, hub, log, () => Date.now());
    const indexer = new Indexer(ctx, this.db.db, hub, log, () => this.now);
    const beacon = new BeaconSigner(ctx, this.db.db, hub, log, () => this.now);
    const keys = new KeyHealth(ctx, this.db.db, hub, log, () => this.now);
    relay.onDone((job) => {
      if (job.state !== "confirmed") Indexer.jobFailed(this.db.db, job);
    });
    const auth = new AuthService(this.db.db, cfg, () => this.now, (async (a: { address: string }) => ({
      ...a,
      possessionProven: true,
    })) as never);
    this.services = {
      cfg,
      db: this.db.db,
      hub,
      artifacts: new ArtifactStore(join(this.dir, "artifacts")),
      auth,
      log,
      relay,
      beacon,
      chain: {
        keyStatus: async (a: string) => {
          const { onChainKeyStatus } = await import("@kiln/chain");
          return onChainKeyStatus(this.client, a as Address);
        },
        window: () => null,
        relayerBalanceUqor: async () => 10n ** 12n,
        indexerLagBlocks: () => 0,
      },
      now: () => this.now,
      evidencePath: join(this.dir, "none.json"),
      startedAt: this.now,
    };
    this.parts = { relay, indexer, beacon, keys, ctx };
  }

  app = () => buildApp(this.services);

  /** Registers an actor's key with the key-status double (and the REST lookup the indexer uses). */
  async register(a: Actor, opts: { proven?: boolean; alg?: number } = {}): Promise<void> {
    this.actors.set(a.name, a);
    this.restTable.set(a.qor1, Buffer.from(a.pk).toString("base64"));
    await this.write(
      PRECOMPILE_STATUS,
      parseAbi(["function setKey(address a, bool registered, uint8 alg, bytes pk, bool proven)"]),
      "setKey",
      [a.address, true, opts.alg ?? 1, ("0x" + toHex(a.pk)) as Hex, opts.proven ?? true],
    );
  }
  async setKeyRaw(a: Actor, pk: Uint8Array, registered = true): Promise<void> {
    await this.write(
      PRECOMPILE_STATUS,
      parseAbi(["function setKey(address a, bool registered, uint8 alg, bytes pk, bool proven)"]),
      "setKey",
      [a.address, registered, registered ? 1 : 0, ("0x" + toHex(pk)) as Hex, registered],
    );
  }
  private async write(
    to: Address,
    abi: ReturnType<typeof parseAbi>,
    functionName: string,
    args: unknown[],
  ): Promise<void> {
    const hash = await this.wallet.sendTransaction({
      to,
      data: encodeFunctionData({ abi, functionName, args } as never),
      account: this.wallet.account!,
      chain: this.wallet.chain,
    });
    await this.client.waitForTransactionReceipt({ hash });
  }

  /** Real ML-DSA-87 signature over the statement; registered with the verify double so the chain accepts exactly these bytes. */
  async sign(a: Actor, text: string, chain = "qorechain-diana"): Promise<string> {
    const msg = messagePqSignBytes(chain, text);
    const sig = pqSign(a.sk, msg);
    await this.write(
      PRECOMPILE_VERIFY,
      parseAbi(["function allow(bytes pk, bytes sig, bytes msg)"]),
      "allow",
      [("0x" + toHex(a.pk)) as Hex, ("0x" + toHex(sig)) as Hex, ("0x" + toHex(msg)) as Hex],
    );
    return Buffer.from(sig).toString("base64");
  }

  /** Runs the relay and indexer until the queue is drained and the chain is indexed. */
  async settle(maxRounds = 40): Promise<void> {
    for (let i = 0; i < maxRounds; i++) {
      const did = await this.parts.relay.tick();
      if (process.env["KILN_TEST_TRACE"]) {
        const j = this.parts.relay.inFlight()[0];
        console.log("settle", i, did, this.parts.relay.stats(), j?.tx);
        if (j?.tx)
          console.log(
            await this.client.getTransactionReceipt({ hash: j.tx as Hex }).then(
              (r) => `status=${r.status} block=${r.blockNumber}`,
              (e) => `ERR ${e.message.slice(0, 120)}`,
            ),
            "latest",
            await this.client.getBlockNumber(),
          );
      }
      if (did) await this.mine(2);
      await this.parts.indexer.pollOnce();
      if (!did && this.parts.relay.queued().length === 0 && this.parts.relay.inFlight().length === 0) return;
    }
  }
  async mine(n = 1): Promise<void> {
    await this.client.request({ method: "anvil_mine", params: [`0x${n.toString(16)}`] } as never);
  }

  async login(a: Actor): Promise<string> {
    const n = this.services.auth.issueNonce(a.qor1);
    const r = await this.services.auth.verify(n.message!, {
      signatureType: "ml-dsa-87-hybrid",
      classical: { keyType: "eth_secp256k1", publicKey: "", signature: "" },
    });
    return `kiln_session=${r.cookie}`;
  }

  async stop(): Promise<void> {
    this.anvil.kill();
    this.db.close();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

/** Synthetic ESP-IDF app image (header magic 0xE9, ESP32-C3 chip id, esp_app_desc_t) for upload tests. */
export function fakeImage(project: string, version: string, seed: number, size = 4000, chip = 5): Uint8Array {
  const b = new Uint8Array(size).map((_, i) => (i * 31 + seed) & 255);
  b[0] = 0xe9;
  b[1] = 3;
  new DataView(b.buffer).setUint16(12, chip, true);
  new DataView(b.buffer).setUint32(32, 0xabcd5432, true);
  b.fill(0, 48, 48 + 32);
  b.fill(0, 80, 80 + 32);
  b.fill(0, 144, 144 + 32);
  b.set(new TextEncoder().encode(version), 48);
  b.set(new TextEncoder().encode(project), 80);
  b.set(new TextEncoder().encode("v6.0.3"), 144);
  return b;
}
