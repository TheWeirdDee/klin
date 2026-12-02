// REST (LCD) access with failover across the two node sets.
export class RestError extends Error {
  constructor(
    message: string,
    public status?: number,
  ) {
    super(message);
    this.name = "RestError";
  }
}

export class RestPool {
  constructor(
    public readonly urls: string[],
    private timeoutMs = 15000,
    private fetchImpl: typeof fetch = fetch,
  ) {
    if (urls.length === 0) throw new Error("RestPool needs at least one URL");
  }
  private async one(base: string, path: string, init?: RequestInit): Promise<unknown> {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(base.replace(/\/+$/, "") + path, { ...init, signal: ctl.signal });
      const text = await res.text();
      if (!res.ok) throw new RestError(`REST ${res.status} for ${path}: ${text.slice(0, 200)}`, res.status);
      return JSON.parse(text);
    } finally {
      clearTimeout(t);
    }
  }
  /** GET with failover. A 404 is returned to the caller without trying the other node (it is an answer). */
  async get<T = unknown>(path: string): Promise<T> {
    let last: unknown;
    for (const u of this.urls) {
      try {
        return (await this.one(u, path)) as T;
      } catch (e) {
        if (e instanceof RestError && e.status === 404) throw e;
        last = e;
      }
    }
    throw last instanceof Error ? last : new RestError("all REST nodes failed");
  }
  /** GET from every node, for comparing answers. */
  async getAll<T = unknown>(path: string): Promise<PromiseSettledResult<T>[]> {
    return Promise.allSettled(this.urls.map((u) => this.one(u, path) as Promise<T>));
  }
  async post<T = unknown>(path: string, body: unknown): Promise<T> {
    let last: unknown;
    for (const u of this.urls) {
      try {
        return (await this.one(u, path, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        })) as T;
      } catch (e) {
        last = e;
      }
    }
    throw last instanceof Error ? last : new RestError("all REST nodes failed");
  }
}

export interface PqAccountRecord {
  found: boolean;
  publicKeyBase64?: string;
  algorithmId?: number;
  keyType?: string;
  possessionProven?: boolean;
}

/** GET /qorechain/pqc/v1/account/{qor1}. */
export async function fetchPqAccount(rest: RestPool, qor1: string): Promise<PqAccountRecord> {
  const r = await rest.get<Record<string, unknown>>(`/qorechain/pqc/v1/account/${qor1}`).catch((e) => {
    if (e instanceof RestError && e.status === 404) return { found: false } as Record<string, unknown>;
    throw e;
  });
  const acct = (r["account"] as Record<string, unknown> | undefined) ?? r;
  const found =
    r["found"] !== undefined
      ? Boolean(r["found"])
      : Boolean(acct && (acct["public_key"] || acct["publicKey"]));
  return {
    found,
    publicKeyBase64: (acct["public_key"] ?? acct["publicKey"]) as string | undefined,
    algorithmId:
      acct["algorithm_id"] !== undefined
        ? Number(acct["algorithm_id"])
        : acct["algorithmId"] !== undefined
          ? Number(acct["algorithmId"])
          : undefined,
    keyType: (acct["key_type"] ?? acct["keyType"]) as string | undefined,
    possessionProven: (acct["possession_proven"] ?? acct["possessionProven"]) as boolean | undefined,
  };
}

export interface WindowRecord {
  found: boolean;
  live: boolean;
  openedHeight: bigint;
  expiryHeight: bigint;
  maxTxs: bigint;
  usedTxs: bigint;
  maxValue: bigint;
  usedValue: bigint;
  remainingBlocks: bigint;
  remainingTxs: bigint;
  remainingValue: bigint;
  nativeOnly: boolean;
  allowedTargets: string[];
}
const big = (x: unknown): bigint =>
  x === undefined || x === null || x === "" ? 0n : BigInt(x as string | number);
export async function fetchWindow(rest: RestPool, qor1: string): Promise<WindowRecord> {
  const r = await rest.get<Record<string, unknown>>(`/qorechain/pqc/v1/evm_window/${qor1}`);
  return {
    found: Boolean(r["found"]),
    live: Boolean(r["live"]),
    openedHeight: big(r["opened_height"]),
    expiryHeight: big(r["expiry_height"]),
    maxTxs: big(r["max_txs"]),
    usedTxs: big(r["used_txs"]),
    maxValue: big(r["max_value"]),
    usedValue: big(r["used_value"]),
    remainingBlocks: big(r["remaining_blocks"]),
    remainingTxs: big(r["remaining_txs"]),
    remainingValue: big(r["remaining_value"]),
    nativeOnly: Boolean(r["native_only"]),
    allowedTargets: ((r["allowed_targets"] as string[] | undefined) ?? []).map((a) => a.toLowerCase()),
  };
}

export async function fetchBalanceUqor(rest: RestPool, qor1: string): Promise<bigint> {
  const r = await rest.get<{ balances: { denom: string; amount: string }[] }>(
    `/cosmos/bank/v1beta1/balances/${qor1}`,
  );
  return big(r.balances.find((b) => b.denom === "uqor")?.amount);
}
export async function latestHeight(rest: RestPool): Promise<{ height: bigint; chainId: string }> {
  const r = await rest.get<{ block: { header: { height: string; chain_id: string } } }>(
    "/cosmos/base/tendermint/v1beta1/blocks/latest",
  );
  return { height: BigInt(r.block.header.height), chainId: r.block.header.chain_id };
}
