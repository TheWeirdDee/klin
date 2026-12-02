// Native-lane (Cosmos) transactions for unified eth-native accounts: hybrid ML-DSA-87 signing, key registration with
// proof of possession, EVM windows, KEM key registration, key rotation. Uses @qorechain/sdk primitives.
import {
  EthNativeSigner,
  deriveUnifiedAccount,
  openEvmWindowMsg,
  closeEvmWindowMsg,
  pqcMsg,
  signProofOfPossession,
  type UnifiedAccount,
} from "@qorechain/sdk";
import type { EncodeObject } from "@cosmjs/proto-signing";
import { RestPool, fetchPqAccount } from "./rest.js";

export interface TxResult {
  hash: string;
  height: bigint;
  code: number;
  rawLog: string;
  gasUsed?: bigint;
}
export class TxFailed extends Error {
  constructor(public readonly result: { hash?: string; code: number; rawLog: string }) {
    super(`transaction failed (code ${result.code}): ${result.rawLog.slice(0, 300)}`);
    this.name = "TxFailed";
  }
}
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");

export class NativeClient {
  private constructor(
    public readonly account: UnifiedAccount,
    public readonly chainId: string,
    public readonly rest: RestPool,
    private gasPrice: number,
  ) {}
  get cosmos(): string {
    return this.account.cosmos;
  }
  get evm(): string {
    return this.account.evm;
  }

  static async create(opts: {
    mnemonic: string;
    chainId: string;
    rest: RestPool;
    index?: number;
    gasPriceUqor?: number;
  }): Promise<NativeClient> {
    const acct = await deriveUnifiedAccount(opts.mnemonic, opts.index ?? 0);
    return new NativeClient(acct, opts.chainId, opts.rest, opts.gasPriceUqor ?? 0.1);
  }

  async sequence(): Promise<{ accountNumber: bigint; sequence: bigint }> {
    const r = await this.rest.get<{ account: Record<string, unknown> }>(
      `/cosmos/auth/v1beta1/accounts/${this.cosmos}`,
    );
    const a = r.account;
    const base =
      (a["base_account"] as Record<string, unknown> | undefined) ??
      (a["base_vesting_account"] as { base_account?: Record<string, unknown> } | undefined)?.base_account ??
      a;
    return {
      accountNumber: BigInt(String(base["account_number"] ?? "0")),
      sequence: BigInt(String(base["sequence"] ?? "0")),
    };
  }

  /** Sign (hybrid unless `classical`) and broadcast; waits for inclusion. Throws TxFailed on a non-zero code. */
  async send(
    messages: EncodeObject[],
    opts: { gas?: number; memo?: string; classical?: boolean } = {},
  ): Promise<TxResult> {
    const gas = opts.gas ?? 600000;
    const signer = new EthNativeSigner(this.account, {
      signMode: opts.classical ? "classical" : "hybrid",
      rest: this.rest.urls[0],
    });
    const { accountNumber, sequence } = await this.sequence();
    const signBytesVersion = opts.classical ? undefined : await signer.resolveSignBytesVersion(this.chainId);
    const signed = signer.sign({
      chainId: this.chainId,
      accountNumber,
      sequence,
      messages,
      fee: { amount: [{ denom: "uqor", amount: String(Math.ceil(gas * this.gasPrice)) }], gas: String(gas) },
      memo: opts.memo ?? "",
      ...(signBytesVersion ? { signBytesVersion } : {}),
    });
    const res = await this.rest.post<{ tx_response: { code: number; txhash: string; raw_log: string } }>(
      "/cosmos/tx/v1beta1/txs",
      {
        tx_bytes: b64(signed.txRawBytes),
        mode: "BROADCAST_MODE_SYNC",
      },
    );
    const { code, txhash, raw_log } = res.tx_response;
    if (code !== 0) throw new TxFailed({ hash: txhash, code, rawLog: raw_log });
    return this.waitForTx(txhash);
  }

  async waitForTx(hash: string, timeoutMs = 45000): Promise<TxResult> {
    const start = Date.now();
    for (;;) {
      try {
        const r = await this.rest.get<{
          tx_response: { code: number; height: string; raw_log: string; gas_used?: string };
        }>(`/cosmos/tx/v1beta1/txs/${hash}`);
        const t = r.tx_response;
        if (t.code !== 0) throw new TxFailed({ hash, code: t.code, rawLog: t.raw_log });
        return {
          hash,
          height: BigInt(t.height),
          code: 0,
          rawLog: t.raw_log,
          gasUsed: t.gas_used ? BigInt(t.gas_used) : undefined,
        };
      } catch (e) {
        if (e instanceof TxFailed) throw e;
        if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for transaction ${hash}`);
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  }

  bankSend(to: string, uqor: bigint): Promise<TxResult> {
    return this.send(
      [
        {
          typeUrl: "/cosmos.bank.v1beta1.MsgSend",
          value: {
            fromAddress: this.cosmos,
            toAddress: to,
            amount: [{ denom: "uqor", amount: uqor.toString() }],
          },
        },
      ],
      { gas: 300000 },
    );
  }

  /** First transaction of an account: MsgRegisterPQCKeyV2 with proof of possession, signed classically (bootstrap path). */
  async registerPqcKey(): Promise<{ hash?: string; already: boolean }> {
    const st = await fetchPqAccount(this.rest, this.cosmos);
    if (st.found) {
      const onChain = st.publicKeyBase64 ? Buffer.from(st.publicKeyBase64, "base64") : undefined;
      if (onChain && Buffer.compare(onChain, Buffer.from(this.account.pqc.publicKey)) !== 0)
        throw new Error("a different post-quantum key is already registered for this account");
      return { already: true };
    }
    const proof = signProofOfPossession({
      chainId: this.chainId,
      account: this.cosmos,
      keypair: this.account.pqc,
    });
    const pub = Buffer.from(this.account.publicKey.replace(/^0x/, ""), "hex");
    const msg = pqcMsg.registerPqcKeyV2({
      sender: this.cosmos,
      publicKey: this.account.pqc.publicKey,
      algorithmId: 1,
      ecdsaPubkey: pub,
      keyType: "hybrid",
      proofOfPossession: proof,
    });
    const r = await this.send([msg], { classical: true, gas: 600000 });
    return { hash: r.hash, already: false };
  }

  openWindow(p: {
    blocks: number;
    maxTxs: number;
    maxValueUqor: bigint;
    allowedTargets?: string[];
    nativeOnly?: boolean;
  }): Promise<TxResult> {
    const msg = openEvmWindowMsg({
      sender: this.cosmos,
      blocks: p.blocks,
      maxTxs: p.maxTxs,
      maxValue: p.maxValueUqor.toString(),
      ...(p.allowedTargets ? { allowedTargets: p.allowedTargets } : {}),
      ...(p.nativeOnly !== undefined ? { nativeOnly: p.nativeOnly } : {}),
    });
    return this.send([msg], { gas: 600000 });
  }
  closeWindow(): Promise<TxResult> {
    return this.send([closeEvmWindowMsg(this.cosmos)], { gas: 600000 });
  }
  registerKemKey(publicKey: Uint8Array): Promise<TxResult> {
    return this.send([pqcMsg.registerKemKey({ sender: this.cosmos, algorithmId: 2, publicKey })], {
      gas: 600000,
    });
  }
}
