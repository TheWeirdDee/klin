// EVM clients for the two diana node sets, and typed registry reads.
import { createPublicClient, defineChain, http, type Address, type PublicClient } from "viem";
import { registryAbi } from "./registry-abi.js";

export const dianaChain = (rpcUrls: string[], id = 9800) =>
  defineChain({
    id,
    name: "QoreChain Diana",
    nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
    rpcUrls: { default: { http: rpcUrls } },
  });

export function makeClients(urls: string[], evmChainId = 9800): PublicClient[] {
  return urls.map((u) =>
    createPublicClient({
      chain: dianaChain([u], evmChainId),
      cacheTime: 0,
      transport: http(u, { timeout: 15000, retryCount: 1 }),
    }),
  );
}

export interface FleetRecord {
  exists: boolean;
  name: string;
  setVersion: number;
  latestReadyCounter: number;
  paused: boolean;
  pauseSeq: number;
  epoch: number;
  deviceCount: number;
}
export interface SetRecord {
  version: number;
  threshold: number;
  members: Address[];
  keyHashes: `0x${string}`[];
  beaconKeyHash: `0x${string}`;
  dataHash: `0x${string}`;
}
export interface ReleaseRecord {
  setVersion: number;
  project: string;
  version: string;
  imageSha256: `0x${string}`;
  imageSize: number;
  isSealed: boolean;
  payloadSha256: `0x${string}`;
  epoch: number;
  approvalBitmap: number;
  approvals: number;
  status: number;
}
export const RELEASE_STATUS = ["None", "Proposed", "Ready", "Revoked"] as const;

export class Registry {
  constructor(
    public readonly address: Address,
    public readonly client: PublicClient,
  ) {}
  private read<T>(functionName: string, args: readonly unknown[], blockNumber?: bigint): Promise<T> {
    return this.client.readContract({
      address: this.address,
      abi: registryAbi,
      functionName: functionName as never,
      args: args as never,
      blockNumber,
    }) as Promise<T>;
  }
  chainId(): Promise<string> {
    return this.read<string>("chainId", []);
  }
  getFleet(fleet: `0x${string}`, block?: bigint): Promise<FleetRecord> {
    return this.read("getFleet", [fleet], block);
  }
  getSet(fleet: `0x${string}`, version: number, block?: bigint): Promise<SetRecord> {
    return this.read("getSet", [fleet, version], block);
  }
  getRelease(fleet: `0x${string}`, counter: number, block?: bigint): Promise<ReleaseRecord> {
    return this.read("getRelease", [fleet, counter], block);
  }
  getRevoked(fleet: `0x${string}`, block?: bigint): Promise<number[]> {
    return this.read("getRevoked", [fleet], block);
  }
  getDevice(fleet: `0x${string}`, device: Address, block?: bigint) {
    return this.read<{
      enrolled: boolean;
      removed: boolean;
      deviceKeyHash: `0x${string}`;
      kemKeyHash: `0x${string}`;
      enrollSeq: number;
      lastBootSeq: number;
      lastCounter: number;
      lastResult: number;
    }>("getDevice", [fleet, device], block);
  }
  releaseState(fleet: `0x${string}`, counter: number): Promise<readonly [number, boolean]> {
    return this.read("releaseState", [fleet, counter]);
  }
}

/** pqcKeyStatus precompile through eth_call (V-03). */
export async function onChainKeyStatus(
  client: PublicClient,
  addr: Address,
): Promise<{ registered: boolean; algId: number; pubkey: `0x${string}`; proven: boolean }> {
  const { encodeFunctionData, decodeFunctionResult } = await import("viem");
  const abi = [
    {
      type: "function",
      name: "pqcKeyStatus",
      stateMutability: "view",
      inputs: [{ name: "a", type: "address" }],
      outputs: [{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }],
    },
  ] as const;
  const res = await client.call({
    to: "0x0000000000000000000000000000000000000a02",
    data: encodeFunctionData({ abi, functionName: "pqcKeyStatus", args: [addr] }),
  });
  const [registered, algId, pubkey, proven] = decodeFunctionResult({
    abi,
    functionName: "pqcKeyStatus",
    data: res.data ?? "0x",
  });
  return { registered, algId, pubkey, proven };
}
