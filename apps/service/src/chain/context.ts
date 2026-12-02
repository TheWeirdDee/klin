import { privateKeyToAccount } from "viem/accounts";
import type { Address, Hex, PublicClient } from "viem";
import { NativeClient, Registry, RestPool, makeClients } from "@kiln/chain";
import type { Config } from "../config.js";

export interface ChainCtx {
  cfg: Config;
  rest: RestPool;
  clients: PublicClient[]; // [0] primary node set, [1] second node set when configured
  registry: Registry;
  relayer: NativeClient;
  relayerEvm: ReturnType<typeof privateKeyToAccount>;
}

export async function makeChainCtx(cfg: Config): Promise<ChainCtx> {
  const rest = new RestPool(cfg.KILN_REST_URLS);
  const clients = makeClients(cfg.KILN_EVM_RPC_URLS, cfg.KILN_EVM_CHAIN_ID);
  const relayer = await NativeClient.create({
    mnemonic: cfg.KILN_RELAYER_MNEMONIC,
    chainId: cfg.KILN_CHAIN_ID,
    rest,
  });
  return {
    cfg,
    rest,
    clients,
    registry: new Registry(cfg.registry as Address, clients[0]!),
    relayer,
    relayerEvm: privateKeyToAccount(relayer.account.privateKey as Hex),
  };
}
