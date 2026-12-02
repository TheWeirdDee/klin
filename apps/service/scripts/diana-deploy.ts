// Live diana deployment, in resumable steps. Secrets are read from ./.env (../../.env); only public values are printed.
//   tsx scripts/diana-deploy.ts balances   public addresses and balances
//   tsx scripts/diana-deploy.ts register   MsgRegisterPQCKeyV2 with proof of possession for every funded account
//   tsx scripts/diana-deploy.ts deploy     KilnStatements then KilnRegistry under an UNSCOPED window for the deployer, then close it
//   tsx scripts/diana-deploy.ts scope      open the relayer's window scoped to the registry only
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { createPublicClient, createWalletClient, defineChain, http, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  NativeClient,
  RestPool,
  fetchBalanceUqor,
  fetchPqAccount,
  fetchWindow,
  windowMaxValueUqor,
  makeClients,
} from "@kiln/chain";
import { parseEnvFile } from "../src/config.js";

const ROOT = resolve(import.meta.dirname, "../../..");
const envFile = resolve(process.env["KILN_ENV_FILE"] ?? `${ROOT}/.env`);
const env = parseEnvFile(readFileSync(envFile, "utf8"));
const CHAIN = env["KILN_CHAIN_ID"] ?? "qorechain-diana";
const rest = new RestPool((env["KILN_REST_URLS"] ?? "").split(","));
const rpcUrls = (env["KILN_EVM_RPC_URLS"] ?? "").split(",");
const ROLES = ["DEPLOYER", "RELAYER", "MAINTAINER_1", "MAINTAINER_2", "MAINTAINER_3"] as const;
const mnemonicVar = (r: string) => (r === "RELAYER" ? "KILN_RELAYER_MNEMONIC" : `KILN_${r}_MNEMONIC`);
const client = async (r: (typeof ROLES)[number]) =>
  NativeClient.create({ mnemonic: env[mnemonicVar(r)]!, chainId: CHAIN, rest });
const qor = (u: bigint) => `${(Number(u) / 1e6).toFixed(6)} QOR`;
const link = (h: string) => `https://explore.qore.network/tx/${h}`;
const evmClient = makeClients(rpcUrls, 9800)[0]!;
const art = (p: string) => JSON.parse(readFileSync(`${ROOT}/contracts/out/${p}`, "utf8"));
const FIXED_LIB = "4b494c4e53544d54000000000000000000000001";
const depFile = `${ROOT}/deployments/diana.json`;
const readDep = (): Record<string, unknown> =>
  existsSync(depFile) ? JSON.parse(readFileSync(depFile, "utf8")) : {};
const saveDep = (d: Record<string, unknown>) => {
  mkdirSync(dirname(depFile), { recursive: true });
  writeFileSync(depFile, JSON.stringify(d, null, 2) + "\n");
};

async function balances() {
  for (const r of ROLES) {
    const c = await client(r);
    const pq = await fetchPqAccount(rest, c.cosmos);
    console.log(
      `${r.padEnd(13)} ${c.cosmos}  ${qor(await fetchBalanceUqor(rest, c.cosmos)).padStart(15)}  pqc key: ${pq.found ? "registered" : "not registered"}`,
    );
  }
}

async function register() {
  const dep = readDep();
  const regs = (dep["pqcKeyRegistrations"] as Record<string, string> | undefined) ?? {};
  for (const r of ROLES) {
    const c = await client(r);
    const bal = await fetchBalanceUqor(rest, c.cosmos);
    if (bal < 100_000n) {
      console.log(`${r}: not funded (${qor(bal)}), skipped`);
      continue;
    }
    const res = await c.registerPqcKey();
    if (res.hash) {
      regs[c.cosmos] = res.hash;
      console.log(`${r}: registered, tx ${res.hash}`);
    } else console.log(`${r}: already registered`);
    saveDep({ ...dep, pqcKeyRegistrations: regs });
  }
}

const GAS_BUMP = 115n;
async function deploy() {
  const dep = readDep();
  if (dep["registry"]) {
    console.log(`already deployed: ${dep["registry"]}`);
    return;
  }
  const c = await client("DEPLOYER");
  if (!(await fetchPqAccount(rest, c.cosmos)).found)
    throw new Error("deployer has no registered ML-DSA key; run register first");
  const acct = privateKeyToAccount(c.account.privateKey as Hex);
  const chain = defineChain({
    id: 9800,
    name: "qorechain-diana",
    nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
    rpcUrls: { default: { http: rpcUrls } },
  });
  const wallet = createWalletClient({ account: acct, chain, transport: http(rpcUrls[0]) });
  const pub = createPublicClient({ chain, transport: http(rpcUrls[0]), cacheTime: 0 });
  const gasPrice = await pub.getGasPrice();
  const maxFee = (gasPrice * 125n) / 100n;
  const lib = art("KilnStatements.sol/KilnStatements.json"),
    reg = art("KilnRegistry.sol/KilnRegistry.json");
  const libCode = lib.bytecode.object as Hex;
  const libGas =
    ((await pub.estimateGas({ account: acct.address, data: libCode }).catch(() => 3_200_000n)) * GAS_BUMP) /
    100n;
  // the registry's estimate needs the library address; use the fixed one for sizing only, the real one is substituted below
  const regSizing = reg.bytecode.object as string;
  const regGas = (5_200_000n * GAS_BUMP) / 100n;
  void regSizing;
  const gasLimit = libGas > regGas ? libGas : regGas;
  const maxTxs = 3;
  const maxValue = windowMaxValueUqor(maxTxs, gasLimit, maxFee);
  console.log(
    `gas price ${gasPrice} wei, max fee ${maxFee}, per-tx gas cap ${gasLimit}, window cap ${qor(maxValue)}`,
  );
  const bal = await fetchBalanceUqor(rest, c.cosmos);
  if (bal < maxValue + 300_000n)
    throw new Error(`deployer balance ${qor(bal)} is below the window cap ${qor(maxValue)} plus fees`);

  const open = await c.openWindow({ blocks: 400, maxTxs, maxValueUqor: maxValue }); // no allowedTargets: UNSCOPED
  console.log(`unscoped window opened: ${open.hash} (height ${open.height})`);
  const w = await fetchWindow(rest, c.cosmos);
  if (!w.live || w.allowedTargets.length !== 0 || w.nativeOnly)
    throw new Error(
      `window is not live and unscoped: ${JSON.stringify({ live: w.live, targets: w.allowedTargets, nativeOnly: w.nativeOnly })}`,
    );
  const out: Record<string, unknown> = { ...dep, windowOpenTx: open.hash };
  try {
    const libTx = await wallet.sendTransaction({
      data: libCode,
      gas: libGas,
      maxFeePerGas: maxFee,
      maxPriorityFeePerGas: 0n,
      account: acct,
      chain,
    });
    const libRc = await pub.waitForTransactionReceipt({ hash: libTx, timeout: 120_000 });
    if (libRc.status !== "success" || !libRc.contractAddress)
      throw new Error(`KilnStatements deployment failed: ${libTx}`);
    const libAddr = libRc.contractAddress as Address;
    console.log(`KilnStatements ${libAddr}  tx ${libTx}  block ${libRc.blockNumber}`);
    Object.assign(out, {
      statements: libAddr,
      statementsTx: libTx,
      statementsBlock: Number(libRc.blockNumber),
    });
    saveDep(out);

    const link = (hex: string) =>
      ("0x" + hex.replace(/^0x/, "").split(FIXED_LIB).join(libAddr.slice(2).toLowerCase())) as Hex;
    const initcode = link(reg.bytecode.object);
    const { encodeDeployData } = await import("viem");
    const data = encodeDeployData({ abi: reg.abi, bytecode: initcode, args: [CHAIN] });
    const est = await pub.estimateGas({ account: acct.address, data }).catch(() => regGas);
    const gas = (est * GAS_BUMP) / 100n;
    if (gas > gasLimit) throw new Error(`registry needs ${gas} gas, above the window sizing ${gasLimit}`);
    const regTx = await wallet.sendTransaction({
      data,
      gas,
      maxFeePerGas: maxFee,
      maxPriorityFeePerGas: 0n,
      account: acct,
      chain,
    });
    const regRc = await pub.waitForTransactionReceipt({ hash: regTx, timeout: 120_000 });
    if (regRc.status !== "success" || !regRc.contractAddress)
      throw new Error(`KilnRegistry deployment failed: ${regTx}`);
    const regAddr = regRc.contractAddress as Address;
    // verify what is on chain: runtime code must equal the compiled runtime with the real library address, and chainId() must match
    const onchain = (await pub.getCode({ address: regAddr })) ?? "0x";
    const want = link(reg.deployedBytecode.object);
    if (onchain.toLowerCase() !== want.toLowerCase())
      throw new Error("deployed runtime code differs from the compiled, linked runtime");
    const cid = await pub.readContract({ address: regAddr, abi: reg.abi, functionName: "chainId" });
    if (cid !== CHAIN) throw new Error(`registry chainId() is ${String(cid)}`);
    console.log(
      `KilnRegistry ${regAddr}  tx ${regTx}  block ${regRc.blockNumber}  (runtime code verified, chainId() = ${String(cid)})`,
    );
    Object.assign(out, { registry: regAddr, registryTx: regTx, registryBlock: Number(regRc.blockNumber) });
  } finally {
    const closed = await c.closeWindow().catch((e: unknown) => {
      console.error(`CLOSE FAILED: ${e instanceof Error ? e.message : e}`);
      return null;
    });
    if (closed) {
      console.log(`unscoped window closed: ${closed.hash}`);
      out["windowCloseTx"] = closed.hash;
    }
    Object.assign(out, {
      chain: CHAIN,
      evmChainId: 9800,
      deployer: c.cosmos,
      deployerEvm: c.evm,
      linkedLibrary: "KilnStatements",
      deployedAt: new Date().toISOString(),
    });
    saveDep(out);
  }
}

async function scope() {
  const dep = readDep();
  const registry = String(dep["registry"] ?? "").toLowerCase();
  if (!registry) throw new Error("no registry in deployments/diana.json");
  const c = await client("RELAYER");
  const gasPrice = await evmClient.getGasPrice();
  const maxValue = windowMaxValueUqor(20, 1_500_000n, (gasPrice * 125n) / 100n);
  const bal = await fetchBalanceUqor(rest, c.cosmos);
  if (bal < maxValue + 300_000n)
    throw new Error(`relayer balance ${qor(bal)} is below the window cap ${qor(maxValue)} plus fees`);
  const res = await c.openWindow({
    blocks: Number(env["KILN_WINDOW_BLOCKS"] ?? 600),
    maxTxs: Number(env["KILN_WINDOW_MAX_TXS"] ?? 20),
    maxValueUqor: maxValue,
    allowedTargets: [registry],
  });
  const w = await fetchWindow(rest, c.cosmos);
  if (!w.live || w.nativeOnly || w.allowedTargets.length !== 1 || w.allowedTargets[0] !== registry)
    throw new Error("relayer window is not scoped to exactly the registry");
  console.log(`relayer window scoped to ${registry}: ${res.hash} (cap ${qor(maxValue)})`);
  saveDep({
    ...dep,
    relayer: c.cosmos,
    relayerEvm: c.evm,
    relayerWindowTx: res.hash,
    relayerWindowHeight: Number(res.height),
  });
}

const cmd = process.argv[2];
const steps: Record<string, () => Promise<void>> = { balances, register, deploy, scope };
if (!cmd || !steps[cmd]) {
  console.error("usage: balances | register | deploy | scope");
  process.exit(2);
}
steps[cmd]!().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
void link;
void http;
