// Generates the testnet-only accounts for the live diana run and writes their secrets to ./.env (gitignored, mode 600).
// Prints public addresses only. Refuses to overwrite an existing .env so funded accounts can never be lost by re-running.
import { existsSync, writeFileSync, chmodSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { deriveUnifiedAccount } from "@qorechain/sdk";

const target = resolve(process.env["KILN_ENV_FILE"] ?? "../../.env");
if (existsSync(target)) {
  console.error(`${target} already exists; refusing to overwrite it.`);
  process.exit(2);
}

const roles = ["DEPLOYER", "RELAYER", "MAINTAINER_1", "MAINTAINER_2", "MAINTAINER_3"] as const;
const hex = (n: number) => randomBytes(n).toString("hex");
const lines: string[] = [
  "# Kiln diana run. Testnet-only secrets. Never commit this file.",
  "KILN_CHAIN_ID=qorechain-diana",
  "KILN_EVM_CHAIN_ID=9800",
  "KILN_REST_URLS=https://api-testnet.qore.host,https://api-testnet-2.qore.host",
  "KILN_EVM_RPC_URLS=https://evm-testnet.qore.host,https://evm-testnet-2.qore.host",
  "KILN_RPC_URLS=https://rpc-testnet.qore.host,https://rpc-testnet-2.qore.host",
  "KILN_REGISTRY_ADDRESS=0x0000000000000000000000000000000000000000",
  "KILN_REGISTRY_DEPLOY_BLOCK=0",
];
const out: Record<string, { cosmos: string; evm: string }> = {};
for (const r of roles) {
  const m = generateMnemonic(wordlist, 256);
  const a = await deriveUnifiedAccount(m, 0);
  out[r] = { cosmos: a.cosmos, evm: a.evm };
  lines.push(
    r === "RELAYER"
      ? `KILN_RELAYER_MNEMONIC=${m}`
      : r === "DEPLOYER"
        ? `KILN_DEPLOYER_MNEMONIC=${m}`
        : `KILN_${r}_MNEMONIC=${m}`,
  );
}
lines.push(
  `KILN_BEACON_SEED_HEX=${hex(32)}`,
  `KILN_EPOCH_MASTER_SEED_HEX=${hex(32)}`,
  `KILN_SESSION_SECRET=${hex(32)}`,
  "KILN_PUBLIC_URL=http://localhost:5173",
  "KILN_DATA_DIR=./data",
  "KILN_WINDOW_BLOCKS=600",
  "KILN_WINDOW_MAX_TXS=20",
  "KILN_BEACON_INTERVAL_SEC=600",
  "KILN_BEACON_TTL_SEC=21600",
  "KILN_KEY_CHECK_INTERVAL_SEC=60",
  "KILN_LOG_LEVEL=info",
);
writeFileSync(target, lines.join("\n") + "\n", { mode: 0o600 });
chmodSync(target, 0o600);
for (const r of roles) console.log(`${r.padEnd(13)} ${out[r]!.cosmos}   (evm ${out[r]!.evm})`);
