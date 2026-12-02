// Environment validation. Errors name the variable and never print its value.
import { z } from "zod";
import { existsSync, readFileSync } from "node:fs";

const hex32 = z.string().regex(/^[0-9a-fA-F]{64}$/, "must be 64 hex characters (32 bytes)");
const urlList = z
  .string()
  .min(1)
  .transform((s) =>
    s
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean),
  )
  .pipe(z.array(z.string().url()).min(1));

export const ConfigSchema = z.object({
  KILN_CHAIN_ID: z.string().default("qorechain-diana"),
  KILN_EVM_CHAIN_ID: z.coerce.number().int().default(9800),
  KILN_REST_URLS: urlList,
  KILN_EVM_RPC_URLS: urlList,
  KILN_RPC_URLS: urlList.optional(),
  KILN_REGISTRY_ADDRESS: z.string().regex(/^0x[0-9a-fA-F]{40}$/, "must be a 0x address"),
  KILN_REGISTRY_DEPLOY_BLOCK: z.coerce.number().int().nonnegative(),
  KILN_RELAYER_MNEMONIC: z.string().min(20, "must be a BIP-39 mnemonic"),
  KILN_BEACON_SEED_HEX: hex32,
  KILN_EPOCH_MASTER_SEED_HEX: hex32,
  KILN_PUBLIC_URL: z.string().url(),
  KILN_DATA_DIR: z.string().default("./data"),
  KILN_WINDOW_BLOCKS: z.coerce.number().int().min(1).max(17280).default(600),
  KILN_WINDOW_MAX_TXS: z.coerce.number().int().min(1).max(1000).default(20),
  KILN_BEACON_INTERVAL_SEC: z.coerce.number().int().min(5).default(600),
  KILN_BEACON_TTL_SEC: z.coerce
    .number()
    .int()
    .refine((n) => n === 21600, "must be 21600 (fixed by the beacon statement)")
    .default(21600),
  KILN_KEY_CHECK_INTERVAL_SEC: z.coerce.number().int().min(5).default(60),
  KILN_SESSION_SECRET: z.string().min(32, "must be at least 32 characters"),
  KILN_LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
  KILN_PORT: z.coerce.number().int().default(8787),
  KILN_HOST: z.string().default("0.0.0.0"),
  KILN_POLL_MS: z.coerce.number().int().min(200).default(3000),
  KILN_WRITE_RATE_PER_MIN: z.coerce.number().int().min(1).default(6),
  KILN_RATE_ALLOWLIST: z
    .string()
    .default("")
    .transform((v) =>
      v
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
    ),
  KILN_EVIDENCE_PATH: z.string().optional(),
  /** Built console directory (apps/console/dist); when set, the service also serves the console. */
  KILN_CONSOLE_DIR: z.string().optional(),
  KILN_DISABLE_BACKGROUND: z.enum(["0", "1"]).default("0"),
});
export type Config = z.infer<typeof ConfigSchema> & { registry: `0x${string}` };

export class ConfigError extends Error {}

/** Parses KEY=VALUE lines (no interpolation). Used for /run/secrets/kiln.env. */
export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (!m || line.trim().startsWith("#")) continue;
    const raw = m[2]!;
    const q = /^(['"])(.*?)\1(?:\s+#.*)?$/.exec(raw);
    out[m[1]!] = q ? q[2]! : raw.replace(/\s+#.*$/, "");
  }
  return out;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const merged: Record<string, string | undefined> = { ...env };
  const secretFile = env["KILN_SECRETS_FILE"] ?? "/run/secrets/kiln.env";
  if (existsSync(secretFile)) Object.assign(merged, parseEnvFile(readFileSync(secretFile, "utf8")));
  const r = ConfigSchema.safeParse(merged);
  if (!r.success) {
    const lines = r.error.issues.map((i) => `  - ${i.path.join(".")}: ${i.message}`);
    throw new ConfigError(
      `Invalid Kiln configuration:\n${lines.join("\n")}\nSee .env.example. Values are never printed.`,
    );
  }
  return { ...r.data, registry: r.data.KILN_REGISTRY_ADDRESS.toLowerCase() as `0x${string}` };
}
