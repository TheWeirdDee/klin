// Encrypted local maintainer keys: scrypt + AES-256-GCM in ~/.kiln/keys/<name>.json (mode 0600). Mnemonics are read only
// from environment variables (never from flags) and are never written in the clear.
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const keyDir = () =>
  process.env["KILN_HOME"] ? join(process.env["KILN_HOME"], "keys") : join(homedir(), ".kiln", "keys");

export interface StoredKey {
  v: 1;
  name: string;
  address: string;
  salt: string;
  nonce: string;
  tag: string;
  ct: string;
}

export function encryptMnemonic(
  name: string,
  address: string,
  mnemonic: string,
  passphrase: string,
): StoredKey {
  const salt = randomBytes(16),
    nonce = randomBytes(12);
  const key = scryptSync(passphrase, salt, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
  const c = createCipheriv("aes-256-gcm", key, nonce);
  const ct = Buffer.concat([c.update(mnemonic, "utf8"), c.final()]);
  return {
    v: 1,
    name,
    address,
    salt: salt.toString("hex"),
    nonce: nonce.toString("hex"),
    tag: c.getAuthTag().toString("hex"),
    ct: ct.toString("hex"),
  };
}

export function decryptMnemonic(k: StoredKey, passphrase: string): string {
  const key = scryptSync(passphrase, Buffer.from(k.salt, "hex"), 32, {
    N: 2 ** 15,
    r: 8,
    p: 1,
    maxmem: 128 * 1024 * 1024,
  });
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(k.nonce, "hex"));
  d.setAuthTag(Buffer.from(k.tag, "hex"));
  try {
    return Buffer.concat([d.update(Buffer.from(k.ct, "hex")), d.final()]).toString("utf8");
  } catch {
    throw new Error("Wrong passphrase, or the key file was modified.");
  }
}

export function saveKey(k: StoredKey): string {
  const dir = keyDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, `${k.name}.json`);
  if (existsSync(path)) throw new Error(`A key named "${k.name}" already exists at ${path}.`);
  writeFileSync(path, JSON.stringify(k, null, 2), { mode: 0o600 });
  chmodSync(path, 0o600);
  return path;
}
export function loadKey(name: string): StoredKey {
  const path = join(keyDir(), `${name}.json`);
  if (!existsSync(path))
    throw new Error(`No key named "${name}" in ${keyDir()}. Create one with: kiln keys new ${name}`);
  return JSON.parse(readFileSync(path, "utf8"));
}
export const listKeys = (): string[] =>
  existsSync(keyDir())
    ? readdirSync(keyDir())
        .filter((f) => f.endsWith(".json"))
        .map((f) => f.slice(0, -5))
    : [];
