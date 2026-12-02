#!/usr/bin/env -S pnpm exec tsx
// kiln: CLI for CI and maintainers (spec section 19). Exit codes: 0 success, 2 refused by a chain/device rule, 3 network, 4 usage.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { deriveUnifiedAccount } from "@qorechain/sdk";
import { signSiwq, deriveClassicalKey } from "@qorechain/qoresign";
import { parseEspImage, parseStatement, toHex, ImageError } from "@kiln/core";
import { Api, ApiRefused, loadCookie, saveCookie } from "./api.js";
import { CliError, resolveSigner, type Signer } from "./signer.js";
import { encryptMnemonic, listKeys, loadKey, saveKey } from "./keystore.js";
import { runVerify } from "./verify.js";

const HELP = `kiln — quorum-signed OTA releases for ESP32 fleets (QoreChain testnet qorechain-diana)

Usage: kiln [global flags] <command> [args]

Global flags
  --service <url>        Kiln service (default: $KILN_SERVICE or http://localhost:8787)
  --json                 Machine-readable output
  --chain <id>           Chain id (default qorechain-diana)
  --key <name>           Local encrypted key in ~/.kiln/keys (passphrase in $KILN_PASSPHRASE)
  --mnemonic-env <VAR>   Read the signing mnemonic from this environment variable (never from a flag)

Commands
  keys new <name>                           Create a maintainer key; prints the qor1 address and key SHA-256
  keys show [name]                          List keys, or show one key's address and key SHA-256
  login                                     Sign in to the service with a local key (SIWQ)
  fleet create --name N --member A... --threshold K [--sign]
  fleet show <fleet>
  fleet pause <fleet> | fleet resume <fleet>
  set propose <fleet> --member A... --threshold K [--rotate-beacon]
  set sign <fleet> <version>
  release create <bin> --fleet F --counter N [--seal]
  approve <fleet> <counter>
  revoke <fleet> <counter> --reason "..."
  device provision --fleet F --port <serial|tcp:host:port>
  device remove <fleet> <device>
  verify <file>                             Check a statement / manifest / receipt offline (and on chain with --online)
  evidence                                  Run the evidence suite (scripts/evidence.ts)

Exit codes: 0 success, 2 refused by chain/device rule, 3 network, 4 usage.`;

type Flags = Record<string, string | boolean | string[] | undefined>;
const OPTS = {
  service: { type: "string" },
  json: { type: "boolean" },
  chain: { type: "string" },
  key: { type: "string" },
  "mnemonic-env": { type: "string" },
  name: { type: "string" },
  member: { type: "string", multiple: true },
  threshold: { type: "string" },
  sign: { type: "boolean" },
  fleet: { type: "string" },
  counter: { type: "string" },
  seal: { type: "boolean" },
  reason: { type: "string" },
  port: { type: "string" },
  "rotate-beacon": { type: "boolean" },
  online: { type: "boolean" },
  help: { type: "boolean", short: "h" },
} as const;

function emit(json: boolean, human: string, data: unknown): void {
  console.log(json ? JSON.stringify(data) : human);
}

async function doLogin(
  service: string,
  opts: Flags,
): Promise<{ api: Api; signer: Signer; mnemonic: string }> {
  const { mnemonic, signer } = await mnemonicAndSigner(opts);
  const api = new Api(service);
  const n = await api.post<{ message: string }>("/api/v1/auth/nonce", { address: signer.address });
  const acct = await deriveUnifiedAccount(mnemonic);
  const sig = signSiwq({
    message: n.data.message,
    classicalKey: deriveClassicalKey({ mnemonic, type: "eth_secp256k1" }),
    pqKey: acct.pqc,
  });
  const r = await api.post("/api/v1/auth/verify", { message: n.data.message, signature: sig });
  const setCookie = r.headers.get("set-cookie") ?? "";
  const m = /kiln_session=([^;]+)/.exec(setCookie);
  if (!m) throw new CliError("The service accepted the sign-in but sent no session cookie.", 2);
  saveCookie(service, `kiln_session=${m[1]}`);
  return { api: new Api(service, `kiln_session=${m[1]}`), signer, mnemonic };
}

async function mnemonicAndSigner(opts: Flags): Promise<{ mnemonic: string; signer: Signer }> {
  const { decryptMnemonic } = await import("./keystore.js");
  let mnemonic: string;
  if (opts["mnemonic-env"]) {
    mnemonic = (process.env[opts["mnemonic-env"] as string] ?? "").trim();
    if (!mnemonic)
      throw new CliError(
        `Environment variable ${opts["mnemonic-env"]} is empty. Mnemonics are read from the environment, never from flags.`,
      );
  } else {
    const name = (opts.key as string | undefined) ?? process.env["KILN_KEY"];
    if (!name)
      throw new CliError("Pass --mnemonic-env <VAR> or --key <name> (passphrase in KILN_PASSPHRASE).");
    const pass = process.env["KILN_PASSPHRASE"];
    if (!pass)
      throw new CliError("Set KILN_PASSPHRASE to unlock the keystore (it is never taken from a flag).");
    mnemonic = decryptMnemonic(loadKey(name), pass);
  }
  const { signerFromMnemonic } = await import("./signer.js");
  return { mnemonic, signer: await signerFromMnemonic(mnemonic) };
}

async function authed(service: string, opts: Flags): Promise<{ api: Api; signer: Signer }> {
  const { mnemonic, signer } = await mnemonicAndSigner(opts);
  void mnemonic;
  const cookie = loadCookie(service);
  if (cookie) {
    const probe = new Api(service, cookie);
    try {
      const me = await probe.get<{ address: string | null }>("/api/v1/auth/me");
      if (me.address === signer.address) return { api: probe, signer };
    } catch {
      /* sign in again */
    }
  }
  const r = await doLogin(service, opts);
  return { api: r.api, signer };
}

// Shapes of the service responses this CLI reads (apps/service/src/api).
type FleetDraft = { fleet: string; data: string; shareUrl: string };
type FleetView = {
  fleet: string;
  name: string;
  setVersion: number;
  threshold: number;
  paused: boolean;
  members: { address: string; health: string }[];
  releases: { counter: number; status: string }[];
};
type StatementOut = { data: string };
type SignedOp = { job?: number; collected?: number; need?: number };
type SetDraft = { version: number; data: string; need: { old: number; new: number } };
type SetSigProgress = { progress: unknown; complete: boolean };
type Uploaded = { sha256: string };
type ReleaseDraft = { version: string; data: string };
type ReleaseView = { statement: string; threshold: number; status: string; approvals: { state: string }[] };

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: OPTS,
    allowPositionals: true,
    strict: true,
  });
  if (values.help || positionals.length === 0) {
    console.log(HELP);
    return positionals.length === 0 && !values.help ? 4 : 0;
  }
  const v = values as Flags;
  const json = !!v.json;
  const service = ((v.service as string) ?? process.env["KILN_SERVICE"] ?? "http://localhost:8787").replace(
    /\/$/,
    "",
  );
  const chain = (v.chain as string) ?? "qorechain-diana";
  const [cmd, sub, ...rest] = positionals as string[];
  const api = new Api(service);

  switch (cmd) {
    case "keys": {
      if (sub === "new") {
        const name = rest[0];
        if (!name || !/^[A-Za-z0-9._-]{1,32}$/.test(name))
          throw new CliError("Usage: kiln keys new <name>   (letters, numbers, . _ -)");
        const pass = process.env["KILN_PASSPHRASE"];
        if (!pass || pass.length < 8)
          throw new CliError(
            "Set KILN_PASSPHRASE (at least 8 characters) to encrypt the new key. It is never taken from a flag.",
          );
        const mnemonic = generateMnemonic(wordlist, 256);
        const acct = await deriveUnifiedAccount(mnemonic);
        const path = saveKey(encryptMnemonic(name, acct.cosmos, mnemonic, pass));
        emit(
          json,
          `Created key "${name}"\n  address  ${acct.cosmos}\n  0x       ${acct.evm}\n  key hash ${toHex(sha256(acct.pqc.publicKey))}\n  stored   ${path} (encrypted; back up your mnemonic through your own secure process — it cannot be shown again)`,
          { name, address: acct.cosmos, evm: acct.evm, keySha256: toHex(sha256(acct.pqc.publicKey)), path },
        );
        return 0;
      }
      if (sub === "show") {
        if (!rest[0]) {
          const l = listKeys();
          emit(
            json,
            l.length
              ? l.map((n) => `${n}  ${loadKey(n).address}`).join("\n")
              : "No local keys. Create one with: kiln keys new <name>",
            l.map((n) => ({ name: n, address: loadKey(n).address })),
          );
          return 0;
        }
        const k = loadKey(rest[0]);
        emit(json, `${k.name}  ${k.address}`, { name: k.name, address: k.address });
        return 0;
      }
      throw new CliError("Usage: kiln keys new|show");
    }
    case "login": {
      const r = await doLogin(service, v);
      emit(json, `Signed in as ${r.signer.address}`, { address: r.signer.address });
      return 0;
    }
    case "fleet": {
      if (sub === "create") {
        const { api: a, signer } = await authed(service, v);
        const members = (v.member as string[] | undefined) ?? [];
        if (!v.name || members.length < 2 || !v.threshold)
          throw new CliError(
            "Usage: kiln fleet create --name N --member A --member B [--member C] --threshold K [--sign]",
          );
        const d = (
          await a.post<FleetDraft>("/api/v1/fleets/draft", {
            name: v.name,
            members,
            threshold: Number(v.threshold),
          })
        ).data;
        if (v.sign) {
          await a.post(`/api/v1/fleets/${d.fleet}/set-signatures`, {
            version: 1,
            signer: signer.address,
            ...signer.signStatement(chain, d.data),
          });
        }
        emit(
          json,
          `Fleet ${d.fleet} drafted. Each maintainer signs the first set at:\n${d.shareUrl}\n(or: kiln set sign ${d.fleet} 1)`,
          d,
        );
        return 0;
      }
      if (sub === "show") {
        const f = await api.get<FleetView>(`/api/v1/fleets/${rest[0]}`);
        emit(
          json,
          `${f.name} (${f.fleet}) set v${f.setVersion}, quorum ${f.threshold} of ${f.members.length}${f.paused ? " — PAUSED" : ""}\n${f.members.map((m: { address: string; health: string }) => `  ${m.address}  ${m.health}`).join("\n")}\nreleases: ${f.releases.map((r: { counter: number; status: string }) => `#${r.counter} ${r.status}`).join(", ") || "none"}`,
          f,
        );
        return 0;
      }
      if (sub === "pause" || sub === "resume") {
        const { api: a, signer } = await authed(service, v);
        const st = (await a.post<StatementOut>(`/api/v1/fleets/${rest[0]}/statements`, { kind: sub })).data;
        const r = (
          await a.post<SignedOp>(`/api/v1/fleets/${rest[0]}/${sub}`, {
            signer: signer.address,
            mldsaSig: signer.signStatement(chain, st.data).mldsaSig,
          })
        ).data;
        if (r.job) await a.waitJob(r.job);
        emit(
          json,
          r.job
            ? `Signed with ${signer.address}. Fleet ${sub === "pause" ? "paused" : "resumed"}.`
            : `Signed with ${signer.address}. Sent. Signatures ${r.collected}/${r.need}.`,
          r,
        );
        return 0;
      }
      throw new CliError("Usage: kiln fleet create|show|pause|resume");
    }
    case "set": {
      const { api: a, signer } = await authed(service, v);
      if (sub === "propose") {
        const fleet = rest[0];
        const members = (v.member as string[] | undefined) ?? [];
        if (!fleet || members.length < 2 || !v.threshold)
          throw new CliError("Usage: kiln set propose <fleet> --member A --member B ... --threshold K");
        const d = (
          await a.post<SetDraft>(`/api/v1/fleets/${fleet}/set-drafts`, {
            members,
            threshold: Number(v.threshold),
            rotateBeaconKey: !!v["rotate-beacon"],
          })
        ).data;
        emit(
          json,
          `Set v${d.version} drafted. Needs ${d.need.old} signatures from the current set and ${d.need.new} from the new set.\nSign: kiln set sign ${fleet} ${d.version}`,
          d,
        );
        return 0;
      }
      if (sub === "sign") {
        const [fleet, version] = rest;
        if (!fleet || !version) throw new CliError("Usage: kiln set sign <fleet> <version>");
        const d = await a.get<SetDraft>(`/api/v1/fleets/${fleet}/draft`);
        if (d.version !== Number(version))
          throw new CliError(`The pending set is v${d.version}, not v${version}.`);
        const r = (
          await a.post<SetSigProgress>(`/api/v1/fleets/${fleet}/set-signatures`, {
            version: Number(version),
            signer: signer.address,
            ...signer.signStatement(chain, d.data),
          })
        ).data;
        emit(
          json,
          `Signed with ${signer.address}. Progress: ${JSON.stringify(r.progress)}${r.complete ? "\nComplete. Relay it with: kiln fleet create " + fleet + " (genesis) or the console." : ""}`,
          r,
        );
        return 0;
      }
      throw new CliError("Usage: kiln set propose|sign");
    }
    case "release": {
      if (sub !== "create")
        throw new CliError("Usage: kiln release create <bin> --fleet F --counter N [--seal]");
      const [file] = rest;
      if (!file || !v.fleet || !v.counter)
        throw new CliError("Usage: kiln release create <bin> --fleet F --counter N [--seal]");
      const bytes = new Uint8Array(readFileSync(file));
      let info;
      try {
        info = parseEspImage(bytes);
      } catch (e) {
        if (e instanceof ImageError) throw new CliError(e.message, 2);
        throw e;
      }
      if (info.target !== "esp32c3")
        throw new CliError(`This image is for ${info.target}; this fleet runs esp32c3.`, 2);
      const { api: a, signer } = await authed(service, v);
      const up = await a.upload<Uploaded>(
        `/api/v1/fleets/${v.fleet}/artifacts`,
        file.split("/").pop() ?? "app.bin",
        bytes,
      );
      const d = (
        await a.post<ReleaseDraft>(`/api/v1/fleets/${v.fleet}/releases/draft`, {
          artifactSha256: up.sha256,
          counter: Number(v.counter),
          sealed: !!v.seal,
        })
      ).data;
      const r = (
        await a.post<SignedOp>(`/api/v1/fleets/${v.fleet}/releases/${v.counter}/approvals`, {
          signer: signer.address,
          ...signer.signStatement(chain, d.data),
        })
      ).data;
      const j = r.job ? await a.waitJob(r.job) : undefined;
      emit(
        json,
        `Release ${d.version} (counter ${v.counter}) proposed. Approvals 1/${(await a.get<FleetView>(`/api/v1/fleets/${v.fleet}`)).threshold}. Share: ${service.replace(/\/$/, "")}/approve/${v.fleet}/${v.counter}${j?.links ? `\n${j.links.explorer}` : ""}`,
        { ...d, job: r.job, tx: j?.tx },
      );
      return 0;
    }
    case "approve": {
      const [fleet, counter] = [sub, rest[0]];
      if (!fleet || !counter) throw new CliError("Usage: kiln approve <fleet> <counter>");
      const { api: a, signer } = await authed(service, v);
      const rel = await a.get<ReleaseView>(`/api/v1/fleets/${fleet}/releases/${counter}`);
      const r = (
        await a.post<SignedOp>(`/api/v1/fleets/${fleet}/releases/${counter}/approvals`, {
          signer: signer.address,
          ...signer.signStatement(chain, rel.statement),
        })
      ).data;
      const j = r.job ? await a.waitJob(r.job) : undefined;
      const after = await a.get<ReleaseView>(`/api/v1/fleets/${fleet}/releases/${counter}`);
      emit(
        json,
        `Signed with ${signer.address}. Sent. Approvals ${after.approvals.filter((x: { state: string }) => x.state === "onchain").length}/${after.threshold}.${j?.links ? `\n${j.links.explorer}` : ""}`,
        { ...r, status: after.status },
      );
      return 0;
    }
    case "revoke": {
      const [fleet, counter] = [sub, rest[0]];
      if (!fleet || !counter || !v.reason)
        throw new CliError('Usage: kiln revoke <fleet> <counter> --reason "text"');
      const { api: a, signer } = await authed(service, v);
      const st = (
        await a.post<StatementOut>(`/api/v1/fleets/${fleet}/statements`, {
          kind: "revoke",
          counter: Number(counter),
          reason: v.reason,
        })
      ).data;
      const r = (
        await a.post<SignedOp>(`/api/v1/fleets/${fleet}/releases/${counter}/revoke`, {
          signer: signer.address,
          mldsaSig: signer.signStatement(chain, st.data).mldsaSig,
          reason: v.reason,
        })
      ).data;
      if (r.job) await a.waitJob(r.job);
      emit(
        json,
        `Signed with ${signer.address}. ${r.job ? "Revoked." : `Signatures ${r.collected}/${r.need}.`}`,
        r,
      );
      return 0;
    }
    case "device": {
      if (sub === "remove") {
        const [fleet, device] = rest;
        if (!fleet || !device) throw new CliError("Usage: kiln device remove <fleet> <device>");
        const { api: a, signer } = await authed(service, v);
        const st = (
          await a.post<StatementOut>(`/api/v1/fleets/${fleet}/statements`, { kind: "remove", device })
        ).data;
        const r = (
          await a.post<SignedOp>(`/api/v1/fleets/${fleet}/devices/${device}/remove`, {
            signer: signer.address,
            mldsaSig: signer.signStatement(chain, st.data).mldsaSig,
          })
        ).data;
        if (r.job) await a.waitJob(r.job);
        emit(
          json,
          `Signed with ${signer.address}. ${r.job ? "Device removed; the sealing epoch rotated." : `Signatures ${r.collected}/${r.need}.`}`,
          r,
        );
        return 0;
      }
      if (sub === "provision") {
        throw new CliError(
          "Device provisioning drives the device over UART/TCP; see docs/RUNBOOK.md (provisioning needs the identity firmware profile, which this build does not enable).",
          4,
        );
      }
      throw new CliError("Usage: kiln device provision|remove");
    }
    case "verify": {
      if (!sub) throw new CliError("Usage: kiln verify <file>");
      const r = await runVerify(readFileSync(sub, "utf8"), {
        chain,
        rest: process.env["KILN_REST"] ?? "https://api-testnet.qore.host",
        online: !!v.online,
      });
      emit(json, r.ok ? `Valid — ${r.summary}` : `Not valid — ${r.reason}`, r);
      return r.ok ? 0 : 2;
    }
    case "evidence":
      throw new CliError(
        "Run the evidence suite with: pnpm evidence (needs funded testnet keys; see docs/EVIDENCE.md).",
        4,
      );
    default:
      console.error(HELP);
      return 4;
  }
}

main(process.argv.slice(2)).then(
  (c) => process.exit(c),
  (e: unknown) => {
    if (e instanceof ApiRefused) {
      console.error(`Refused: ${e.message} (${e.error.code})`);
      process.exit(2);
    }
    if (e instanceof CliError) {
      console.error(e.message);
      process.exit(e.exit);
    }
    if (
      e &&
      typeof e === "object" &&
      "code" in e &&
      (e as { code: string }).code === "ERR_PARSE_ARGS_UNKNOWN_OPTION"
    ) {
      console.error(`${String((e as { message?: string }).message)}\nRun kiln --help.`);
      process.exit(4);
    }
    console.error(
      `Something went wrong: ${(e as Error).message}. Code ${(e as { code?: string }).code ?? "ERR"}`,
    );
    process.exit(1);
  },
);
void parseStatement;
void resolveSigner;
