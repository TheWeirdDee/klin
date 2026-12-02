// A maintainer signer: derives the account and its ML-DSA-87 key from a mnemonic (QoreSign / SDK unified account) and
// signs statements in the QoreX signArbitrary format ("qorechain-msg-v1|chain|data").
import { deriveUnifiedAccount } from "@qorechain/sdk";
import { signMessage, deriveClassicalKey, type MessageSignature } from "@qorechain/qoresign";
import { decryptMnemonic, loadKey } from "./keystore.js";

export class CliError extends Error {
  constructor(
    message: string,
    public exit: 2 | 3 | 4 = 4,
  ) {
    super(message);
    this.name = "CliError";
  }
}

export interface Signer {
  address: string;
  evm: string;
  signStatement(chain: string, data: string): { mldsaSig: string; classical: MessageSignature };
}

export async function signerFromMnemonic(mnemonic: string, chainSigner?: string): Promise<Signer> {
  const acct = await deriveUnifiedAccount(mnemonic);
  const classical = deriveClassicalKey({ mnemonic, type: "eth_secp256k1" });
  void chainSigner;
  return {
    address: acct.cosmos,
    evm: acct.evm,
    signStatement(chain, data) {
      const sig = signMessage({
        chainId: chain,
        signer: acct.cosmos,
        data,
        classicalKey: classical,
        pqKey: acct.pqc,
      });
      if (!sig.pq) throw new CliError("signature has no ML-DSA-87 part");
      return { mldsaSig: sig.pq.signature, classical: sig };
    },
  };
}

/** Resolves the signing key: --mnemonic-env VAR, or --key NAME with the passphrase in KILN_PASSPHRASE. */
export async function resolveSigner(opts: { "mnemonic-env"?: string; key?: string }): Promise<Signer> {
  if (opts["mnemonic-env"]) {
    const m = process.env[opts["mnemonic-env"]];
    if (!m)
      throw new CliError(
        `Environment variable ${opts["mnemonic-env"]} is empty. Mnemonics are read from the environment, never from flags.`,
      );
    return signerFromMnemonic(m.trim());
  }
  const name = opts.key ?? process.env["KILN_KEY"];
  if (!name) throw new CliError("Pass --mnemonic-env <VAR> or --key <name> (passphrase in KILN_PASSPHRASE).");
  const pass = process.env["KILN_PASSPHRASE"];
  if (!pass)
    throw new CliError("Set KILN_PASSPHRASE to unlock the keystore (it is never taken from a flag).");
  return signerFromMnemonic(decryptMnemonic(loadKey(name), pass));
}
