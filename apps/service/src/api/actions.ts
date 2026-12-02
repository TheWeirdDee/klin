// Signature collection for actions that need a quorum (revoke, resume, device removal, set updates...).
import { and, eq } from "drizzle-orm";
import { messagePqSignBytes, pqVerify } from "@qorechain/qoresign";
import { encodeFunctionData, type Hex } from "viem";
import { registryAbi } from "@kiln/chain";
import type { Services } from "../app.js";
import { actionSignatures, setMembers } from "../db/schema.js";
import { HttpError, addr0x } from "./util.js";
import { memberIndex } from "./helpers.js";

export function verifySig(chain: string, data: string, sigB64: string, pk: Uint8Array): boolean {
  const sig = Buffer.from(sigB64, "base64");
  if (sig.length !== 4627 || pk.length !== 2592) return false;
  return pqVerify(pk, messagePqSignBytes(chain, data), sig);
}

export interface Collected {
  idx: number;
  count: number;
  sigs: { idx: number; sig: Buffer; address: string }[];
}

/** Verifies and stores one member signature for an action statement; returns everything collected so far. */
export function collect(
  s: Services,
  p: {
    fleet: string;
    kind: string;
    subject: string;
    setVersion: number;
    data: string;
    signer: string;
    sigB64: string;
  },
): Collected {
  const members = s.db
    .select()
    .from(setMembers)
    .where(and(eq(setMembers.fleet, p.fleet), eq(setMembers.version, p.setVersion)))
    .all()
    .sort((a, b) => a.idx - b.idx);
  const idx = memberIndex(members, p.signer);
  if (idx < 0)
    throw new HttpError(
      403,
      "NOT_A_MAINTAINER",
      "This signature is from an account that is not a maintainer of the fleet.",
    );
  const m = members[idx]!;
  if (m.pubkey.length !== 2592)
    throw new HttpError(
      409,
      "KEY_UNKNOWN",
      "The service does not have this maintainer's key yet. Try again in a moment.",
    );
  if (!verifySig(s.cfg.KILN_CHAIN_ID, p.data, p.sigB64, m.pubkey))
    throw new HttpError(
      400,
      "BAD_SIGNATURE",
      "Signature invalid — ask them to sign again. It must cover the exact statement text.",
    );
  s.db
    .insert(actionSignatures)
    .values({
      fleet: p.fleet,
      kind: p.kind,
      subject: p.subject,
      setVersion: p.setVersion,
      memberIdx: idx,
      address: m.address,
      mldsaSig: Buffer.from(p.sigB64, "base64"),
      data: p.data,
      createdAt: s.now(),
    })
    .onConflictDoNothing()
    .run();
  const all = s.db
    .select()
    .from(actionSignatures)
    .where(
      and(
        eq(actionSignatures.fleet, p.fleet),
        eq(actionSignatures.kind, p.kind),
        eq(actionSignatures.subject, p.subject),
        eq(actionSignatures.setVersion, p.setVersion),
      ),
    )
    .all()
    .filter((r) => r.data === p.data)
    .sort((a, b) => a.memberIdx - b.memberIdx);
  return {
    idx,
    count: all.length,
    sigs: all.map((r) => ({ idx: r.memberIdx, sig: r.mldsaSig, address: r.address })),
  };
}

export const hexSig = (b: Buffer): Hex => ("0x" + b.toString("hex")) as Hex;
export const fleetHex = (fleet: string): Hex => ("0x" + fleet) as Hex;
export const call = (functionName: string, args: readonly unknown[]): Hex =>
  encodeFunctionData({ abi: registryAbi, functionName: functionName as never, args: args as never });
export { addr0x };
