// Decodes registry reverts into the product copy (spec section 8) and a stable code.
import { decodeErrorResult, type Hex } from "viem";
import { registryAbi } from "./registry-abi.js";

export interface Explained {
  code: string;
  message: string;
  args: readonly unknown[];
}
const short = (a: unknown): string =>
  typeof a === "string" && a.startsWith("0x") ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a);

const TEXT: Record<string, (a: readonly unknown[]) => string> = {
  FleetExists: () => "A fleet with this ID already exists.",
  FleetNotFound: () => "No such fleet on QoreChain.",
  BadMemberCount: () => "A fleet needs between 2 and 7 maintainers.",
  BadThreshold: () => "The quorum must be at least 2 and at most the number of maintainers.",
  MembersNotSorted: () => "Maintainer addresses must be unique and sorted ascending.",
  KeyNotRegistered: (a) =>
    `${short(a[0])} has no post-quantum key on QoreChain yet. Send any small amount from QoreX once — it registers your key automatically (about 0.09 test QOR) — then come back.`,
  KeyNotProven: (a) =>
    `The key of ${short(a[0])} was registered without proof of possession, so Kiln can't trust it. Rotate it in QoreX or use another account.`,
  WrongAlgorithm: (a) => `The key of ${short(a[0])} is not an ML-DSA-87 key.`,
  KeyDrift: (a) =>
    `Key changed on QoreChain — not approved by your quorum yet (${short(a[0])}). Their approvals are refused until you update the maintainer set.`,
  BadSignature: (a) =>
    `The signature from ${short(a[0])} does not match the exact statement. Ask them to sign again.`,
  DuplicateSigner: (a) => `Already approved by ${short(a[0])}.`,
  QuorumNotMet: (a) => `Needs ${a[1]} maintainer signatures; got ${a[0]}.`,
  StaleSetVersion: (a) =>
    `The maintainer set changed (this was signed under v${a[0]}, the fleet is on v${a[1]}). Re-approve under set v${a[1]}.`,
  CounterNotNewer: (a) => `Counter must be higher than ${a[1]} (you used ${a[0]}).`,
  CounterUsed: (a) => `Counter ${a[0]} is already used by another release.`,
  ReleaseNotProposed: () => "This release is not waiting for approvals (it may already be ready or revoked).",
  ReleaseRevokedAlready: () => "This release was already revoked.",
  FleetPausedErr: () => "The fleet is paused. Devices stop installing until your maintainers resume it.",
  FleetNotPaused: () => "The fleet is not paused.",
  BadPauseSeq: (a) => `Pause sequence ${a[0]} is out of date (expected ${a[1]}). Reload and sign again.`,
  DeviceNotEnrolled: () => "This device is not enrolled in the fleet.",
  DeviceRemovedErr: () => "This device was removed from the fleet.",
  DeviceAlreadyEnrolled: (a) => `Device ${short(a[0])} is already enrolled.`,
  BootSeqNotNewer: (a) => `Receipt boot sequence ${a[0]} is not newer than ${a[1]}.`,
  BadEpoch: (a) => `The new sealing epoch must be ${a[1]} (got ${a[0]}).`,
  StatementTooLong: (a) => `The statement is ${a[0]} bytes; the limit is 4096.`,
  BadField: (a) => `Invalid field: ${a[0]}.`,
  PrecompileUnavailable: () =>
    "QoreChain's post-quantum precompile did not answer correctly. Nothing was changed.",
};

/** Best-effort decode of an error thrown by viem (simulate/estimate/send) or raw revert data. */
export function explainRevert(err: unknown): Explained {
  const data = findRevertData(err);
  if (data) {
    try {
      const d = decodeErrorResult({ abi: registryAbi, data });
      const args = (d.args ?? []) as readonly unknown[];
      const fn = TEXT[d.errorName];
      return { code: d.errorName, message: fn ? fn(args) : d.errorName, args };
    } catch {
      /* fall through */
    }
  }
  const msg = err instanceof Error ? err.message : String(err);
  return { code: "UNKNOWN", message: msg.split("\n")[0] ?? "Unknown error", args: [] };
}

function findRevertData(err: unknown): Hex | undefined {
  let e = err as
    | { data?: unknown; cause?: unknown; walk?: (f: (x: unknown) => boolean) => unknown }
    | undefined;
  for (let i = 0; e && i < 8; i++) {
    const d = (e as { data?: unknown }).data;
    if (typeof d === "string" && /^0x[0-9a-fA-F]{8,}/.test(d)) return d as Hex;
    if (d && typeof d === "object" && typeof (d as { data?: unknown }).data === "string")
      return (d as { data: Hex }).data;
    e = e.cause as typeof e;
  }
  return undefined;
}
