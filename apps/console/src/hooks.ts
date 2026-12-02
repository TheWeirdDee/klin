import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "./lib";
import type { MessageSignature } from "@qorechain/qoresign";
import { CHAIN } from "./qorex";

/** Subscribes to the fleet's server-sent events and refreshes queries when something changes. */
export function useFleetStream(fleet: string | undefined, keys: unknown[][]) {
  const qc = useQueryClient();
  useEffect(() => {
    if (!fleet || typeof EventSource === "undefined") return;
    const base = (import.meta.env["VITE_SERVICE_URL"] as string | undefined)?.replace(/\/$/, "") ?? "";
    let es: EventSource | null = null;
    try {
      es = new EventSource(`${base}/api/v1/fleets/${fleet}/stream`, { withCredentials: true });
    } catch {
      return;
    }
    const refresh = () => {
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    };
    for (const kind of [
      "approval",
      "release_ready",
      "revoked",
      "paused",
      "resumed",
      "set_updated",
      "device_checkin",
      "receipt",
      "key_drift",
      "job",
      "fleet_created",
      "device_enrolled",
      "device_removed",
      "beacon",
    ])
      es.addEventListener(kind, refresh);
    return () => es?.close();
  }, [fleet, qc]);
}

/** Waits for a relay job to be confirmed; resolves with its tx or rejects with the decoded reason. */
export async function waitJob(
  id: number,
  timeoutMs = 90000,
): Promise<{ tx?: string; links?: { explorer: string; rest: string } }> {
  const t0 = Date.now();
  for (;;) {
    const j = await api<{
      state: string;
      tx?: string;
      error?: string;
      links?: { explorer: string; rest: string };
    }>(`/api/v1/jobs/${id}`);
    if (j.state === "confirmed") return j;
    if (j.state === "failed" || j.state === "reverted")
      throw new Error(j.error ?? "QoreChain refused the transaction.");
    if (Date.now() - t0 > timeoutMs)
      throw new Error(
        "Still pending after 90 seconds. It will complete when QoreChain answers; check the activity log.",
      );
    await new Promise((r) => setTimeout(r, 1500));
  }
}

/** Verifies a QoreX signature locally against the key registered on chain before it is uploaded. A network failure is soft
 *  (the service verifies authoritatively); a signature that does not verify is a hard failure. */
export async function verifyLocally(signer: string, data: string, sig: MessageSignature): Promise<void> {
  try {
    const { verifyMessageWithChain } = await import("@qorechain/qoresign/network");
    await verifyMessageWithChain({
      rest: (import.meta.env["VITE_REST_URL"] as string | undefined) ?? "https://api-testnet.qore.host",
      chainId: CHAIN,
      signer,
      data,
      signature: sig,
    });
  } catch (e) {
    const err = e as { name?: string; code?: string; message?: string };
    if (err.name === "TypeError" || err.code === "NETWORK_UNAVAILABLE") return;
    throw new Error(
      `QoreX returned a signature that does not verify against your on-chain key: ${err.message ?? "unknown error"}`,
    );
  }
}
