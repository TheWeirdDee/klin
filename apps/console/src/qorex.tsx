// QoreX wallet integration (spec section 20): detect window.qorex.native, require signArbitrary, enable the testnet chain,
// read the account, sign in (SIWQ text through signArbitrary), and sign exact statements. Nothing here sends a transaction.
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { MessageSignature } from "@qorechain/qoresign";
import { api, ApiError } from "./lib";

export const CHAIN = "qorechain-diana";

interface QorexNative {
  capabilities?: string[];
  enable(chainId: string): Promise<void>;
  getKey(chainId: string): Promise<{ bech32Address?: string; address?: string; algo?: string }>;
  signArbitrary?: (chainId: string, signer: string, data: string | Uint8Array) => Promise<unknown>;
  chainId?: string;
}
declare global {
  interface Window {
    qorex?: { native?: QorexNative };
  }
}

export type WalletState =
  | { state: "missing" }
  | { state: "old" }
  | { state: "wrong-network"; chain: string }
  | { state: "no-key" }
  | { state: "ready"; address: string }
  | { state: "refused" }
  | { state: "error"; message: string };

/** Extracts the ML-DSA-87 signature (base64) and the whole signature object from whatever signArbitrary returned. */
export function extractSignature(raw: unknown): { mldsaSig: string; classical: MessageSignature } {
  const o = raw as { signature?: unknown; pq?: { signature?: string } } | null;
  const sig = (
    o && typeof o === "object" && "signatureType" in (o as object)
      ? o
      : ((o as { signature?: unknown })?.signature ?? o)
  ) as MessageSignature;
  const pq = sig?.pq?.signature;
  if (!pq)
    throw new Error("QoreX returned a signature without an ML-DSA-87 part. Update QoreX to 0.4.0 or later.");
  return { mldsaSig: pq, classical: sig };
}

interface Ctx {
  wallet: WalletState;
  session: string | null; // signed-in qor1 address
  connect(): Promise<void>;
  signOut(): Promise<void>;
  sign(statement: string): Promise<{ mldsaSig: string; classical: MessageSignature }>;
  refreshSession(): Promise<void>;
}
const WalletCtx = createContext<Ctx | null>(null);
export const useWallet = (): Ctx => {
  const c = useContext(WalletCtx);
  if (!c) throw new Error("WalletProvider missing");
  return c;
};

function detect(): WalletState {
  const n = typeof window === "undefined" ? undefined : window.qorex?.native;
  if (!n) return { state: "missing" };
  const can = n.capabilities?.includes("signArbitrary") || typeof n.signArbitrary === "function";
  return can ? { state: "no-key" } : { state: "old" };
}

export function WalletProvider({ children }: { children: ReactNode }) {
  const [wallet, setWallet] = useState<WalletState>(() => detect());
  const [session, setSession] = useState<string | null>(null);
  const [account, setAccount] = useState<string | null>(null);

  const refreshSession = useCallback(async () => {
    try {
      setSession((await api<{ address: string | null }>("/api/v1/auth/me")).address);
    } catch {
      setSession(null);
    }
  }, []);
  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);
  useEffect(() => {
    // account change in QoreX: refresh
    const h = () => {
      setSession(null);
      setAccount(null);
      setWallet(detect());
    };
    window.addEventListener("qorex_keystorechange", h);
    return () => window.removeEventListener("qorex_keystorechange", h);
  }, []);

  const connect = useCallback(async () => {
    const d = detect();
    if (d.state !== "no-key") {
      setWallet(d);
      return;
    }
    const n = window.qorex!.native!;
    try {
      await n.enable(CHAIN);
      const key = await n.getKey(CHAIN);
      const address = key.bech32Address ?? key.address;
      if (!address) {
        setWallet({ state: "no-key" });
        return;
      }
      if (n.chainId && n.chainId !== CHAIN) {
        setWallet({ state: "wrong-network", chain: n.chainId });
        return;
      }
      // sign in: the service issues a one-time SIWQ message; QoreX signs it with signArbitrary (no transaction)
      const nonce = await api<{ message: string }>("/api/v1/auth/nonce", { body: { address } });
      const raw = await n.signArbitrary!(CHAIN, address, nonce.message);
      const sig = extractSignature(raw).classical;
      // The service verifies this sign-in signature against the key registered on chain before it opens a session.
      await api("/api/v1/auth/verify-message", { body: { message: nonce.message, signature: sig } });
      setAccount(address);
      setWallet({ state: "ready", address });
      await refreshSession();
    } catch (e) {
      const err = e as { code?: number; message?: string };
      if (err.code === 4001) setWallet({ state: "refused" });
      else if (err.code === 4100) setWallet({ state: "no-key" });
      else if (
        e instanceof ApiError &&
        /not registered|no post-quantum key|KEY_NOT/i.test(e.code + e.message)
      )
        setWallet({ state: "no-key" });
      else if (e instanceof ApiError && e.code === "KEY_NOT_PROVEN")
        setWallet({ state: "error", message: e.message });
      else setWallet({ state: "error", message: err.message ?? "Unknown error" });
    }
  }, [refreshSession]);

  const sign = useCallback(
    async (statement: string) => {
      const n = window.qorex?.native;
      const addr = account ?? session;
      if (!n || !addr) throw new Error("Connect QoreX first.");
      // QoreX shows the full statement text to the person before they approve
      const raw = await n.signArbitrary!(CHAIN, addr, statement);
      return extractSignature(raw);
    },
    [account, session],
  );

  const signOut = useCallback(async () => {
    await api("/api/v1/auth/logout", { body: {} }).catch(() => undefined);
    setSession(null);
    setAccount(null);
    setWallet(detect());
  }, []);
  const value = useMemo(
    () => ({ wallet, session, connect, signOut, sign, refreshSession }),
    [wallet, session, connect, signOut, sign, refreshSession],
  );
  return <WalletCtx.Provider value={value}>{children}</WalletCtx.Provider>;
}

export const WALLET_COPY: Record<string, string> = {
  missing:
    "QoreX isn't installed. Install the QoreX extension (0.4.0 or later), or open this page in the QoreX app's browser.",
  old: "Your QoreX version can't sign approvals. Update QoreX to 0.4.0 or later.",
  "wrong-network": "QoreX is on mainnet. Switch QoreX to testnet (diana) — Kiln runs on testnet.",
  "no-key":
    "Your QoreX account has no post-quantum key on QoreChain yet. Send any small amount from QoreX once — it registers your key automatically (about 0.09 test QOR) — then come back.",
  refused: "You closed QoreX without signing. Nothing was sent.",
};
