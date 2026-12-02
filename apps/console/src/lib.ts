// Small shared helpers: API client, formatting, local storage wrapped in try/catch.
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }
}
const BASE = (import.meta.env["VITE_SERVICE_URL"] as string | undefined)?.replace(/\/$/, "") ?? "";

export async function api<T = unknown>(
  path: string,
  init: { method?: string; body?: unknown; form?: FormData; signal?: AbortSignal } = {},
): Promise<T> {
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      method: init.method ?? (init.body !== undefined || init.form ? "POST" : "GET"),
      credentials: "include",
      signal: init.signal,
      headers: init.body !== undefined ? { "content-type": "application/json" } : undefined,
      body: init.form ?? (init.body !== undefined ? JSON.stringify(init.body) : undefined),
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError(
      0,
      "NETWORK",
      "Kiln service is unreachable. Your fleet is safe — devices keep refusing anything not signed by your quorum.",
    );
  }
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const e = (data as { error?: { code: string; message: string; details?: unknown } } | null)?.error;
    if (res.status === 401)
      throw new ApiError(
        401,
        e?.code ?? "SESSION_EXPIRED",
        e?.message ?? "Your session ended. Sign in again with QoreX.",
      );
    throw new ApiError(
      res.status,
      e?.code ?? `HTTP_${res.status}`,
      e?.message ?? `Request failed (${res.status}).`,
      e?.details,
    );
  }
  return data as T;
}

export const shortHash = (h: string, n = 8): string =>
  h.length > n * 2 + 1 ? `${h.slice(0, n)}…${h.slice(-n)}` : h;
export const shortAddr = (a: string): string => (a.length > 18 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a);
export function ago(sec: number | null | undefined, now = Date.now() / 1000): string {
  if (!sec) return "never";
  const d = Math.max(0, Math.round(now - sec));
  if (d < 60) return `${d}s ago`;
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} d ago`;
}
export const store = {
  get(k: string): string | null {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k: string, v: string): void {
    try {
      localStorage.setItem(k, v);
    } catch {
      /* storage blocked: keep working in memory */
    }
  },
  del(k: string): void {
    try {
      localStorage.removeItem(k);
    } catch {
      /* ignore */
    }
  },
};
export const b64ToBytes = (b: string): Uint8Array => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
export const bytesToB64 = (u: Uint8Array): string => {
  let s = "";
  for (const b of u) s += String.fromCharCode(b);
  return btoa(s);
};
export const EXPLORER = "https://explore.qore.network";

// ---- address helpers (bech32 qor1 <-> 20-byte hex) without a dependency
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const polymod = (values: number[]): number => {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >> i) & 1) chk ^= G[i]!;
  }
  return chk;
};
export function qorFrom0x(a: string, hrp = "qor"): string {
  const bytes = a
    .replace(/^0x/, "")
    .match(/../g)!
    .map((h) => parseInt(h, 16));
  let acc = 0,
    bits = 0;
  const data: number[] = [];
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((acc >> bits) & 31);
      acc &= (1 << bits) - 1;
    }
  }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const hrpExp = [...hrp]
    .map((c) => c.charCodeAt(0) >> 5)
    .concat(
      [0],
      [...hrp].map((c) => c.charCodeAt(0) & 31),
    );
  const mod = polymod([...hrpExp, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const check = Array.from({ length: 6 }, (_, i) => (mod >> (5 * (5 - i))) & 31);
  return hrp + "1" + [...data, ...check].map((d) => CHARSET[d]).join("");
}
export function addr0xFrom(a: string): string {
  if (a.startsWith("0x")) return a.toLowerCase();
  const data = a
    .slice(a.lastIndexOf("1") + 1, -6)
    .split("")
    .map((c) => CHARSET.indexOf(c));
  let acc = 0,
    bits = 0;
  const out: number[] = [];
  for (const v of data) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 255);
      acc &= (1 << bits) - 1;
    }
  }
  return "0x" + out.map((b) => b.toString(16).padStart(2, "0")).join("");
}
