// Small shared helpers: API client, formatting, local storage wrapped in try/catch.
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
    this.name = "ApiError";
  }
}
const BASE = (import.meta.env["VITE_SERVICE_URL"] as string | undefined)?.replace(/\/$/, "") ?? "";

export async function api<T = any>(path: string, init: { method?: string; body?: unknown; form?: FormData; signal?: AbortSignal } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      method: init.method ?? (init.body !== undefined || init.form ? "POST" : "GET"), credentials: "include", signal: init.signal,
      headers: init.body !== undefined ? { "content-type": "application/json" } : undefined, body: init.form ?? (init.body !== undefined ? JSON.stringify(init.body) : undefined),
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError(0, "NETWORK", "Kiln service is unreachable. Your fleet is safe — devices keep refusing anything not signed by your quorum.");
  }
  const text = await res.text();
  let data: unknown = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const e = (data as { error?: { code: string; message: string; details?: unknown } } | null)?.error;
    if (res.status === 401) throw new ApiError(401, e?.code ?? "SESSION_EXPIRED", e?.message ?? "Your session ended. Sign in again with QoreX.");
    throw new ApiError(res.status, e?.code ?? `HTTP_${res.status}`, e?.message ?? `Request failed (${res.status}).`, e?.details);
  }
  return data as T;
}

export const shortHash = (h: string, n = 8): string => (h.length > n * 2 + 1 ? `${h.slice(0, n)}…${h.slice(-n)}` : h);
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
  get(k: string): string | null { try { return localStorage.getItem(k); } catch { return null; } },
  set(k: string, v: string): void { try { localStorage.setItem(k, v); } catch { /* storage blocked: keep working in memory */ } },
  del(k: string): void { try { localStorage.removeItem(k); } catch { /* ignore */ } },
};
export const b64ToBytes = (b: string): Uint8Array => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
export const bytesToB64 = (u: Uint8Array): string => { let s = ""; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
export const EXPLORER = "https://explore.qore.network";
