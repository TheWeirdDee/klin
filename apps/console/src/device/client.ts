import type { DeviceCode, DeviceConfig, IndexedSig, Verdict } from "@kiln/core";

/** Promise-based RPC to the device worker. A WASM load failure rejects every call with a readable message. */
export class DeviceClient {
  private w: Worker | null;
  private next = 1;
  private pending = new Map<number, { ok: (v: unknown) => void; err: (e: Error) => void }>();
  lastMs = 0;
  constructor() {
    try {
      this.w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
      this.w.onmessage = (ev) => {
        const p = this.pending.get(ev.data.id);
        if (!p) return;
        this.pending.delete(ev.data.id);
        this.lastMs = ev.data.ms ?? 0;
        if (ev.data.ok) p.ok(ev.data.result);
        else p.err(new Error(ev.data.error));
      };
      this.w.onerror = () => {
        for (const p of this.pending.values()) p.err(new Error("wasm-blocked"));
        this.pending.clear();
      };
    } catch {
      this.w = null;
    }
  }
  private call<T>(method: string, ...args: unknown[]): Promise<T> {
    if (!this.w) return Promise.reject(new Error("wasm-blocked"));
    const id = this.next++;
    return new Promise<T>((ok, err) => {
      this.pending.set(id, { ok: ok as (v: unknown) => void, err });
      this.w!.postMessage({ id, method, args });
    });
  }
  reset = (cfg: DeviceConfig) => this.call<void>("reset", cfg);
  loadGenesis = (data: Uint8Array, keys: Uint8Array[], bpk: Uint8Array, sigs: IndexedSig[]) =>
    this.call<DeviceCode>("loadGenesis", data, keys, bpk, sigs);
  verifyBeacon = (data: Uint8Array, sig: Uint8Array, revoked: string, now: number) =>
    this.call<DeviceCode>("verifyBeacon", data, sig, revoked, now);
  acceptRelease = (data: Uint8Array, sigs: IndexedSig[], now: number) =>
    this.call<Verdict>("acceptRelease", data, sigs, now);
  checkImage = (img: Uint8Array) => this.call<DeviceCode>("checkImage", img);
  install = () => this.call<number>("install");
  setInstalled = (c: number) => this.call<void>("setInstalled", c);
  state = () => this.call<Record<string, unknown>>("state");
  sha256 = (b: Uint8Array) => this.call<Uint8Array>("sha256", b);
  verifyStatementSig = (chain: string, data: Uint8Array, sig: Uint8Array, pk: Uint8Array) =>
    this.call<boolean>("verifyStatementSig", chain, data, sig, pk);
  canonicalType = (data: Uint8Array) => this.call<string | null>("canonicalType", data);
  /** Stops the worker. Calls still waiting reject, so a scenario's cleanup runs instead of hanging. */
  dispose(): void {
    this.w?.terminate();
    this.w = null;
    for (const p of this.pending.values()) p.err(new Error("device-reset"));
    this.pending.clear();
  }
}
