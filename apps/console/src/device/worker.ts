// Web Worker hosting kiln_core.wasm (the same C core as the firmware). Verification never blocks the UI thread.
// It only forwards calls: every verdict comes from the C code.
import { KilnDevice } from "@kiln/core";

let device: KilnDevice | null = null;
const ready = (async () => {
  const mod = await import(/* @vite-ignore */ new URL("/wasm/kiln_core.js", self.location.origin).href);
  device = await KilnDevice.create(mod.default);
})();

self.onmessage = async (ev: MessageEvent<{ id: number; method: string; args: unknown[] }>) => {
  const { id, method, args } = ev.data;
  try {
    await ready;
    const fn = (device as unknown as Record<string, (...a: unknown[]) => unknown>)[method];
    if (typeof fn !== "function") throw new Error(`unknown method ${method}`);
    const t0 = performance.now();
    const result = fn.apply(device, args);
    (self as unknown as Worker).postMessage({ id, ok: true, result, ms: performance.now() - t0 });
  } catch (e) {
    (self as unknown as Worker).postMessage({ id, ok: false, error: (e as Error).message });
  }
};
