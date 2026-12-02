// In-process pub/sub for server-sent events, per fleet.
export interface SseEvent {
  id: number;
  fleet: string | null;
  kind: string;
  data: unknown;
}
type Listener = (e: SseEvent) => void;

export class SseHub {
  private listeners = new Map<string, Set<Listener>>();
  private seq = 0;
  subscribe(fleet: string, fn: Listener): () => void {
    let s = this.listeners.get(fleet);
    if (!s) this.listeners.set(fleet, (s = new Set()));
    s.add(fn);
    return () => {
      s!.delete(fn);
      if (s!.size === 0) this.listeners.delete(fleet);
    };
  }
  publish(fleet: string | null, kind: string, data: unknown): void {
    const e: SseEvent = { id: ++this.seq, fleet, kind, data };
    if (fleet) for (const f of this.listeners.get(fleet) ?? []) f(e);
    for (const f of this.listeners.get("*") ?? []) f(e);
  }
  get listenerCount(): number {
    let n = 0;
    for (const s of this.listeners.values()) n += s.size;
    return n;
  }
}
export const sseFrame = (e: SseEvent): string =>
  `id: ${e.id}\nevent: ${e.kind}\ndata: ${JSON.stringify(e.data, (_, v) => (typeof v === "bigint" ? v.toString() : v))}\n\n`;
