import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Button, Chip, ErrorBox, Mono, Panel } from "../ui";
import { DeviceClient } from "../device/client";
import {
  available,
  bootDevice,
  loadDemo,
  run,
  type DemoData,
  type Outcome,
  type ScenarioId,
} from "../device/scenarios";
import { store } from "../lib";

const BUTTONS: { id: ScenarioId; label: (d: DemoData) => string }[] = [
  { id: "approved", label: () => "Install the approved release" },
  {
    id: "one-signature",
    label: (d) => {
      const n = Object.values(d.memberNames).pop();
      return n ? `Install with only ${n}'s signature` : "Install with only one maintainer's signature";
    },
  },
  { id: "modified-byte", label: () => "Install a copy with one byte changed" },
  { id: "older", label: () => "Install an older release" },
  { id: "revoked", label: () => "Install a revoked release" },
  { id: "replay", label: () => "Replay an old fleet status" },
];

type Load =
  | { s: "loading" }
  | { s: "error"; kind: "service" | "wasm" | "empty"; err?: unknown }
  | { s: "ready"; demo: DemoData };
interface LogRow {
  at: string;
  outcome: Outcome;
}

export function TryPage() {
  const dev = useRef<DeviceClient | null>(null);
  const [load, setLoad] = useState<Load>({ s: "loading" });
  const [running, setRunning] = useState<ScenarioId | null>(null);
  // Set synchronously, so a double click can't start a second check before React re-renders.
  const lock = useRef(false);
  const [log, setLog] = useState<LogRow[]>([]);
  const [status, setStatus] = useState<{ version: string; counter: number } | null>(null);
  const [live, setLive] = useState("");

  const boot = useCallback(async () => {
    setLoad({ s: "loading" });
    dev.current?.dispose();
    dev.current = new DeviceClient();
    try {
      const demo = await loadDemo();
      const r = await bootDevice(dev.current, demo);
      if (r.code !== "OK") throw new Error(`The device rejected the fleet's genesis set (${r.code}).`);
      const saved = Number(store.get("kiln.try.v1") ?? "0");
      const ready = demo.releases.filter((x) => x.status === "ready").sort((a, b) => b.counter - a.counter);
      const base = ready.length ? ready[ready.length - 1]!.counter - 1 : 0;
      await dev.current.setInstalled(saved > 0 ? saved : Math.max(0, base));
      const st = (await dev.current.state()) as { installedCounter: number };
      setStatus({
        version: saved > 0 ? "the release kept from your last visit" : "factory image",
        counter: st.installedCounter,
      });
      setLoad({ s: "ready", demo });
    } catch (e) {
      const m = (e as Error).message;
      if (m === "wasm-blocked") setLoad({ s: "error", kind: "wasm" });
      else if (m === "no-fleet") setLoad({ s: "error", kind: "empty" });
      else setLoad({ s: "error", kind: "service", err: e });
    }
  }, []);
  useEffect(() => {
    void boot();
    return () => dev.current?.dispose();
  }, [boot]);

  const reset = async () => {
    if (lock.current) return;
    store.del("kiln.try.v1");
    setLog([]);
    setLive("Device reset to its factory state.");
    await boot();
  };

  const go = async (id: ScenarioId) => {
    if (load.s !== "ready" || !dev.current || lock.current) return;
    lock.current = true;
    setRunning(id);
    setLive("Device is checking signatures…");
    try {
      const o = await run(id, dev.current, load.demo);
      const t = new Date().toLocaleTimeString([], { hour12: false });
      setLog((l) => [{ at: t, outcome: o }, ...l]);
      setLive(`${o.line}`);
      const st = (await dev.current.state()) as { installedCounter: number };
      setStatus({
        version:
          o.installed || st.installedCounter !== status?.counter
            ? "updated image"
            : (status?.version ?? "factory image"),
        counter: st.installedCounter,
      });
      // Keep the counter the device really ends at ("older" can install the latest release first).
      if (st.installedCounter !== status?.counter) store.set("kiln.try.v1", String(st.installedCounter));
    } catch (e) {
      setLive("The check could not run.");
      setLog((l) => [
        {
          at: new Date().toLocaleTimeString([], { hour12: false }),
          outcome: {
            id,
            installed: false,
            code: "E_NET",
            line: `ERROR — ${(e as Error).message}`,
            reason: (e as Error).message,
            explain: "The device keeps its last trusted state.",
            steps: [],
            ms: 0,
          },
        },
        ...l,
      ]);
    } finally {
      lock.current = false;
      setRunning(null);
    }
  };

  const avail = load.s === "ready" ? available(load.demo) : null;
  const last = log[0]?.outcome;
  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 py-8">
      <h1 className="text-3xl sm:text-4xl font-semibold" id="page-title" tabIndex={-1}>
        Try to update this device.
      </h1>
      <p className="text-muted mt-2 max-w-[68ch]">
        This is a virtual ESP32-C3 running Kiln's real verification code, compiled to WebAssembly. It trusts
        the {load.s === "ready" ? load.demo.name : "Pond Sensors"} fleet:{" "}
        {load.s === "ready" ? `${load.demo.threshold} of ${load.demo.genesis.members.length}` : "2 of 3"}{" "}
        maintainers must sign.
      </p>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,420px)_1fr] mt-8">
        <div className="space-y-4">
          <Panel
            title={
              <span className="mono text-base">
                pond-sensor-07 (virtual)
                {status ? ` · running ${status.version} · counter ${status.counter}` : ""}
              </span>
            }
          >
            {load.s === "loading" && (
              <p role="status" className="text-muted">
                Loading the fleet from QoreChain data…
              </p>
            )}
            {load.s === "error" && load.kind === "service" && (
              <ErrorBox error={load.err} retry={() => void boot()} />
            )}
            {load.s === "error" && load.kind === "wasm" && (
              <p role="alert" className="text-bad">
                Your browser blocked WebAssembly, so the device can't start. Try another browser, or run the
                full device in QEMU: <span className="mono">./scripts/try-device.sh</span>
              </p>
            )}
            {load.s === "error" && load.kind === "empty" && (
              <p role="alert">
                No fleet exists yet on this service. A maintainer needs to{" "}
                <Link className="underline" to="/fleets/new">
                  create one
                </Link>
                .
              </p>
            )}
            {load.s === "ready" && (
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm m-0">
                <dt className="text-muted">Fleet</dt>
                <dd className="m-0">
                  {load.demo.name} <Mono value={load.demo.fleet} n={4} />
                </dd>
                <dt className="text-muted">Registry</dt>
                <dd className="m-0">
                  <Mono value={load.demo.registry} n={6} />
                </dd>
                <dt className="text-muted">Trusts</dt>
                <dd className="m-0">
                  {load.demo.genesis.members.length} maintainers, quorum {load.demo.threshold}
                </dd>
              </dl>
            )}
          </Panel>
          <fieldset className="space-y-2 border-0 p-0 m-0" disabled={load.s !== "ready"}>
            <legend className="font-semibold mb-1">Send an update</legend>
            {BUTTONS.map((b) => {
              const why = avail?.[b.id];
              return (
                <div key={b.id}>
                  <Button
                    variant="secondary"
                    className="w-full justify-start text-left"
                    disabled={load.s !== "ready" || !!running || !!why}
                    onClick={() => void go(b.id)}
                    aria-describedby={why ? `why-${b.id}` : undefined}
                  >
                    {running === b.id
                      ? "Device is checking signatures…"
                      : load.s === "ready"
                        ? b.label(load.demo)
                        : b.label({ memberNames: {} } as DemoData)}
                  </Button>
                  {why && (
                    <p id={`why-${b.id}`} className="text-xs text-muted mt-1">
                      {why}
                    </p>
                  )}
                </div>
              );
            })}
            <Button
              variant="ghost"
              className="w-full justify-start"
              disabled={!!running}
              onClick={() => void reset()}
            >
              Reset device
            </Button>
          </fieldset>
          <p className="text-sm text-muted">
            This is not a full ESP32 emulation: it runs the verification core and the image-hash check. The
            firmware, A/B install and reboot run in QEMU.
          </p>
        </div>

        <div className="space-y-4 min-w-0">
          <div aria-live="polite" className="sr-only">
            {live}
          </div>
          <Panel title="Device log">
            {log.length === 0 ? (
              <p className="text-muted">
                Pick an update to send. The device decides on its own — the server can't override it.
              </p>
            ) : (
              <ol className="list-none p-0 m-0 space-y-2">
                {log.map((r, i) => (
                  <li key={i} className="log-line">
                    <span className="text-muted">{r.at}</span>{" "}
                    <Chip tone={r.outcome.installed ? "ok" : "bad"}>
                      {r.outcome.installed ? "Installed" : "Refused"}
                    </Chip>{" "}
                    <span className="mono">{r.outcome.line}</span>
                  </li>
                ))}
              </ol>
            )}
          </Panel>
          {last && (
            <Panel title="What happened">
              <p>{last.explain}</p>
              <ul className="text-sm text-muted mt-2 list-disc pl-5">
                {last.steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
                <li>
                  Checked in {last.ms} ms in your browser; code <span className="mono">{last.code}</span>.
                </li>
              </ul>
            </Panel>
          )}
          <p className="text-sm">
            Want the full device? Run it in QEMU with one command:{" "}
            <span className="mono">./scripts/try-device.sh</span>
          </p>
        </div>
      </div>
    </div>
  );
}
