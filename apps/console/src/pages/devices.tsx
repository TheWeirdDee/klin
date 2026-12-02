import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { api, ago } from "../lib";
import { Banner, Button, Chip, Code, Empty, ErrorBox, LinkButton, Mono, Page, Panel, Skeleton } from "../ui";
import { useFleetStream } from "../hooks";
import { useFleet } from "./fleet";

const rc = (r: { state: string; result: string } | null) =>
  r ? (
    r.state === "onchain" ? (
      <Chip tone="ok">Verified receipt</Chip>
    ) : r.state === "refused" ? (
      <Chip tone="bad">Receipt invalid</Chip>
    ) : (
      <Chip tone="warn">Receipt pending</Chip>
    )
  ) : (
    <Chip tone="neutral">No receipt</Chip>
  );

export function DevicesPage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const q = useQuery({
    queryKey: ["devices", fleet],
    queryFn: () =>
      api<{
        devices: {
          address: string;
          status: string;
          runningVersion: string | null;
          counter: number;
          lastCheckin: number | null;
          receipt: { state: string; result: string; code: string } | null;
        }[];
      }>(`/api/v1/fleets/${fleet}/devices`),
  });
  useFleetStream(fleet, [["devices", fleet]]);
  return (
    <Page
      title="Devices"
      actions={
        <LinkButton to="/f/$fleet/devices/new" params={{ fleet }}>
          Enrol a device
        </LinkButton>
      }
    >
      {q.isLoading && <Skeleton label="Loading devices…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {q.data && q.data.devices.length === 0 && (
        <Empty
          title="No devices yet."
          action={
            <LinkButton to="/f/$fleet/devices/new" params={{ fleet }}>
              Enrol a device
            </LinkButton>
          }
        >
          Enrol a device to get signed install receipts and sealed firmware.
        </Empty>
      )}
      {q.data && q.data.devices.length > 0 && (
        <div className="overflow-x-auto border border-line rounded bg-panel">
          <table className="w-full text-left">
            <caption className="sr-only">Devices</caption>
            <tbody>
              {q.data.devices.map((d) => (
                <tr key={d.address} className="border-b border-line last:border-0">
                  <th scope="row" className="p-3">
                    <Link
                      className="underline mono"
                      to="/f/$fleet/devices/$device"
                      params={{ fleet, device: d.address }}
                    >
                      {d.address.slice(0, 10)}…{d.address.slice(-4)}
                    </Link>{" "}
                    {d.status !== "enrolled" && <span className="text-xs text-muted">({d.status})</span>}
                  </th>
                  <td className="p-3">
                    running {d.runningVersion ?? "unknown"} (counter {d.counter})
                  </td>
                  <td className="p-3">last check-in {ago(d.lastCheckin)}</td>
                  <td className="p-3">{rc(d.receipt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}

export function DeviceDetail() {
  const { fleet, device } = useParams({ strict: false }) as { fleet: string; device: string };
  const q = useQuery({
    queryKey: ["device", fleet, device],
    queryFn: () =>
      api<{
        address: string;
        status: string;
        deviceKeySha256: string | null;
        kemKeySha256: string | null;
        runningVersion: string | null;
        counter: number;
        lastCheckin: number | null;
        receipts: {
          bootSeq: number;
          result: string;
          code: string;
          counter: number;
          state: string;
          tx: string | null;
          error: string | null;
          links: { explorer: string } | null;
        }[];
        checkins: {
          at: number;
          reportedCounter: number;
          setVersion: number;
          beaconSeq: number;
          offeredCounter: number | null;
        }[];
      }>(`/api/v1/fleets/${fleet}/devices/${device}`),
  });
  useFleetStream(fleet, [["device", fleet, device]]);
  const d = q.data;
  return (
    <Page title="Device" sub={d && <span className="mono break-all">{d.address}</span>}>
      {q.isLoading && <Skeleton label="Loading the device…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {d && (
        <div className="grid gap-6 lg:grid-cols-2">
          <Panel title="Identity">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 m-0">
              <dt className="text-muted">Status</dt>
              <dd className="m-0">{d.status}</dd>
              <dt className="text-muted">Running</dt>
              <dd className="m-0">
                {d.runningVersion ?? "unknown"} (counter {d.counter})
              </dd>
              <dt className="text-muted">Last check-in</dt>
              <dd className="m-0">{ago(d.lastCheckin)}</dd>
              <dt className="text-muted">Signing key</dt>
              <dd className="m-0">
                {d.deviceKeySha256 ? <Mono value={d.deviceKeySha256} n={10} /> : "not enrolled"}
              </dd>
              <dt className="text-muted">Encryption key</dt>
              <dd className="m-0">
                {d.kemKeySha256 ? <Mono value={d.kemKeySha256} n={10} /> : "not registered"}
              </dd>
            </dl>
          </Panel>
          <Panel title="Receipts">
            {d.receipts.length === 0 ? (
              <p className="text-muted">
                No receipt yet. Enrolled devices sign one after every install attempt.
              </p>
            ) : (
              <ul className="list-none p-0 space-y-2 text-sm">
                {d.receipts.map((r) => (
                  <li key={r.bootSeq} className="border border-line rounded p-2">
                    <span className="mono">#{r.bootSeq}</span> {r.result}{" "}
                    {r.code !== "OK" && <span className="mono">({r.code})</span>} counter {r.counter}{" "}
                    {r.state === "onchain" ? (
                      <Chip tone="ok">Verified on chain</Chip>
                    ) : r.state === "refused" ? (
                      <Chip tone="bad">Receipt invalid: {r.error}</Chip>
                    ) : (
                      <Chip tone="warn">Pending</Chip>
                    )}{" "}
                    {r.links && (
                      <a className="underline" href={r.links.explorer} rel="noopener">
                        tx
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Check-ins">
            {d.checkins.length === 0 ? (
              <p className="text-muted">No check-ins yet.</p>
            ) : (
              <ul className="list-none p-0 text-sm space-y-1">
                {d.checkins.slice(0, 12).map((c, i) => (
                  <li key={i} className="mono">
                    {ago(c.at)} · counter {c.reportedCounter} · set v{c.setVersion} · beacon {c.beaconSeq}
                    {c.offeredCounter ? ` · offered ${c.offeredCounter}` : ""}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}
    </Page>
  );
}

export function EnrolDevicePage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const fl = useFleet(fleet);
  const q = useQuery({
    queryKey: ["devices", fleet, "enrol"],
    queryFn: () => api<{ devices: { address: string; status: string }[] }>(`/api/v1/fleets/${fleet}/devices`),
    refetchInterval: 3000,
  });
  const [port, setPort] = useState("tcp:localhost:5555");
  useFleetStream(fleet, [["devices", fleet, "enrol"]]);
  const seen = q.data?.devices.find((d) => d.status === "enrolling" || d.status === "seen");
  const enrolled = q.data?.devices.some((d) => d.status === "enrolled");
  const stage = enrolled
    ? "Enrolled"
    : seen?.status === "enrolling"
      ? "Waiting for one maintainer approval"
      : seen
        ? "Device key registered on QoreChain"
        : "Waiting for device…";
  return (
    <Page title="Enrol a device" sub={fl.data ? `Fleet ${fl.data.name}` : undefined}>
      <div className="max-w-3xl space-y-4">
        <Panel title="Steps">
          <ol className="list-decimal pl-5 space-y-3">
            <li>
              Flash or start the device with this fleet's config.
              <Code>{`./scripts/build-firmware.sh   # with KILN_FLEET=${fleet}`}</Code>
            </li>
            <li>
              Connect it over USB/serial and run{" "}
              <span className="mono">kiln device provision --port {port}</span>.
              <div className="mt-2">
                <label className="text-sm text-muted" htmlFor="port">
                  Serial port or tcp:host:port
                </label>
                <input
                  id="port"
                  className="w-full min-h-[44px] bg-raised border border-line rounded px-3 mono"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                />
              </div>
              <Code>{`kiln device provision --fleet ${fleet} --port ${port}`}</Code>
            </li>
            <li>Approve the enrolment in QoreX.</li>
          </ol>
        </Panel>
        <Panel title="Live status">
          <p role="status" aria-live="polite" className="text-lg" data-testid="enrol-status">
            {q.isLoading ? "Waiting for device…" : stage}
          </p>
          <ol className="mt-3 list-none p-0 space-y-1 text-sm text-muted">
            {[
              "Waiting for device…",
              "Device key registered on QoreChain",
              "Encryption key registered",
              "Waiting for one maintainer approval",
              "Enrolled",
            ].map((s) => (
              <li key={s} className={s === stage ? "text-ink font-medium" : ""}>
                {s === stage ? "◆ " : "– "}
                {s}
              </li>
            ))}
          </ol>
        </Panel>
        <Banner>
          Provisioning drives the device over UART and needs the identity firmware profile. See the runbook
          for the exact commands and the emulator's storage limits.
        </Banner>
        <Button variant="secondary" onClick={() => void q.refetch()}>
          Check again
        </Button>
      </div>
    </Page>
  );
}
