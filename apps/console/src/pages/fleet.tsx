import { useState } from "react";
import { Link, useParams } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ago } from "../lib";
import {
  Banner,
  Button,
  Chip,
  Code,
  Empty,
  ErrorBox,
  Field,
  inputCls,
  LinkButton,
  Modal,
  Mono,
  Page,
  Panel,
  releaseChip,
  Skeleton,
} from "../ui";
import { useWallet } from "../qorex";
import { useFleetStream, verifyLocally, waitJob } from "../hooks";

interface FleetDetail {
  fleet: string;
  name: string;
  setVersion: number;
  threshold: number;
  paused: boolean;
  members: { idx: number; address: string; keySha256: string; health: string }[];
  releases: { counter: number; version: string; status: string }[];
  deviceCount: number;
  devicesByVersion: Record<string, number>;
  createdLinks: { explorer: string } | null;
}

export const useFleet = (fleet: string) =>
  useQuery({ queryKey: ["fleet", fleet], queryFn: () => api<FleetDetail>(`/api/v1/fleets/${fleet}`) });

export function FleetOverview() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const q = useFleet(fleet);
  const act = useQuery({
    queryKey: ["activity", fleet, "recent"],
    queryFn: () =>
      api<{
        events: {
          id: number;
          kind: string;
          at: number;
          tx: string | null;
          links: { explorer: string } | null;
        }[];
      }>(`/api/v1/fleets/${fleet}/activity?limit=6`),
  });
  useFleetStream(fleet, [
    ["fleet", fleet],
    ["activity", fleet],
  ]);
  const f = q.data;
  const max = f ? Math.max(1, ...Object.values(f.devicesByVersion)) : 1;
  return (
    <Page
      title={f?.name ?? "Fleet"}
      sub={f ? `Set version ${f.setVersion} · quorum ${f.threshold} of ${f.members.length}` : undefined}
      actions={
        f && (
          <>
            <LinkButton to="/f/$fleet/releases/new" params={{ fleet }}>
              New release
            </LinkButton>
            <LinkButton to="/f/$fleet/devices/new" params={{ fleet }} variant="secondary">
              Enrol a device
            </LinkButton>
          </>
        )
      }
    >
      {q.isLoading && <Skeleton label="Loading the fleet…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {f && (
        <div className="grid gap-6 md:grid-cols-2">
          <Panel title="Status">
            <p>
              {f.paused ? <Chip tone="warn">Paused</Chip> : <Chip tone="ok">Active</Chip>}{" "}
              <span className="ml-2 text-muted">{f.deviceCount} devices</span>
            </p>
            <p className="mt-2 text-sm">
              Fleet ID <Mono value={f.fleet} n={4} />
            </p>
            {f.createdLinks && (
              <p className="mt-2 text-sm">
                <a className="underline" href={f.createdLinks.explorer} rel="noopener">
                  Creation transaction
                </a>
              </p>
            )}
            <ul className="mt-3 space-y-1 list-none p-0 text-sm">
              {f.members.map((m) => (
                <li key={m.address} className="flex flex-wrap gap-2 items-center">
                  <span className="mono break-all">
                    {m.address.slice(0, 10)}…{m.address.slice(-6)}
                  </span>
                  {m.health === "drift" ? (
                    <Chip tone="bad">Key changed</Chip>
                  ) : m.health === "no-key" ? (
                    <Chip tone="bad">No key</Chip>
                  ) : (
                    <Chip tone="ok">Key OK</Chip>
                  )}
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="Latest releases">
            {f.releases.length === 0 ? (
              <Empty
                title="No releases yet."
                action={
                  <LinkButton to="/f/$fleet/releases/new" params={{ fleet }}>
                    New release
                  </LinkButton>
                }
              >
                Upload an ESP-IDF .bin or run kiln release create in CI.
              </Empty>
            ) : (
              <ul className="list-none p-0 space-y-2">
                {f.releases.slice(0, 5).map((r) => (
                  <li key={r.counter} className="flex flex-wrap items-center gap-2 justify-between">
                    <Link
                      className="underline mono"
                      to="/f/$fleet/releases/$counter"
                      params={{ fleet, counter: String(r.counter) }}
                    >
                      {r.version} (counter {r.counter})
                    </Link>
                    {releaseChip(r.status)}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Devices by running version">
            {Object.keys(f.devicesByVersion).length === 0 ? (
              <p className="text-muted">No device has checked in yet.</p>
            ) : (
              <ul className="list-none p-0 space-y-2" aria-label="Devices by version">
                {Object.entries(f.devicesByVersion).map(([v, n]) => (
                  <li key={v} className="grid grid-cols-[6rem_1fr_2rem] items-center gap-2">
                    <span className="mono">{v}</span>
                    <span
                      className="h-3 bg-accent rounded-sm"
                      style={{ width: `${(n / max) * 100}%` }}
                      role="img"
                      aria-label={`${n} devices`}
                    />
                    <span className="mono">{n}</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Recent activity">
            {act.isLoading && <Skeleton rows={2} label="Loading activity…" />}
            {act.data && act.data.events.length === 0 && (
              <p className="text-muted">Nothing has happened on chain yet.</p>
            )}
            {act.data && (
              <ul className="list-none p-0 space-y-1 text-sm">
                {act.data.events.map((e) => (
                  <li key={e.id} className="flex gap-2 flex-wrap">
                    <span className="text-muted">{ago(e.at)}</span>
                    <span className="mono">{e.kind}</span>
                    {e.links && (
                      <a className="underline" href={e.links.explorer} rel="noopener">
                        tx
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <p className="mt-3">
              <Link className="underline" to="/f/$fleet/activity" params={{ fleet }}>
                All activity
              </Link>
            </p>
          </Panel>
        </div>
      )}
    </Page>
  );
}

const HEALTH: Record<string, string> = {
  ok: "Key OK",
  drift:
    "Key changed on QoreChain — not approved by your quorum yet. Their approvals are refused until you update the maintainer set.",
  "no-key": "No key on QoreChain",
  unchecked: "Not checked yet",
};

export function MaintainersPage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const qc = useQueryClient();
  const { session, sign, connect } = useWallet();
  const q = useQuery({
    queryKey: ["maintainers", fleet],
    queryFn: () =>
      api<{
        current: number;
        threshold: number;
        paused: boolean;
        members: { idx: number; address: string; keySha256: string; health: string }[];
        history: {
          version: number;
          threshold: number;
          tx: string | null;
          links: { explorer: string } | null;
          members: string[];
          dataSha256: string;
        }[];
      }>(`/api/v1/fleets/${fleet}/maintainers`),
  });
  const fl = useFleet(fleet);
  useFleetStream(fleet, [
    ["maintainers", fleet],
    ["fleet", fleet],
  ]);
  const [modal, setModal] = useState<"pause" | "resume" | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [data, setData] = useState("");

  const open = async (kind: "pause" | "resume") => {
    setMsg(null);
    setModal(kind);
    try {
      setData((await api<{ data: string }>(`/api/v1/fleets/${fleet}/statements`, { body: { kind } })).data);
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };
  const submit = async () => {
    if (!modal || !session) return;
    setBusy(true);
    setMsg(null);
    try {
      const s = await sign(data);
      await verifyLocally(session, data, s.classical);
      const r = await api<{ job?: number; collected?: number; need?: number }>(
        `/api/v1/fleets/${fleet}/${modal}`,
        { body: { signer: session, mldsaSig: s.mldsaSig } },
      );
      if (r.job) {
        await waitJob(r.job);
        setMsg({
          ok: true,
          text: modal === "pause" ? "Fleet paused. Devices stop installing." : "Fleet resumed.",
        });
        setModal(null);
      } else
        setMsg({
          ok: true,
          text: `Signature recorded: ${r.collected} of ${r.need}. Other maintainers sign the same statement.`,
        });
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["maintainers", fleet] }),
        qc.invalidateQueries({ queryKey: ["fleet", fleet] }),
      ]);
    } catch (e) {
      setMsg({
        ok: false,
        text:
          (e as { code?: number }).code === 4001
            ? "You closed QoreX without signing. Nothing was sent."
            : (e as Error).message,
      });
    } finally {
      setBusy(false);
    }
  };

  const d = q.data;
  return (
    <Page
      title="Maintainers"
      sub={d ? `Set version ${d.current} · quorum ${d.threshold} of ${d.members.length}` : undefined}
      actions={
        d && (
          <>
            <LinkButton to="/f/$fleet/maintainers/change" params={{ fleet }} variant="secondary">
              Replace a maintainer
            </LinkButton>
            <LinkButton to="/f/$fleet/maintainers/change" params={{ fleet }} variant="secondary">
              Change quorum
            </LinkButton>
            {d.paused ? (
              <Button onClick={() => void open("resume")}>Resume fleet</Button>
            ) : (
              <Button variant="danger" onClick={() => void open("pause")}>
                Pause fleet
              </Button>
            )}
          </>
        )
      }
    >
      {q.isLoading && <Skeleton label="Loading maintainers…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {msg && (
        <div className="mb-4">
          <Banner tone={msg.ok ? "ok" : "bad"}>{msg.text}</Banner>
        </div>
      )}
      {d && (
        <div className="space-y-6">
          <Panel title="Key health">
            <ul className="list-none p-0 divide-y divide-line">
              {d.members.map((m) => (
                <li key={m.address} className="py-3 flex flex-wrap gap-3 justify-between items-start">
                  <div className="min-w-0">
                    <Mono value={m.address} n={10} />
                    <p className="mono text-xs text-muted mt-1">key {m.keySha256.slice(0, 16)}…</p>
                  </div>
                  <div className="max-w-md text-sm">
                    <Chip tone={m.health === "ok" ? "ok" : m.health === "unchecked" ? "neutral" : "bad"}>
                      {m.health === "ok"
                        ? "Key OK"
                        : m.health === "drift"
                          ? "Key changed"
                          : m.health === "no-key"
                            ? "No key"
                            : "Unchecked"}
                    </Chip>
                    <p className="text-muted mt-1">{HEALTH[m.health]}</p>
                  </div>
                </li>
              ))}
            </ul>
          </Panel>
          <Panel title="Set history">
            <ol className="list-none p-0 space-y-3">
              {d.history.map((h) => (
                <li key={h.version} className="border border-line rounded p-3">
                  <p className="font-medium">
                    Set v{h.version} · quorum {h.threshold} of {h.members.length}{" "}
                    {h.links && (
                      <a className="underline text-sm ml-2" href={h.links.explorer} rel="noopener">
                        transaction
                      </a>
                    )}
                  </p>
                  <p className="mono text-xs text-muted break-all mt-1">SHA-256 {h.dataSha256}</p>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      )}
      <Modal
        open={modal !== null}
        onOpenChange={(o) => !o && setModal(null)}
        title={
          modal === "pause"
            ? `Pause ${fl.data?.name ?? "the fleet"}?`
            : `Resume ${fl.data?.name ?? "the fleet"}?`
        }
        description={
          modal === "pause"
            ? `Devices stop installing anything until ${d?.threshold ?? 2} maintainers resume. Any one maintainer can pause.`
            : `Resuming needs ${d?.threshold ?? 2} maintainer signatures.`
        }
      >
        <p className="font-medium mb-2">The exact text you sign</p>
        <pre
          tabIndex={0}
          className="log-line bg-bg border border-line rounded p-3 overflow-x-auto max-h-48 m-0"
        >
          {data || "Loading the statement…"}
        </pre>
        {msg && !msg.ok && (
          <p role="alert" className="text-bad mt-3">
            {msg.text}
          </p>
        )}
        <div className="flex gap-2 mt-4 flex-wrap">
          {session ? (
            <Button
              variant={modal === "pause" ? "danger" : "primary"}
              disabled={!data || busy}
              onClick={() => void submit()}
            >
              {busy ? "Waiting for QoreX…" : modal === "pause" ? "Sign pause" : "Sign resume"}
            </Button>
          ) : (
            <Button onClick={() => void connect()}>Connect QoreX</Button>
          )}
          <Button variant="secondary" onClick={() => setModal(null)}>
            Cancel
          </Button>
        </div>
      </Modal>
    </Page>
  );
}

export function ChangeMembersPage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const { session, sign, connect } = useWallet();
  const fl = useFleet(fleet);
  const [addrs, setAddrs] = useState<string[] | null>(null);
  const [k, setK] = useState<number | null>(null);
  const [rotate, setRotate] = useState(false);
  const [draft, setDraft] = useState<{
    version: number;
    data: string;
    need: { old: number; new: number };
  } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pend = useQuery({
    queryKey: ["draft", fleet, "set"],
    queryFn: () =>
      api<{
        version: number;
        data: string;
        need: { old: number; new: number };
        members: { address: string; signed: string[] }[];
        oldMembers: { address: string; signed: boolean }[] | null;
        kind: string;
      }>(`/api/v1/fleets/${fleet}/draft`),
    retry: 0,
    refetchInterval: draft ? 3000 : false,
  });
  const cur = fl.data;
  const list = addrs ?? cur?.members.map((m) => m.address) ?? [];
  const thr = k ?? cur?.threshold ?? 2;
  const d = pend.data && pend.data.kind === "update" ? pend.data : null;

  const propose = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ version: number; data: string; need: { old: number; new: number } }>(
        `/api/v1/fleets/${fleet}/set-drafts`,
        { body: { members: list, threshold: thr, rotateBeaconKey: rotate } },
      );
      setDraft(r);
      await pend.refetch();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const signIt = async () => {
    if (!session || !d) return;
    setBusy(true);
    setErr(null);
    try {
      const s = await sign(d.data);
      await verifyLocally(session, d.data, s.classical);
      await api(`/api/v1/fleets/${fleet}/set-signatures`, {
        body: { version: d.version, signer: session, mldsaSig: s.mldsaSig, classical: s.classical },
      });
      await pend.refetch();
    } catch (e) {
      setErr(
        (e as { code?: number }).code === 4001
          ? "You closed QoreX without signing. Nothing was sent."
          : (e as Error).message,
      );
    } finally {
      setBusy(false);
    }
  };
  const relay = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ job: number }>(`/api/v1/fleets/${fleet}/set-updates`, { body: {} });
      await waitJob(r.job);
      setMsg("The new maintainer set is live. Devices follow at their next check-in — no reflash.");
      await fl.refetch();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const oldSigned = d?.oldMembers?.filter((m) => m.signed).length ?? 0;
  const newSigned = d?.members.filter((m) => m.signed.includes("new")).length ?? 0;
  return (
    <Page title="Change the maintainer set" sub="Replace a maintainer or change the quorum.">
      {fl.isLoading && <Skeleton label="Loading the current set…" />}
      {msg && <Banner tone="ok">{msg}</Banner>}
      {cur && (
        <div className="grid gap-6 lg:grid-cols-2">
          <Panel title="New set">
            {list.map((a, i) => (
              <div key={i} className="mb-2">
                <label className="sr-only" htmlFor={`a${i}`}>
                  Maintainer {i + 1}
                </label>
                <input
                  id={`a${i}`}
                  className={`${inputCls} mono`}
                  value={a}
                  onChange={(e) => setAddrs(list.map((x, j) => (j === i ? e.target.value : x)))}
                  spellCheck={false}
                />
              </div>
            ))}
            <Field id="k" label="Quorum" help="How many must approve each release.">
              <input
                id="k"
                type="number"
                min={2}
                max={list.length}
                className={inputCls}
                value={thr}
                onChange={(e) => setK(Number(e.target.value))}
              />
            </Field>
            <label className="flex items-center gap-2 mt-3 min-h-[44px]">
              <input type="checkbox" checked={rotate} onChange={(e) => setRotate(e.target.checked)} /> Also
              rotate the fleet's freshness (beacon) key
            </label>
            {err && (
              <p role="alert" className="text-bad mt-3">
                {err}
              </p>
            )}
            {session ? (
              <Button className="mt-3" disabled={busy} onClick={() => void propose()}>
                {busy ? "Checking keys…" : "Draft the new set"}
              </Button>
            ) : (
              <Button className="mt-3" onClick={() => void connect()}>
                Connect QoreX
              </Button>
            )}
          </Panel>
          <Panel title="Collect signatures">
            {!d && !draft && <p className="text-muted">Draft a new set first.</p>}
            {d && (
              <>
                <p>
                  The current quorum ({d.need.old} of {cur.members.length}) and the new quorum ({d.need.new}{" "}
                  of {d.members.length}) must both sign. Devices accept the new set because the old quorum
                  signed it — no reflash.
                </p>
                <pre
                  tabIndex={0}
                  className="log-line bg-raised border border-line rounded p-3 overflow-x-auto max-h-56 mt-3 m-0"
                >
                  {d.data}
                </pre>
                <p className="mt-3 text-sm">
                  Old set: {oldSigned} of {d.need.old} signed · New set: {newSigned} of {d.need.new} signed
                </p>
                <div className="mt-3 flex gap-2 flex-wrap">
                  <Button variant="secondary" disabled={busy} onClick={() => void signIt()}>
                    Sign in QoreX
                  </Button>
                  <Button
                    disabled={busy || oldSigned < d.need.old || newSigned < d.need.new}
                    onClick={() => void relay()}
                  >
                    Apply the new set on QoreChain
                  </Button>
                </div>
              </>
            )}
          </Panel>
        </div>
      )}
    </Page>
  );
}

const KIND_LABEL: Record<string, string> = {
  FleetCreated: "Fleet created",
  SetUpdated: "Maintainer set updated",
  ReleaseProposed: "Release proposed",
  ApprovalRecorded: "Approval recorded",
  ReleaseReady: "Release ready",
  ReleaseRevoked: "Release revoked",
  FleetPaused: "Fleet paused",
  FleetResumed: "Fleet resumed",
  DeviceEnrolled: "Device enrolled",
  DeviceRemoved: "Device removed",
  InstallRecorded: "Install receipt recorded",
};

export function ActivityPage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const [kind, setKind] = useState("");
  const [pages, setPages] = useState<number[]>([]);
  const cursor = pages[pages.length - 1];
  const q = useQuery({
    queryKey: ["activity", fleet, kind, cursor],
    queryFn: () =>
      api<{
        events: {
          id: number;
          kind: string;
          at: number;
          block: number;
          links: { explorer: string } | null;
          payload: Record<string, unknown>;
        }[];
        next: number | null;
      }>(
        `/api/v1/fleets/${fleet}/activity?limit=15${kind ? `&kind=${kind}` : ""}${cursor ? `&cursor=${cursor}` : ""}`,
      ),
  });
  useFleetStream(fleet, [["activity", fleet]]);
  return (
    <Page title="Activity" sub="Every contract event, indexed from QoreChain.">
      <div className="mb-4">
        <label className="mr-2" htmlFor="kind">
          Event type
        </label>
        <select
          id="kind"
          className={`${inputCls} !w-auto`}
          value={kind}
          onChange={(e) => {
            setKind(e.target.value);
            setPages([]);
          }}
        >
          <option value="">All events</option>
          {Object.entries(KIND_LABEL).map(([k, l]) => (
            <option key={k} value={k}>
              {l}
            </option>
          ))}
        </select>
      </div>
      {q.isLoading && <Skeleton label="Loading activity…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {q.data && q.data.events.length === 0 && (
        <Empty title="No activity yet.">
          Events appear here a few seconds after they are confirmed on QoreChain.
        </Empty>
      )}
      {q.data && q.data.events.length > 0 && (
        <ol className="list-none p-0 border border-line rounded bg-panel divide-y divide-line">
          {q.data.events.map((e) => (
            <li key={e.id} className="p-3 flex flex-wrap gap-x-4 gap-y-1 items-baseline">
              <span className="font-medium">{KIND_LABEL[e.kind] ?? e.kind}</span>
              <span className="text-muted text-sm">
                {ago(e.at)} · block {e.block}
              </span>
              {e.links && (
                <a className="underline text-sm" href={e.links.explorer} rel="noopener">
                  View transaction
                </a>
              )}
              {typeof e.payload["args"] === "object" && "counter" in (e.payload["args"] as object) && (
                <span className="mono text-sm">
                  counter {String((e.payload["args"] as { counter: unknown }).counter)}
                </span>
              )}
            </li>
          ))}
        </ol>
      )}
      <div className="mt-4 flex gap-2">
        <Button
          variant="secondary"
          disabled={pages.length === 0}
          onClick={() => setPages((p) => p.slice(0, -1))}
        >
          Newer
        </Button>
        <Button
          variant="secondary"
          disabled={!q.data?.next}
          onClick={() => q.data?.next && setPages((p) => [...p, q.data!.next!])}
        >
          Older
        </Button>
      </div>
    </Page>
  );
}
void Code;
