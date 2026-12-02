import { useRef, useState } from "react";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { parseEspImage, ImageError, sha256Hex } from "@kiln/core";
import { api, ago } from "../lib";
import {
  Banner,
  Button,
  Chip,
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
import { useFleet } from "./fleet";

export function ReleasesPage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const q = useQuery({
    queryKey: ["releases", fleet],
    queryFn: () =>
      api<{
        threshold: number;
        releases: {
          counter: number;
          version: string;
          status: string;
          approvals: number;
          pending: number;
          installedOn: number;
          devices: number;
        }[];
      }>(`/api/v1/fleets/${fleet}/releases`),
  });
  useFleetStream(fleet, [["releases", fleet]]);
  const rows = q.data?.releases ?? [];
  const stale = rows.filter((r) => r.status === "stale");
  const rest = rows.filter((r) => r.status !== "stale");
  const Row = (r: (typeof rows)[number]) => (
    <tr key={r.counter} className="border-b border-line last:border-0">
      <th scope="row" className="p-3 font-medium">
        <Link
          className="underline mono"
          to="/f/$fleet/releases/$counter"
          params={{ fleet, counter: String(r.counter) }}
        >
          {r.version}
        </Link>
      </th>
      <td className="p-3">counter {r.counter}</td>
      <td className="p-3">
        {r.approvals}/{q.data!.threshold} approvals{r.pending ? ` (+${r.pending} pending)` : ""}
      </td>
      <td className="p-3">{releaseChip(r.status)}</td>
      <td className="p-3">
        installed on {r.installedOn}/{r.devices} devices
      </td>
    </tr>
  );
  return (
    <Page
      title="Releases"
      actions={
        <LinkButton to="/f/$fleet/releases/new" params={{ fleet }}>
          New release
        </LinkButton>
      }
    >
      {q.isLoading && <Skeleton label="Loading releases…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {q.data && rows.length === 0 && (
        <Empty
          title="No releases yet."
          action={
            <LinkButton to="/f/$fleet/releases/new" params={{ fleet }}>
              New release
            </LinkButton>
          }
        >
          Upload an ESP-IDF <span className="mono">.bin</span> or run{" "}
          <span className="mono">kiln release create</span> in CI.
        </Empty>
      )}
      {rest.length > 0 && (
        <div className="overflow-x-auto border border-line rounded bg-panel">
          <table className="w-full text-left">
            <caption className="sr-only">Releases</caption>
            <tbody>{rest.map(Row)}</tbody>
          </table>
        </div>
      )}
      {stale.length > 0 && (
        <>
          <h2 className="text-lg font-semibold mt-8 mb-2">Stale — the maintainer set changed</h2>
          <p className="text-sm text-muted mb-2">
            These need approvals under the current set. Open one to re-approve.
          </p>
          <div className="overflow-x-auto border border-line rounded bg-panel">
            <table className="w-full text-left">
              <tbody>{stale.map(Row)}</tbody>
            </table>
          </div>
        </>
      )}
    </Page>
  );
}

export function NewReleasePage() {
  const { fleet } = useParams({ strict: false }) as { fleet: string };
  const nav = useNavigate();
  const { session, sign, connect } = useWallet();
  const fl = useFleet(fleet);
  const latest = Math.max(0, ...(fl.data?.releases.map((r) => r.counter) ?? [0]));
  const inp = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<{ name: string; bytes: Uint8Array } | null>(null);
  const [info, setInfo] = useState<ReturnType<typeof parseEspImage> | null>(null);
  const [parseErr, setParseErr] = useState<string | null>(null);
  const [counter, setCounter] = useState<number | null>(null);
  const [seal, setSeal] = useState(false);
  const [stmt, setStmt] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const c = counter ?? latest + 1;

  const onFile = async (f: File | undefined) => {
    setParseErr(null);
    setInfo(null);
    setStmt(null);
    setErr(null);
    if (!f) return;
    const bytes = new Uint8Array(await f.arrayBuffer());
    setFile({ name: f.name, bytes });
    try {
      const i = parseEspImage(bytes);
      if (i.target !== "esp32c3") setParseErr(`This image is for ${i.target}; this fleet runs esp32c3.`);
      else setInfo(i);
    } catch (e) {
      setParseErr(e instanceof ImageError ? e.message : "This file isn't an ESP-IDF app image.");
    }
  };
  const counterErr =
    c <=
    (fl.data?.releases.filter((r) => r.status === "ready").reduce((m, r) => Math.max(m, r.counter), 0) ?? 0)
      ? `Counter must be higher than ${fl.data?.releases.filter((r) => r.status === "ready").reduce((m, r) => Math.max(m, r.counter), 0)}.`
      : null;

  const preview = async () => {
    if (!file || !info) return;
    setBusy(true);
    setErr(null);
    try {
      const fd = new FormData();
      fd.set("file", new Blob([file.bytes as BlobPart]), file.name);
      const up = await api<{ sha256: string }>(`/api/v1/fleets/${fleet}/artifacts`, { form: fd });
      const d = await api<{ data: string }>(`/api/v1/fleets/${fleet}/releases/draft`, {
        body: { artifactSha256: up.sha256, counter: c, sealed: seal },
      });
      setStmt(d.data);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const approve = async () => {
    if (!stmt || !session) return;
    setBusy(true);
    setErr(null);
    try {
      const s = await sign(stmt);
      await verifyLocally(session, stmt, s.classical);
      const r = await api<{ job?: number }>(`/api/v1/fleets/${fleet}/releases/${c}/approvals`, {
        body: { signer: session, mldsaSig: s.mldsaSig, classical: s.classical },
      });
      if (r.job) await waitJob(r.job);
      await nav({ to: "/f/$fleet/releases/$counter", params: { fleet, counter: String(c) } });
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
  return (
    <Page title="New release" sub="Upload the app image from build/ after idf.py build.">
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel>
          <div
            role="button"
            tabIndex={0}
            onClick={() => inp.current?.click()}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && inp.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              void onFile(e.dataTransfer.files[0]);
            }}
            className="border-2 border-dashed border-line rounded p-8 text-center cursor-pointer hover:border-accent"
            aria-label="Choose the app .bin file"
          >
            <p className="font-medium">
              Drop your app <span className="mono">.bin</span> here (from <span className="mono">build/</span>{" "}
              after <span className="mono">idf.py build</span>)
            </p>
            <p className="text-sm text-muted mt-1">or press Enter to choose a file</p>
            <input
              ref={inp}
              type="file"
              accept=".bin"
              className="sr-only"
              tabIndex={-1}
              onChange={(e) => void onFile(e.target.files?.[0])}
              data-testid="bin-input"
            />
          </div>
          {parseErr && (
            <p role="alert" className="text-bad mt-3">
              {parseErr}
            </p>
          )}
          {info && (
            <p className="mt-3" role="status">
              Found {info.projectName} {info.version}, ESP-IDF {info.idfVersion}, target {info.target},{" "}
              {info.size} bytes, SHA-256 <Mono value={info.sha256} n={8} />
            </p>
          )}
          {info && (
            <div className="mt-4 space-y-4">
              <Field
                id="ctr"
                label="Anti-rollback counter"
                help="Devices refuse any release whose counter isn't higher than what they run."
              >
                <input
                  id="ctr"
                  type="number"
                  min={1}
                  className={inputCls}
                  value={c}
                  onChange={(e) => setCounter(Number(e.target.value))}
                  aria-invalid={!!counterErr}
                />
              </Field>
              {counterErr && (
                <p role="alert" className="text-bad text-sm">
                  {counterErr}
                </p>
              )}
              <label className="flex items-start gap-2 min-h-[44px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={seal}
                  disabled
                  aria-describedby="seal-help"
                  onChange={(e) => setSeal(e.target.checked)}
                />
                <span>
                  <span className="font-medium">Seal this image for enrolled devices only</span>
                  <span id="seal-help" className="block text-sm text-muted">
                    Not available in this build: sealed (encrypted) releases are designed but not implemented
                    yet. Releases are published as plain images.
                  </span>
                </span>
              </label>
              {err && (
                <p role="alert" className="text-bad">
                  {err}
                </p>
              )}
              {!stmt &&
                (session ? (
                  <Button disabled={busy || !!counterErr} onClick={() => void preview()}>
                    {busy ? "Uploading…" : "Preview what maintainers will sign"}
                  </Button>
                ) : (
                  <Button onClick={() => void connect()}>Connect QoreX</Button>
                ))}
            </div>
          )}
        </Panel>
        <Panel title="What maintainers will sign">
          {!stmt ? (
            <p className="text-muted">
              The exact statement text appears here after you upload an image. Every maintainer signs this
              text, byte for byte.
            </p>
          ) : (
            <>
              <pre
                tabIndex={0}
                className="log-line bg-raised border border-line rounded p-3 overflow-x-auto m-0"
                data-testid="statement"
              >
                {stmt}
              </pre>
              {err && (
                <p role="alert" className="text-bad mt-3">
                  {err}
                </p>
              )}
              <div className="mt-4">
                <Button disabled={busy} onClick={() => void approve()}>
                  {busy ? "Waiting for QoreX…" : "Approve and propose"}
                </Button>
              </div>
              <p className="text-sm text-muted mt-2">
                Your approval proposes the release on QoreChain. Other maintainers approve the same statement.
              </p>
            </>
          )}
        </Panel>
      </div>
    </Page>
  );
}
void sha256Hex;

interface Detail {
  counter: number;
  version: string;
  project: string;
  status: string;
  setVersion: number;
  currentSetVersion: number;
  threshold: number;
  statement: string;
  imageSha256: string;
  imageSize: number;
  payload: string;
  links: {
    proposed: { explorer: string } | null;
    ready: { explorer: string } | null;
    revoked: { explorer: string } | null;
  };
  revokeReason: string | null;
  approvals: {
    idx: number;
    address: string;
    state: string;
    tx: string | null;
    error: string | null;
    createdAt: number | null;
    links: { explorer: string } | null;
    health: string;
  }[];
  rollout: {
    device: string;
    lastCheckin: number | null;
    lastCounter: number;
    receipt: { result: string; code: string; state: string; links: { explorer: string } | null } | null;
  }[];
}

export function ReleaseDetail() {
  const { fleet, counter } = useParams({ strict: false }) as { fleet: string; counter: string };
  const qc = useQueryClient();
  const { session, sign, connect } = useWallet();
  const q = useQuery({
    queryKey: ["release", fleet, counter],
    queryFn: () => api<Detail>(`/api/v1/fleets/${fleet}/releases/${counter}`),
  });
  useFleetStream(fleet, [["release", fleet, counter]]);
  const [revoke, setRevoke] = useState(false);
  const [reason, setReason] = useState("");
  const [rdata, setRdata] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const d = q.data;
  const mine = d?.approvals.find((a) => session && a.address === ("0x" + session).toLowerCase());
  void mine;
  const approvedByMe = d?.approvals.some(
    (a) => a.state === "onchain" && session !== null && a.address.length > 0 && matches(a.address, session),
  );
  const isMember = d?.approvals.some((a) => session !== null && matches(a.address, session));

  const doApprove = async () => {
    if (!d || !session) return;
    setBusy(true);
    setMsg(null);
    try {
      const s = await sign(d.statement);
      await verifyLocally(session, d.statement, s.classical);
      const r = await api<{ job?: number }>(`/api/v1/fleets/${fleet}/releases/${counter}/approvals`, {
        body: { signer: session, mldsaSig: s.mldsaSig, classical: s.classical },
      });
      if (r.job) await waitJob(r.job);
      setMsg({ ok: true, text: "Approval recorded on QoreChain." });
      await qc.invalidateQueries({ queryKey: ["release", fleet, counter] });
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
  const openRevoke = async () => {
    setRevoke(true);
    setMsg(null);
  };
  const prepRevoke = async () => {
    if (!/^[A-Za-z0-9 .,:;()_-]{1,120}$/.test(reason)) {
      setMsg({ ok: false, text: "Reason: letters, numbers and . , : ; ( ) _ - only, up to 120 characters." });
      return;
    }
    try {
      setRdata(
        (
          await api<{ data: string }>(`/api/v1/fleets/${fleet}/statements`, {
            body: { kind: "revoke", counter: Number(counter), reason },
          })
        ).data,
      );
      setMsg(null);
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    }
  };
  const signRevoke = async () => {
    if (!session) return;
    setBusy(true);
    try {
      const s = await sign(rdata);
      const r = await api<{ job?: number; collected?: number; need?: number }>(
        `/api/v1/fleets/${fleet}/releases/${counter}/revoke`,
        { body: { signer: session, mldsaSig: s.mldsaSig, reason } },
      );
      if (r.job) {
        await waitJob(r.job);
        setRevoke(false);
        setMsg({ ok: true, text: "Revoked on QoreChain. The next fleet status lists it." });
      } else
        setMsg({
          ok: true,
          text: `Signature recorded: ${r.collected} of ${r.need}. Other maintainers sign the same statement.`,
        });
      await qc.invalidateQueries({ queryKey: ["release", fleet, counter] });
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };
  const count = d?.approvals.filter((a) => a.state === "onchain").length ?? 0;
  return (
    <Page
      title={d ? `${d.project} ${d.version}` : "Release"}
      sub={
        d ? (
          <>
            counter {d.counter} · {releaseChip(d.status)}
          </>
        ) : undefined
      }
    >
      {q.isLoading && <Skeleton label="Loading the release…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {msg && (
        <div className="mb-4">
          <Banner tone={msg.ok ? "ok" : "bad"}>{msg.text}</Banner>
        </div>
      )}
      {d && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-6">
            <Panel title="Approvals">
              <p className="font-medium" aria-live="polite">
                {count} of {d.threshold} approvals
              </p>
              {d.status === "ready" && (
                <Banner tone="ok">Ready to install. Devices will pick it up at their next check-in.</Banner>
              )}
              {d.status === "stale" && (
                <Banner>
                  The maintainer set changed after this release was proposed. Re-approve under set v
                  {d.currentSetVersion}.
                </Banner>
              )}
              <ul className="list-none p-0 mt-3 divide-y divide-line">
                {d.approvals.map((a) => (
                  <li key={a.idx} className="py-2 flex flex-wrap gap-2 items-center justify-between">
                    <span className="mono break-all text-sm">
                      {a.address.slice(0, 10)}…{a.address.slice(-6)}
                    </span>
                    <span className="text-sm">
                      {a.state === "onchain" ? (
                        <>
                          <Chip tone="ok">Approved</Chip>{" "}
                          <span className="text-muted">{ago(a.createdAt)} · verified on QoreChain</span>{" "}
                          {a.links && (
                            <a className="underline" href={a.links.explorer} rel="noopener">
                              tx
                            </a>
                          )}
                        </>
                      ) : a.state === "refused" ? (
                        <Chip tone="bad">Refused on chain: {a.error}</Chip>
                      ) : a.state === "none" ? (
                        <Chip tone="neutral">Waiting</Chip>
                      ) : (
                        <Chip tone="warn">Pending on chain</Chip>
                      )}
                      {a.health === "drift" && (
                        <>
                          {" "}
                          <Chip tone="bad">Key changed</Chip>
                        </>
                      )}
                    </span>
                  </li>
                ))}
              </ul>
              {d.status !== "revoked" &&
                (isMember && !approvedByMe ? (
                  <Button className="mt-4" disabled={busy} onClick={() => void doApprove()}>
                    {busy ? "Waiting for QoreX…" : "Approve in QoreX"}
                  </Button>
                ) : !session ? (
                  <Button className="mt-4" onClick={() => void connect()}>
                    Connect QoreX to approve
                  </Button>
                ) : isMember ? (
                  <p className="mt-3 text-sm text-muted">Already approved</p>
                ) : (
                  <p className="mt-3 text-sm text-muted">Your account is not a maintainer of this fleet.</p>
                ))}
            </Panel>
            <Panel title="Exact text each maintainer signs">
              <pre
                tabIndex={0}
                className="log-line bg-raised border border-line rounded p-3 overflow-x-auto m-0"
              >
                {d.statement}
              </pre>
            </Panel>
          </div>
          <div className="space-y-6">
            <Panel title="Rollout">
              {d.rollout.length === 0 ? (
                <p className="text-muted">No enrolled devices yet.</p>
              ) : (
                <ul className="list-none p-0 space-y-2 text-sm">
                  {d.rollout.map((r) => (
                    <li key={r.device}>
                      <span className="mono">{r.device.slice(0, 10)}…</span> —{" "}
                      {r.receipt?.result === "installed" ? (
                        <>
                          Installed (signed receipt
                          {r.receipt.links && (
                            <>
                              {" "}
                              ,{" "}
                              <a className="underline" href={r.receipt.links.explorer} rel="noopener">
                                tx
                              </a>
                            </>
                          )}
                          )
                        </>
                      ) : r.receipt?.result === "refused" ? (
                        `Refused — ${r.receipt.code}`
                      ) : r.receipt?.result === "rolled-back" ? (
                        "Rolled back — failed self-test"
                      ) : (
                        "Not checked in yet"
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="Chain links">
              <ul className="list-none p-0 space-y-1 text-sm">
                {d.links.proposed && (
                  <li>
                    <a className="underline" href={d.links.proposed.explorer} rel="noopener">
                      Proposed
                    </a>
                  </li>
                )}
                {d.links.ready && (
                  <li>
                    <a className="underline" href={d.links.ready.explorer} rel="noopener">
                      Ready
                    </a>
                  </li>
                )}
                {d.links.revoked && (
                  <li>
                    <a className="underline" href={d.links.revoked.explorer} rel="noopener">
                      Revoked{d.revokeReason ? `: ${d.revokeReason}` : ""}
                    </a>
                  </li>
                )}
              </ul>
              <p className="mt-3 text-sm">
                Image SHA-256 <Mono value={d.imageSha256} n={10} /> · {d.imageSize} bytes · {d.payload}
              </p>
            </Panel>
            {d.status !== "revoked" && (
              <Panel title="Danger zone" tone="danger">
                <Button variant="danger" onClick={() => void openRevoke()}>
                  Revoke this release
                </Button>
              </Panel>
            )}
          </div>
        </div>
      )}
      <Modal
        open={revoke}
        onOpenChange={setRevoke}
        title={`Revoke ${d?.version ?? "this release"}?`}
        description={`Devices that haven't installed it will refuse it. Devices already running it keep running it until a newer release is approved — they never go back to an older version. Needs ${d?.threshold ?? 2} maintainer signatures.`}
      >
        <Field id="why" label="Reason">
          <input
            id="why"
            className={inputCls}
            value={reason}
            onChange={(e) => {
              setReason(e.target.value);
              setRdata("");
            }}
          />
        </Field>
        {!rdata && (
          <Button className="mt-3" variant="secondary" onClick={() => void prepRevoke()}>
            Show the text to sign
          </Button>
        )}
        {rdata && (
          <pre
            tabIndex={0}
            className="log-line bg-bg border border-line rounded p-3 overflow-x-auto mt-3 m-0"
          >
            {rdata}
          </pre>
        )}
        {msg && !msg.ok && (
          <p role="alert" className="text-bad mt-2">
            {msg.text}
          </p>
        )}
        <div className="flex gap-2 mt-4 flex-wrap">
          {session ? (
            <Button variant="danger" disabled={!rdata || busy} onClick={() => void signRevoke()}>
              {busy ? "Waiting for QoreX…" : "Sign revocation"}
            </Button>
          ) : (
            <Button onClick={() => void connect()}>Connect QoreX</Button>
          )}
          <Button variant="secondary" onClick={() => setRevoke(false)}>
            Cancel
          </Button>
        </div>
      </Modal>
    </Page>
  );
}
const matches = (addr0x: string, session: string): boolean => {
  try {
    return session.startsWith("qor1")
      ? bech32To0x(session) === addr0x.toLowerCase()
      : session.toLowerCase() === addr0x.toLowerCase();
  } catch {
    return false;
  }
};
/* bech32 (qor1) -> 20-byte hex without a dependency */
function bech32To0x(s: string): string {
  const CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const data = s
    .slice(s.lastIndexOf("1") + 1, -6)
    .split("")
    .map((c) => CH.indexOf(c));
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

/** /approve/:fleet/:counter — the deep link a maintainer opens to approve one release. */
export function ApprovePage() {
  const { fleet, counter } = useParams({ strict: false }) as { fleet: string; counter: string };
  const { session, sign, connect } = useWallet();
  const q = useQuery({
    queryKey: ["release", fleet, counter],
    queryFn: () => api<Detail>(`/api/v1/fleets/${fleet}/releases/${counter}`),
  });
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const d = q.data;
  const isMember = !!d && !!session && d.approvals.some((a) => matches(a.address, session));
  const done =
    !!d && !!session && d.approvals.some((a) => matches(a.address, session) && a.state === "onchain");
  const drift =
    !!d && !!session && d.approvals.some((a) => matches(a.address, session) && a.health === "drift");
  const go = async () => {
    if (!d || !session) return;
    setBusy(true);
    setMsg(null);
    try {
      const s = await sign(d.statement);
      await verifyLocally(session, d.statement, s.classical);
      const r = await api<{ job?: number }>(`/api/v1/fleets/${fleet}/releases/${counter}/approvals`, {
        body: { signer: session, mldsaSig: s.mldsaSig, classical: s.classical },
      });
      setMsg({ ok: true, text: "Sent. Waiting for QoreChain to confirm…" });
      if (r.job) await waitJob(r.job);
      setMsg({ ok: true, text: "Approved. Your signature was verified on QoreChain by pqcVerify." });
      await q.refetch();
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
  return (
    <Page
      title={d ? `Approve ${d.version}` : "Approve a release"}
      sub={
        d ? (
          <>
            counter {d.counter} · {releaseChip(d.status)}
          </>
        ) : undefined
      }
    >
      {q.isLoading && <Skeleton label="Loading the release…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {d && (
        <div className="max-w-3xl space-y-4">
          <Panel title="Exact text you sign">
            <pre
              tabIndex={0}
              className="log-line bg-raised border border-line rounded p-3 overflow-x-auto m-0"
            >
              {d.statement}
            </pre>
          </Panel>
          {d.status === "revoked" && (
            <Banner tone="bad">This release was revoked. It can't be approved.</Banner>
          )}
          {d.status === "stale" && (
            <Banner>
              The maintainer set changed. Open the release page to re-approve under set v{d.currentSetVersion}
              .
            </Banner>
          )}
          {drift && (
            <Banner tone="bad">
              Key changed on QoreChain — not approved by your quorum yet. Your approvals are refused until the
              maintainer set is updated.
            </Banner>
          )}
          {session && !isMember && <Banner>Your account is not a maintainer of this fleet.</Banner>}
          {done && <Banner tone="ok">Already approved.</Banner>}
          {msg && <Banner tone={msg.ok ? "ok" : "bad"}>{msg.text}</Banner>}
          {!session ? (
            <Button onClick={() => void connect()}>Connect QoreX</Button>
          ) : (
            <Button
              disabled={busy || !isMember || done || drift || d.status === "revoked" || d.status === "stale"}
              onClick={() => void go()}
            >
              {busy ? "Waiting for QoreX…" : "Approve in QoreX"}
            </Button>
          )}
        </div>
      )}
    </Page>
  );
}
