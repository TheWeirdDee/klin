import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib";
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
  Mono,
  Page,
  Panel,
  Skeleton,
} from "../ui";
import { useWallet } from "../qorex";
import { verifyLocally, waitJob } from "../hooks";

export function FleetsPage() {
  const q = useQuery({
    queryKey: ["fleets"],
    queryFn: () =>
      api<{
        fleets: {
          fleet: string;
          name: string;
          devices: number;
          threshold: number;
          members: number;
          latestVersion: string | null;
          paused: boolean;
        }[];
      }>("/api/v1/fleets"),
  });
  return (
    <Page title="Fleets" actions={<LinkButton to="/fleets/new">Create a fleet</LinkButton>}>
      {q.isLoading && <Skeleton label="Loading fleets…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {q.data && q.data.fleets.length === 0 && (
        <Empty title="No fleets yet." action={<LinkButton to="/fleets/new">Create a fleet</LinkButton>}>
          A fleet is a group of devices that trust the same maintainers.
        </Empty>
      )}
      {q.data && q.data.fleets.length > 0 && (
        <div className="overflow-x-auto border border-line rounded bg-panel">
          <table className="w-full text-left">
            <caption className="sr-only">Fleets</caption>
            <thead>
              <tr className="border-b border-line text-sm text-muted">
                <th scope="col" className="p-3">
                  Fleet
                </th>
                <th scope="col" className="p-3">
                  Devices
                </th>
                <th scope="col" className="p-3">
                  Quorum
                </th>
                <th scope="col" className="p-3">
                  Latest
                </th>
                <th scope="col" className="p-3">
                  Status
                </th>
              </tr>
            </thead>
            <tbody>
              {q.data.fleets.map((f) => (
                <tr key={f.fleet} className="border-b border-line last:border-0">
                  <th scope="row" className="p-3 font-medium">
                    <Link to="/f/$fleet" params={{ fleet: f.fleet }} className="underline">
                      {f.name}
                    </Link>
                  </th>
                  <td className="p-3">{f.devices} devices</td>
                  <td className="p-3">
                    quorum {f.threshold} of {f.members}
                  </td>
                  <td className="p-3 mono">{f.latestVersion ?? "none yet"}</td>
                  <td className="p-3">
                    {f.paused ? <Chip tone="warn">Paused</Chip> : <Chip tone="ok">Active</Chip>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}

const keyLabel: Record<string, [string, "ok" | "bad" | "warn"]> = {
  ok: ["Key OK", "ok"],
  "no-key": ["No key on QoreChain", "bad"],
  "no-proof": ["Key registered without proof — not allowed", "bad"],
  "wrong-algorithm": ["Not an ML-DSA-87 key", "bad"],
};

export function NewFleetPage() {
  const { session, sign, wallet, connect } = useWallet();
  const qc = useQueryClient();
  const params = new URLSearchParams(typeof window === "undefined" ? "" : window.location.search);
  const resume = params.get("fleet");
  const [step, setStep] = useState(resume ? 4 : 1);
  const [name, setName] = useState("");
  const [addrs, setAddrs] = useState<string[]>(["", ""]);
  const [k, setK] = useState(2);
  const [fleet, setFleet] = useState<string | null>(resume);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [keys, setKeys] = useState<{ address: string; status: string }[] | null>(null);
  const [created, setCreated] = useState<{ tx?: string } | null>(null);
  const [signErr, setSignErr] = useState<string | null>(null);
  const members = addrs.map((a) => a.trim()).filter(Boolean);

  const draft = useQuery({
    queryKey: ["draft", fleet],
    enabled: !!fleet && step === 4,
    queryFn: () =>
      api<{
        data: string;
        name: string;
        state: string;
        members: { idx: number; address: string; signed: string[] }[];
        version: number;
      }>(`/api/v1/fleets/${fleet}/draft`),
    refetchInterval: 3000,
  });
  const nameOk = /^[A-Za-z0-9 ._-]{1,48}$/.test(name) && name === name.trim();

  const submitDraft = async () => {
    setBusy(true);
    setErr(null);
    try {
      const d = await api<{ fleet: string; members: { address: string; status: string }[] }>(
        "/api/v1/fleets/draft",
        { body: { name, members, threshold: k } },
      );
      setFleet(d.fleet);
      setKeys(d.members);
      setStep(4);
      window.history.replaceState(null, "", `/fleets/new?fleet=${d.fleet}`);
    } catch (e) {
      if (e instanceof ApiError && e.code === "MEMBER_KEYS")
        setKeys((e.details as { members: { address: string; status: string }[] }).members);
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  const signAsMe = async () => {
    if (!draft.data || !session) return;
    setSignErr(null);
    setBusy(true);
    try {
      const s = await sign(draft.data.data);
      await verifyLocally(session, draft.data.data, s.classical);
      await api(`/api/v1/fleets/${fleet}/set-signatures`, {
        body: { version: draft.data.version, signer: session, mldsaSig: s.mldsaSig, classical: s.classical },
      });
      await draft.refetch();
    } catch (e) {
      const c = (e as { code?: number }).code;
      setSignErr(c === 4001 ? "You closed QoreX without signing. Nothing was sent." : (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const allSigned = !!draft.data && draft.data.members.every((m) => m.signed.length > 0);
  const create = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api<{ job: number }>(`/api/v1/fleets/${fleet}/create`, { body: {} });
      const j = await waitJob(r.job);
      setCreated({ tx: j.links?.explorer });
      await qc.invalidateQueries({ queryKey: ["fleets"] });
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  if (created) {
    return (
      <Page
        title={`${name || draft.data?.name || "Your fleet"} is live.`}
        sub={
          <>
            Fleet ID <Mono value={fleet!} full />. Next: build your device firmware with this fleet ID.
          </>
        }
      >
        <Banner tone="ok">
          The fleet exists on QoreChain. The contract checked every maintainer's key and signature.
        </Banner>
        {created.tx && (
          <p className="mt-3">
            <a className="underline" href={created.tx} rel="noopener">
              View the transaction
            </a>
          </p>
        )}
        <div className="mt-6 flex flex-wrap gap-3">
          <LinkButton to="/f/$fleet" params={{ fleet: fleet! }}>
            Open the fleet
          </LinkButton>
          <LinkButton to="/f/$fleet/devices/new" params={{ fleet: fleet! }} variant="secondary">
            Enrol a device
          </LinkButton>
        </div>
      </Page>
    );
  }
  return (
    <Page title="Create a fleet" sub={`Step ${step} of 4`}>
      <ol className="flex gap-2 mb-6 list-none p-0" aria-label="Progress">
        {["Name", "Maintainers", "Quorum", "Sign"].map((l, i) => (
          <li
            key={l}
            aria-current={step === i + 1 ? "step" : undefined}
            className={`mono text-xs border rounded px-2 py-1 ${step === i + 1 ? "border-accent text-accent" : "border-line text-muted"}`}
          >
            {i + 1} {l}
          </li>
        ))}
      </ol>
      <div className="max-w-2xl space-y-5">
        {step === 1 && (
          <Panel>
            <Field
              id="fname"
              label="Fleet name"
              help="Shown to maintainers when they approve. Letters, numbers, spaces, dots, dashes; up to 48."
            >
              <input
                id="fname"
                className={inputCls}
                value={name}
                onChange={(e) => setName(e.target.value)}
                aria-invalid={name.length > 0 && !nameOk}
                aria-describedby="fname-help"
                autoComplete="off"
              />
            </Field>
            {name.length > 0 && !nameOk && (
              <p role="alert" className="text-bad text-sm mt-2">
                Use letters, numbers, spaces, dots and dashes, up to 48, no leading or trailing space.
              </p>
            )}
            <div className="mt-4">
              <Button disabled={!nameOk} onClick={() => setStep(2)}>
                Next
              </Button>
            </div>
          </Panel>
        )}
        {step === 2 && (
          <Panel>
            <p className="font-medium">Maintainer addresses (qor1…)</p>
            <p className="text-sm text-muted">
              2 to 7 people. Each needs a post-quantum key registered on QoreChain with proof of possession.
            </p>
            <div className="space-y-3 mt-3">
              {addrs.map((a, i) => {
                const st = keys?.find((x) => x.address.toLowerCase() === a.trim().toLowerCase() || false);
                return (
                  <div key={i} className="flex gap-2 items-start">
                    <div className="flex-1">
                      <label className="sr-only" htmlFor={`m${i}`}>
                        Maintainer {i + 1} address
                      </label>
                      <input
                        id={`m${i}`}
                        className={`${inputCls} mono`}
                        value={a}
                        placeholder="qor1…"
                        onChange={(e) => setAddrs((p) => p.map((x, j) => (j === i ? e.target.value : x)))}
                        autoComplete="off"
                        spellCheck={false}
                      />
                      {keys && st && (
                        <p className={`text-sm mt-1 ${st.status === "ok" ? "text-ok" : "text-bad"}`}>
                          {keyLabel[st.status]?.[0] ?? st.status}
                        </p>
                      )}
                    </div>
                    {addrs.length > 2 && (
                      <Button
                        variant="ghost"
                        aria-label={`Remove maintainer ${i + 1}`}
                        onClick={() => setAddrs((p) => p.filter((_, j) => j !== i))}
                      >
                        ✕
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
            <div className="mt-3 flex gap-2 flex-wrap">
              {addrs.length < 7 && (
                <Button variant="secondary" onClick={() => setAddrs((p) => [...p, ""])}>
                  Add maintainer
                </Button>
              )}
            </div>
            {err !== null && (
              <div className="mt-4">
                <ErrorBox error={err} />
              </div>
            )}
            <div className="mt-4 flex gap-2">
              <Button variant="secondary" onClick={() => setStep(1)}>
                Back
              </Button>
              <Button
                disabled={members.length < 2}
                onClick={() => {
                  setErr(null);
                  setStep(3);
                }}
              >
                Next
              </Button>
            </div>
          </Panel>
        )}
        {step === 3 && (
          <Panel>
            <Field
              id="quorum"
              label="How many must approve each release?"
              help="At least 2. Kiln never lets one key act alone."
            >
              <div className="flex items-center gap-3">
                <Button variant="secondary" aria-label="Fewer" disabled={k <= 2} onClick={() => setK(k - 1)}>
                  −
                </Button>
                <output id="quorum" className="mono text-2xl w-12 text-center" aria-live="polite">
                  {k}
                </output>
                <Button
                  variant="secondary"
                  aria-label="More"
                  disabled={k >= members.length}
                  onClick={() => setK(k + 1)}
                >
                  +
                </Button>
                <span className="text-muted">of {members.length}</span>
              </div>
            </Field>
            {!session && (
              <div className="mt-4">
                <Banner>
                  Sign in with QoreX to create a fleet.{" "}
                  <button className="underline" onClick={() => void connect()}>
                    Connect QoreX
                  </button>
                  {wallet.state === "missing" ? " (QoreX isn't installed.)" : ""}
                </Banner>
              </div>
            )}
            {err !== null && (
              <div className="mt-4">
                <ErrorBox error={err} />
              </div>
            )}
            <div className="mt-4 flex gap-2">
              <Button variant="secondary" onClick={() => setStep(2)}>
                Back
              </Button>
              <Button disabled={!session || busy} onClick={() => void submitDraft()}>
                {busy ? "Checking keys on QoreChain…" : "Next"}
              </Button>
            </div>
          </Panel>
        )}
        {step === 4 && (
          <Panel title="Every maintainer signs the fleet's first maintainer set">
            <p className="text-muted">Share this link. Each maintainer opens it and approves in QoreX.</p>
            <div className="my-3">
              <Code>
                {typeof window !== "undefined" ? `${window.location.origin}/fleets/new?fleet=${fleet}` : ""}
              </Code>
            </div>
            {draft.isLoading && <Skeleton rows={2} label="Loading the signature tracker…" />}
            {draft.isError && <ErrorBox error={draft.error} retry={() => void draft.refetch()} />}
            {draft.data && (
              <>
                <p className="font-medium mt-4">The exact text each maintainer signs</p>
                <pre
                  tabIndex={0}
                  className="log-line bg-raised border border-line rounded p-3 overflow-x-auto max-h-64 m-0"
                >
                  {draft.data.data}
                </pre>
                <ul className="mt-4 space-y-2 list-none p-0">
                  {draft.data.members.map((m) => (
                    <li
                      key={m.address}
                      className="flex flex-wrap items-center gap-2 justify-between border border-line rounded p-3"
                    >
                      <span className="mono break-all">{m.address}</span>
                      {m.signed.length > 0 ? <Chip tone="ok">Signed</Chip> : <Chip tone="warn">Waiting</Chip>}
                    </li>
                  ))}
                </ul>
                {signErr && (
                  <div role="alert" className="mt-3 text-bad">
                    {signErr}
                  </div>
                )}
                <div className="mt-4 flex flex-wrap gap-2">
                  {session ? (
                    <Button variant="secondary" disabled={busy} onClick={() => void signAsMe()}>
                      Sign as {session.slice(0, 10)}…
                    </Button>
                  ) : (
                    <Button variant="secondary" onClick={() => void connect()}>
                      Connect QoreX to sign
                    </Button>
                  )}
                  <Button disabled={!allSigned || busy || !session} onClick={() => void create()}>
                    {busy ? "Creating on QoreChain…" : "Create fleet on QoreChain"}
                  </Button>
                </div>
                {!allSigned && (
                  <p className="text-sm text-muted mt-2">
                    The button enables when all {draft.data.members.length} maintainers have signed.
                  </p>
                )}
                {err !== null && (
                  <div className="mt-4">
                    <div role="alert" className="border border-bad rounded p-3 text-bad">
                      QoreChain refused the fleet: {err instanceof Error ? err.message : String(err)} Nothing
                      was created.
                    </div>
                  </div>
                )}
              </>
            )}
          </Panel>
        )}
      </div>
    </Page>
  );
}
