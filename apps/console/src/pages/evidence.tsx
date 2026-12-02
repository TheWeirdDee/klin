import { useQuery } from "@tanstack/react-query";
import { api } from "../lib";
import { Banner, Chip, ErrorBox, Mono, Page, Panel, Skeleton } from "../ui";

interface Run {
  id: string;
  name: string;
  target: string;
  expected: string;
  n: number;
  passed: number;
  misses: { run: number; reason: string; log?: string }[];
  txs?: string[];
}
interface Evidence {
  measured?: boolean;
  message?: string;
  generatedAt?: string;
  environment?: Record<string, string>;
  runs?: Run[];
  gas?: Record<string, { median: number; min: number; max: number; n: number }>;
  device?: {
    verifyMsMedian?: number;
    verifyMsP95?: number;
    emulated?: boolean;
    stackFreeBytes?: number;
    minFreeHeap?: number;
    imageBytes?: number;
    sealedOverheadBytes?: number;
  };
  onchain?: { label: string; tx: string; link?: string }[];
  limitations?: string[];
}

export function EvidencePage() {
  const q = useQuery({ queryKey: ["evidence"], queryFn: () => api<Evidence>("/api/v1/evidence") });
  const e = q.data;
  const none = e && (e.measured === false || !e.runs);
  return (
    <Page
      title="What we measured"
      sub={
        e?.generatedAt
          ? `Every number below comes from the automated evidence run on ${e.generatedAt.slice(0, 10)}: QoreChain testnet + emulated ESP32-C3 (QEMU). Timings in QEMU are not hardware timings.`
          : "Every number below comes from an automated evidence run: QoreChain testnet + emulated ESP32-C3 (QEMU). Timings in QEMU are not hardware timings."
      }
    >
      {q.isLoading && <Skeleton label="Loading evidence…" />}
      {q.isError && <ErrorBox error={q.error} retry={() => void q.refetch()} />}
      {none && (
        <Banner>
          No evidence run yet. Nothing on this page has been measured. The scenario matrix (S1–S12) and its
          commands are described in docs/EVIDENCE.md; this page fills in when{" "}
          <span className="mono">pnpm evidence</span> has run.
        </Banner>
      )}
      {e && !none && (
        <div className="space-y-6">
          {e.environment && (
            <Panel title="Conditions">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 m-0 text-sm">
                {Object.entries(e.environment).map(([k, v]) => (
                  <>
                    <dt key={k} className="text-muted">
                      {k}
                    </dt>
                    <dd key={k + "v"} className="m-0 mono break-all">
                      {v}
                    </dd>
                  </>
                ))}
              </dl>
            </Panel>
          )}
          <Panel title="Scenario matrix">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Scenario outcomes</caption>
                <thead>
                  <tr className="border-b border-line text-muted">
                    <th scope="col" className="p-2">
                      ID
                    </th>
                    <th scope="col" className="p-2">
                      Scenario
                    </th>
                    <th scope="col" className="p-2">
                      Where
                    </th>
                    <th scope="col" className="p-2">
                      Expected
                    </th>
                    <th scope="col" className="p-2">
                      Result
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {e.runs!.map((r) => (
                    <tr key={r.id + r.target} className="border-b border-line align-top">
                      <td className="p-2 mono">{r.id}</td>
                      <td className="p-2">{r.name}</td>
                      <td className="p-2">{r.target}</td>
                      <td className="p-2 mono">{r.expected}</td>
                      <td className="p-2">
                        {r.passed === r.n ? (
                          <Chip tone="ok">
                            {r.passed} of {r.n} as expected
                          </Chip>
                        ) : (
                          <Chip tone="bad">
                            {r.passed} of {r.n} as expected
                          </Chip>
                        )}
                        {r.misses.map((m) => (
                          <p key={m.run} className="text-bad mt-1">
                            Miss in run {m.run}: {m.reason}
                          </p>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          {e.gas && (
            <Panel title="Gas per call (diana)">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="p-2">
                        Call
                      </th>
                      <th scope="col" className="p-2">
                        Median
                      </th>
                      <th scope="col" className="p-2">
                        Min
                      </th>
                      <th scope="col" className="p-2">
                        Max
                      </th>
                      <th scope="col" className="p-2">
                        Runs
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(e.gas).map(([k, g]) => (
                      <tr key={k} className="border-b border-line">
                        <th scope="row" className="p-2 mono">
                          {k}
                        </th>
                        <td className="p-2 mono">{g.median}</td>
                        <td className="p-2 mono">{g.min}</td>
                        <td className="p-2 mono">{g.max}</td>
                        <td className="p-2">{g.n}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}
          {e.device && (
            <Panel title="Device (emulated)">
              <ul className="list-none p-0 text-sm space-y-1">
                {e.device.verifyMsMedian !== undefined && (
                  <li>
                    ML-DSA-87 verification: median {e.device.verifyMsMedian} ms, p95 {e.device.verifyMsP95} ms{" "}
                    <Chip tone="warn">emulated</Chip>
                  </li>
                )}
                {e.device.stackFreeBytes !== undefined && (
                  <li>
                    Verification task stack never below {e.device.stackFreeBytes} bytes free; minimum free
                    heap {e.device.minFreeHeap} bytes
                  </li>
                )}
                {e.device.imageBytes !== undefined && (
                  <li>
                    Firmware image {e.device.imageBytes} bytes
                    {e.device.sealedOverheadBytes
                      ? `; sealed payload overhead ${e.device.sealedOverheadBytes} bytes`
                      : ""}
                  </li>
                )}
              </ul>
            </Panel>
          )}
          {e.onchain && e.onchain.length > 0 && (
            <Panel title="Transactions">
              <ul className="list-none p-0 space-y-1 text-sm">
                {e.onchain.map((t) => (
                  <li key={t.tx} className="flex flex-wrap gap-2">
                    <span>{t.label}</span>
                    <Mono value={t.tx} n={8} />
                    {t.link && (
                      <a className="underline" href={t.link} rel="noopener">
                        explorer
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            </Panel>
          )}
          {e.limitations && (
            <Panel title="Limits">
              <ul className="list-disc pl-5 text-sm space-y-1">
                {e.limitations.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </Panel>
          )}
        </div>
      )}
    </Page>
  );
}
