import { useEffect, useRef, useState } from "react";
import { Button, Chip, Page, Panel } from "../ui";
import { DeviceClient } from "../device/client";
import { addr0xFrom, b64ToBytes, qorFrom0x } from "../lib";
import { parseStatement, sha256Hex, type Statement } from "@kiln/core";

const REST = (import.meta.env["VITE_REST_URL"] as string | undefined) ?? "https://api-testnet.qore.host";
const EVM = (import.meta.env["VITE_EVM_RPC"] as string | undefined) ?? "https://evm-testnet.qore.host";
const SETABI = [
  {
    type: "function",
    name: "getSet",
    stateMutability: "view",
    inputs: [
      { name: "fleet", type: "bytes8" },
      { name: "version", type: "uint32" },
    ],
    outputs: [
      {
        type: "tuple",
        components: [
          { name: "version", type: "uint32" },
          { name: "threshold", type: "uint8" },
          { name: "members", type: "address[]" },
          { name: "keyHashes", type: "bytes32[]" },
          { name: "beaconKeyHash", type: "bytes32" },
          { name: "dataHash", type: "bytes32" },
        ],
      },
    ],
  },
] as const;

interface Result {
  ok: boolean;
  text: string;
  lines: string[];
}
type Sig = { address: string; sig: string };

function readInput(text: string): { data: string; sigs: Sig[] } {
  const t = text.trim();
  if (!t.startsWith("{")) return { data: t, sigs: [] };
  const j = JSON.parse(t) as {
    data?: string;
    statement?: string;
    signatures?: Sig[];
    approvals?: Sig[];
    sig?: string;
    address?: string;
  };
  const sigs =
    j.signatures ?? j.approvals ?? (j.sig && j.address ? [{ address: j.address, sig: j.sig }] : []);
  return { data: String(j.data ?? j.statement ?? ""), sigs };
}

export function VerifyPage() {
  const dev = useRef<DeviceClient | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<Result | null>(null);
  useEffect(() => {
    dev.current = new DeviceClient();
    return () => dev.current?.dispose();
  }, []);

  const check = async () => {
    setBusy(true);
    setRes(null);
    const lines: string[] = [];
    const fail = (reason: string) => setRes({ ok: false, text: `Not valid — ${reason}`, lines });
    try {
      let input;
      try {
        input = readInput(text);
      } catch {
        return fail("the input is not valid JSON or a statement.");
      }
      if (!input.data) return fail("nothing to check. Paste a statement, a manifest or a receipt.");
      let st: Statement;
      try {
        st = parseStatement(input.data);
      } catch (e) {
        return fail(`this is not a canonical Kiln statement (${(e as Error).message}).`);
      }
      lines.push(`Canonical ${st.type} statement for ${st.name}, chain ${st.chain}, fleet ${st.fleet}.`);
      const bytes = new TextEncoder().encode(input.data);
      const wasmType = await dev.current!.canonicalType(bytes).catch(() => null);
      lines.push(
        wasmType === st.type
          ? "The C verifier (WebAssembly) agrees the statement is canonical."
          : "The C verifier did not confirm the statement format.",
      );
      if (wasmType !== st.type) return fail("the statement is not accepted by the device's parser.");
      lines.push(`Statement SHA-256 ${sha256Hex(bytes)}`);
      if (input.sigs.length === 0)
        return setRes({
          ok: true,
          text: `Valid format — a canonical ${st.type} statement for ${st.name}. Add signatures to check who approved it.`,
          lines,
        });

      // keys registered on chain, straight from the public REST node (no Kiln server)
      const results: { address: string; ok: boolean; why?: string; keyHash?: string }[] = [];
      for (const s of input.sigs) {
        const a0x = addr0xFrom(s.address);
        const qor = s.address.startsWith("qor1") ? s.address : qorFrom0x(a0x);
        try {
          const r = await fetch(`${REST}/qorechain/pqc/v1/account/${qor}`).then((x) => x.json());
          const pkB64: string | undefined = r.public_key ?? r.account?.public_key;
          if (!pkB64) {
            results.push({ address: a0x, ok: false, why: "no post-quantum key on QoreChain" });
            continue;
          }
          if (r.possession_proven === false) {
            results.push({ address: a0x, ok: false, why: "key registered without proof of possession" });
            continue;
          }
          const pk = b64ToBytes(pkB64);
          const ok = await dev.current!.verifyStatementSig(st.chain, bytes, b64ToBytes(s.sig), pk);
          results.push({
            address: a0x,
            ok,
            why: ok ? undefined : "signature does not match the registered key",
            keyHash: sha256Hex(pk),
          });
        } catch {
          results.push({ address: a0x, ok: false, why: "could not read the key from QoreChain" });
        }
      }
      // who is in the set: read the registry directly (CORS) instead of trusting a Kiln server
      let members: string[] = [],
        threshold = 0,
        pinned: string[] = [];
      if ("setVersion" in st) {
        try {
          const { createPublicClient, http } = await import("viem");
          const c = createPublicClient({ transport: http(EVM) });
          const set = (await c.readContract({
            address: st.registry as `0x${string}`,
            abi: SETABI,
            functionName: "getSet",
            args: [`0x${st.fleet}` as `0x${string}`, st.setVersion],
          })) as unknown as { threshold: number; members: string[]; keyHashes: string[] };
          members = set.members.map((m) => m.toLowerCase());
          threshold = set.threshold;
          pinned = set.keyHashes.map((h) => h.slice(2));
          lines.push(
            `Registry says set v${st.setVersion} has ${members.length} maintainers and quorum ${threshold}.`,
          );
        } catch {
          lines.push(
            "Could not read the maintainer set from the registry; checked signatures against registered keys only.",
          );
        }
      }
      const good = results.filter(
        (r) =>
          r.ok &&
          (members.length === 0 ||
            (members.includes(r.address) && pinned[members.indexOf(r.address)] === r.keyHash)),
      );
      for (const r of results) lines.push(`${r.address}: ${r.ok ? "valid ML-DSA-87 signature" : r.why}`);
      const need = threshold || input.sigs.length;
      if (good.length >= need && good.length > 0)
        setRes({
          ok: true,
          text: `Valid — approved by ${good.length} maintainers (${good.length} of ${need} required) for ${st.name}${"setVersion" in st ? `, set version ${st.setVersion}` : ""}`,
          lines,
        });
      else
        fail(
          good.length < results.length
            ? (results.find((r) => !r.ok)?.why ?? "a signature is not from a maintainer's registered key.")
            : `only ${good.length} of ${need} required signatures are valid.`,
        );
    } catch (e) {
      fail((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Page
      title="Check a release or receipt yourself"
      sub="Paste a Kiln manifest, release statement or install receipt. Your browser checks every signature against the keys registered on QoreChain — no Kiln server involved."
    >
      <div className="max-w-3xl space-y-4">
        <label htmlFor="paste" className="font-medium">
          Statement or manifest
        </label>
        <textarea
          id="paste"
          className="w-full min-h-[220px] bg-raised border border-line rounded p-3 mono"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setRes(null);
          }}
          spellCheck={false}
          placeholder={
            'kiln/release/v1\nchain: qorechain-diana\n…\n\nor JSON: { "data": "kiln/release/v1\\n…", "signatures": [{ "address": "qor1…", "sig": "base64" }] }'
          }
        />
        <div className="flex gap-2 flex-wrap">
          <Button disabled={busy || !text.trim()} onClick={() => void check()}>
            {busy ? "Checking signatures…" : "Check"}
          </Button>
          <Button
            variant="secondary"
            onClick={() => {
              setText("");
              setRes(null);
            }}
          >
            Clear
          </Button>
        </div>
        {res && (
          <Panel
            title={
              <span aria-live="polite">
                {res.ok ? <Chip tone="ok">Valid</Chip> : <Chip tone="bad">Not valid</Chip>}
              </span>
            }
          >
            <p className="font-medium" role="status">
              {res.text}
            </p>
            <ul className="list-disc pl-5 mt-3 text-sm text-muted space-y-1">
              {res.lines.map((l, i) => (
                <li key={i} className="break-all">
                  {l}
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </Page>
  );
}
