// `kiln verify <file>`: checks a Kiln statement, release manifest or install receipt. Offline: canonical form and
// structure. Online (--online): also verifies the member signatures against the keys registered on chain.
import { parseStatement, signedMessage, StatementError } from "@kiln/core";
import { pqVerify } from "@qorechain/qoresign";
import { RestPool, fetchPqAccount } from "@kiln/chain";

export interface Verdict {
  ok: boolean;
  summary?: string;
  reason?: string;
  type?: string;
  signatures?: { address: string; valid: boolean }[];
}

/** Accepts either a bare statement, or JSON { data, signatures: [{ address, sig(base64) }] }. */
export async function runVerify(
  text: string,
  opts: { chain: string; rest: string; online: boolean },
): Promise<Verdict> {
  let data = text.trim();
  let sigs: { address: string; sig: string }[] = [];
  if (data.startsWith("{")) {
    try {
      const j = JSON.parse(data);
      data = String(j.data ?? j.statement ?? "");
      sigs = j.signatures ?? j.approvals ?? [];
    } catch {
      return { ok: false, reason: "not valid JSON" };
    }
  }
  let st;
  try {
    st = parseStatement(data);
  } catch (e) {
    return {
      ok: false,
      reason: e instanceof StatementError ? `not a canonical Kiln statement: ${e.message}` : String(e),
    };
  }
  if (st.chain !== opts.chain)
    return { ok: false, type: st.type, reason: `statement is for ${st.chain}, expected ${opts.chain}` };
  if (!opts.online || sigs.length === 0)
    return {
      ok: true,
      type: st.type,
      summary: `canonical ${st.type} statement for ${st.name} (${st.fleet}) on ${st.chain}${sigs.length ? " — signatures not checked offline" : ""}`,
    };
  const pool = new RestPool([opts.rest]);
  const out: { address: string; valid: boolean }[] = [];
  for (const s of sigs) {
    const { qoreAddresses } = await import("@qorechain/sdk");
    const rec = await fetchPqAccount(
      pool,
      qoreAddresses({
        evm: s.address.startsWith("0x") ? s.address : (undefined as never),
        cosmos: s.address.startsWith("0x") ? undefined : s.address,
      } as never).cosmos,
    );
    const pk = rec.publicKeyBase64 ? new Uint8Array(Buffer.from(rec.publicKeyBase64, "base64")) : null;
    out.push({
      address: s.address,
      valid:
        !!pk &&
        !!rec.possessionProven &&
        pqVerify(pk, signedMessage(opts.chain, data), new Uint8Array(Buffer.from(s.sig, "base64"))),
    });
  }
  const good = out.filter((x) => x.valid).length;
  return {
    ok: good === out.length,
    type: st.type,
    signatures: out,
    summary: `${good} of ${out.length} signatures valid against keys registered on ${opts.chain}`,
    reason: good === out.length ? undefined : "a signature does not match the registered key",
  };
}
