import { describe, it, expect } from "vitest";
import { encodeErrorResult } from "viem";
import {
  registryAbi,
  explainRevert,
  windowMaxValueUqor,
  weiToUqorRoundUp,
  needsNewWindow,
  txLinks,
  RestPool,
} from "../src/index.js";

describe("window sizing math", () => {
  it("rounds wei to uqor upwards", () => {
    expect(weiToUqorRoundUp(0n)).toBe(0n);
    expect(weiToUqorRoundUp(1n)).toBe(1n);
    expect(weiToUqorRoundUp(10n ** 12n)).toBe(1n);
    expect(weiToUqorRoundUp(10n ** 12n + 1n)).toBe(2n);
  });
  it("covers value plus max fee for every tx, times 1.2, rounded up", () => {
    // 20 txs * 2,000,000 gas * 100 gwei = 4e18 wei = 4,000,000 uqor; * 1.2 = 4,800,000
    expect(windowMaxValueUqor(20, 2_000_000n, 100n * 10n ** 9n)).toBe(4_800_000n);
    expect(windowMaxValueUqor(1, 1n, 1n)).toBe(2n); // ceil(1 * 1.2)
  });
  it("opens a new window when none is live, or txs / blocks / value are low", () => {
    const ok = { live: true, remainingTxs: 10n, remainingBlocks: 500n, remainingValue: 10_000n };
    expect(needsNewWindow(null, 1n)).toBe(true);
    expect(needsNewWindow({ ...ok, live: false }, 1n)).toBe(true);
    expect(needsNewWindow({ ...ok, remainingTxs: 2n }, 1n)).toBe(true);
    expect(needsNewWindow({ ...ok, remainingBlocks: 59n }, 1n)).toBe(true);
    expect(needsNewWindow({ ...ok, remainingValue: 99n }, 100n)).toBe(true);
    expect(needsNewWindow(ok, 100n)).toBe(false);
  });
});

describe("revert explanations use the product copy", () => {
  const wrap = (data: `0x${string}`) => Object.assign(new Error("execution reverted"), { cause: { data } });
  it("decodes QuorumNotMet and KeyDrift", () => {
    const q = encodeErrorResult({ abi: registryAbi, errorName: "QuorumNotMet", args: [1, 2] });
    expect(explainRevert(wrap(q))).toMatchObject({
      code: "QuorumNotMet",
      message: "Needs 2 maintainer signatures; got 1.",
    });
    const d = encodeErrorResult({
      abi: registryAbi,
      errorName: "KeyDrift",
      args: ["0x1111111111111111111111111111111111111111"],
    });
    expect(explainRevert(wrap(d)).message).toContain("Key changed on QoreChain");
  });
  it("decodes library errors merged into the ABI", () => {
    const e = encodeErrorResult({ abi: registryAbi, errorName: "StatementTooLong", args: [5000n] });
    expect(explainRevert(wrap(e)).code).toBe("StatementTooLong");
  });
  it("falls back to a readable message", () => {
    expect(explainRevert(new Error("network down\nstack")).message).toBe("network down");
  });
});

describe("links and REST pool", () => {
  it("builds explorer and REST links for a hash", () => {
    const l = txLinks("0xabc123");
    expect(l.explorer).toBe("https://explore.qore.network/tx/ABC123");
    expect(l.rest).toContain("/cosmos/tx/v1beta1/txs/ABC123");
  });
  it("fails over to the second node but treats 404 as an answer", async () => {
    const calls: string[] = [];
    const f = (async (url: string) => {
      calls.push(url);
      if (url.startsWith("https://a")) return new Response("down", { status: 500 });
      if (url.includes("missing")) return new Response("nf", { status: 404 });
      return new Response(JSON.stringify({ ok: 1 }), { status: 200 });
    }) as unknown as typeof fetch;
    const pool = new RestPool(["https://a.test", "https://b.test"], 1000, f);
    expect(await pool.get("/x")).toEqual({ ok: 1 });
    expect(calls).toEqual(["https://a.test/x", "https://b.test/x"]);
    calls.length = 0;
    await expect(
      new RestPool(["https://b.test", "https://c.test"], 1000, f).get("/missing"),
    ).rejects.toMatchObject({ status: 404 });
    expect(calls).toEqual(["https://b.test/missing"]);
  });
});
