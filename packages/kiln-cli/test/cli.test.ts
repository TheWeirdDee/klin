import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { decryptMnemonic, encryptMnemonic, listKeys, loadKey, saveKey } from "../src/keystore.js";
import { runVerify } from "../src/verify.js";

describe("keystore", () => {
  const mnemonic = "test test test test test test test test test test test junk";
  it("round-trips a mnemonic and rejects a wrong passphrase", () => {
    const k = encryptMnemonic("alice", "qor1example", mnemonic, "correct horse");
    expect(JSON.stringify(k)).not.toContain("junk");
    expect(decryptMnemonic(k, "correct horse")).toBe(mnemonic);
    expect(() => decryptMnemonic(k, "wrong")).toThrow();
  });
  it("saves, lists and loads keys under KILN_HOME", () => {
    process.env["KILN_HOME"] = mkdtempSync(join(tmpdir(), "kiln-cli-"));
    saveKey(encryptMnemonic("bob", "qor1bob", mnemonic, "pw"));
    expect(listKeys()).toEqual(["bob"]);
    expect(loadKey("bob").address).toBe("qor1bob");
  });
});

describe("verify", () => {
  it("rejects text that is not a Kiln statement", async () => {
    const v = await runVerify("hello world", {
      chain: "qorechain-diana",
      rest: "http://127.0.0.1:1",
      online: false,
    });
    expect(v.ok).toBe(false);
  });
});
