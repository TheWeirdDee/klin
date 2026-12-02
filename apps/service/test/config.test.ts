import { describe, it, expect } from "vitest";
import { loadConfig, parseEnvFile, ConfigError } from "../src/config.js";

const good = {
  KILN_REST_URLS: "https://a.test,https://b.test",
  KILN_EVM_RPC_URLS: "https://e.test",
  KILN_REGISTRY_ADDRESS: "0x" + "ab".repeat(20),
  KILN_REGISTRY_DEPLOY_BLOCK: "100",
  KILN_RELAYER_MNEMONIC: "word ".repeat(24).trim(),
  KILN_BEACON_SEED_HEX: "11".repeat(32),
  KILN_EPOCH_MASTER_SEED_HEX: "22".repeat(32),
  KILN_PUBLIC_URL: "https://kiln.test",
  KILN_SESSION_SECRET: "s".repeat(40),
  KILN_SECRETS_FILE: "/nonexistent",
};
describe("config", () => {
  it("parses a valid environment and lowercases the registry", () => {
    const c = loadConfig({ ...good, KILN_REGISTRY_ADDRESS: "0x" + "AB".repeat(20) });
    expect(c.registry).toBe("0x" + "ab".repeat(20));
    expect(c.KILN_REST_URLS).toEqual(["https://a.test", "https://b.test"]);
    expect(c.KILN_BEACON_TTL_SEC).toBe(21600);
  });
  it("reports every problem by name without printing secret values", () => {
    try {
      loadConfig({
        ...good,
        KILN_RELAYER_MNEMONIC: "short",
        KILN_BEACON_SEED_HEX: "xyz",
        KILN_SESSION_SECRET: "tooshort",
      });
      throw new Error("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      const m = (e as Error).message;
      expect(m).toContain("KILN_RELAYER_MNEMONIC");
      expect(m).toContain("KILN_BEACON_SEED_HEX");
      expect(m).toContain("KILN_SESSION_SECRET");
      expect(m).not.toContain("tooshort");
      expect(m).not.toContain("xyz");
    }
  });
  it("rejects a beacon TTL other than 21600", () => {
    expect(() => loadConfig({ ...good, KILN_BEACON_TTL_SEC: "600" })).toThrow(/KILN_BEACON_TTL_SEC/);
  });
  it("parses env files", () => {
    expect(parseEnvFile("# c\nA=1\nB='two'  # x\n\nC = three ")).toEqual({ A: "1", B: "two", C: "three" });
  });
});
