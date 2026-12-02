import { defineConfig } from "@playwright/test";

// The suite runs against the real service seeded with a local-EVM fleet (apps/service/test/demo-server.ts, registry
// bytecode real, precompiles are test doubles) and the production build of the console. It needs Foundry's anvil on PATH.
export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "off",
    launchOptions: process.env.KILN_CHROMIUM ? { executablePath: process.env.KILN_CHROMIUM } : {},
  },
  webServer: [
    {
      command: "pnpm --filter @kiln/service exec tsx test/demo-server.ts",
      cwd: "../..",
      url: "http://127.0.0.1:8787/healthz",
      reuseExistingServer: true,
      timeout: 120_000,
    },
    {
      command: "pnpm exec vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      reuseExistingServer: true,
      timeout: 60_000,
    },
  ],
});
