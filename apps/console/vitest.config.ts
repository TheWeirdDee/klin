// Unit-test settings, kept out of vite.config.ts: vitest 2 bundles vite 5 types, which clash with the console's vite 6.
// Playwright specs in e2e/ run through `pnpm e2e`, not vitest.
export default { test: { exclude: ["e2e/**", "node_modules/**", "dist/**"] } };
