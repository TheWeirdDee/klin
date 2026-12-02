import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/build/**",
      "contracts/**",
      "firmware/**",
      "wasm/**",
      "**/node_modules/**",
      "apps/console/public/**",
      "research/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    // Plain Node scripts (.mjs/.js) run outside TypeScript, so declare the Node globals they use.
    files: ["**/*.mjs", "**/*.js"],
    languageOptions: {
      globals: {
        URL: "readonly",
        console: "readonly",
        process: "readonly",
        Buffer: "readonly",
        fetch: "readonly",
        crypto: "readonly",
        TextEncoder: "readonly",
      },
    },
  },
  { rules: { "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_" }] } },
);
