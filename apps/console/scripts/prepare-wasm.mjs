// Copies the WebAssembly device build into public/wasm so Vite serves it. Build it first with `pnpm wasm:build` (repo root).
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
const src = new URL("../../../wasm/out/", import.meta.url);
const dst = new URL("../public/wasm/", import.meta.url);
mkdirSync(dst, { recursive: true });
for (const f of ["kiln_core.js", "kiln_core.wasm"]) {
  if (!existsSync(new URL(f, src))) {
    console.error(`wasm/out/${f} is missing. Run: pnpm wasm:build`);
    process.exit(1);
  }
  copyFileSync(new URL(f, src), new URL(f, dst));
}
console.log("wasm copied to public/wasm");
